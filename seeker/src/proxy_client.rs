use crate::REDIR_LISTEN_PORT;
use crate::dns_client::DnsClient;
use crate::icmp_relay::IcmpRelay;
use crate::network_monitor::spawn_network_monitor;
use crate::probe_connectivity::ProbeConnectivity;
use crate::proxy_connection::{spawn_connection_cleanup_task, spawn_database_vacuum_task};
use crate::relay_tcp_stream::relay_tcp_stream;
use crate::relay_udp_socket::relay_udp_socket;
use crate::server_chooser::{CandidateUdpSocket, ServerChooser};
use config::rule::Action;
use config::{Address, Config};
use dnsserver::create_dns_server_with_ipv6;
use dnsserver::resolver::RuleBasedDnsResolver;
use hickory_resolver::TokioResolver;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::future::pending;
use std::io::{Error, Result};
use std::net::{IpAddr, SocketAddr};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use std::sync::Arc;
use sysconfig::DNSSetup;
use tracing::{error, instrument, trace, trace_span};
use tracing_futures::Instrument;
use tun_nat::{IcmpChannels, SessionManager, run_dual_stack_nat};

pub(crate) type UdpManager = Arc<RwLock<HashMap<u16, (CandidateUdpSocket, SocketAddr, Address)>>>;

struct BackgroundTasks {
    nat: Option<JoinHandle<()>>,
    dns: JoinHandle<Result<()>>,
    chooser: JoinHandle<Result<()>>,
    connection_cleanup: JoinHandle<()>,
    database_vacuum: JoinHandle<()>,
    network_change_rx: mpsc::UnboundedReceiver<()>,
}

pub struct ProxyClient {
    config: Config,
    uid: Option<u32>,
    connectivity: ProbeConnectivity,
    session_manager: Option<SessionManager>,
    udp_manager: UdpManager,
    resolver: RuleBasedDnsResolver,
    dns_client: DnsClient,
    server_chooser: ServerChooser,
    dns_setup: Arc<parking_lot::Mutex<DNSSetup>>,
    background_tasks: Option<BackgroundTasks>,
    #[allow(dead_code)]
    icmp_relays: Vec<IcmpRelay>,
}

impl ProxyClient {
    pub async fn new(
        config: Config,
        uid: Option<u32>,
        show_stats: bool,
        dns_setup: Arc<parking_lot::Mutex<DNSSetup>>,
    ) -> Self {
        let dns_client = DnsClient::new(&config.dns_servers, config.dns_timeout).await;
        let (resolver, dns_handle) = setup_dns_server(&config, dns_client.resolver()).await;
        let (session_manager, nat_handle, icmp_relays) = setup_nat(&config, &resolver, &dns_client);
        let (server_chooser, chooser_handle) =
            setup_server_chooser(config.clone(), dns_client.clone(), show_stats).await;

        spawn_remote_config_refresher(config.clone(), server_chooser.clone());
        let connection_cleanup = spawn_connection_cleanup_task();
        let database_vacuum = spawn_database_vacuum_task();

        let (network_change_tx, network_change_rx) = mpsc::unbounded_channel();
        spawn_network_monitor(network_change_tx);

        Self {
            connectivity: ProbeConnectivity::new(server_chooser.clone(), config.probe_timeout),
            udp_manager: Arc::new(RwLock::new(HashMap::new())),
            resolver,
            dns_client,
            config,
            uid,
            session_manager,
            server_chooser,
            dns_setup,
            background_tasks: Some(BackgroundTasks {
                nat: nat_handle,
                dns: dns_handle,
                chooser: chooser_handle,
                connection_cleanup,
                database_vacuum,
                network_change_rx,
            }),
            icmp_relays,
        }
    }

    pub fn server_chooser(&self) -> &ServerChooser {
        &self.server_chooser
    }

    async fn run_tcp_relay_server(&self) -> Result<()> {
        let addr = if self.config.redir_mode {
            std::net::Ipv4Addr::UNSPECIFIED
        } else {
            self.config.tun_ip
        };
        if let Some(v6) = self.config.tun_ipv6 {
            let addr6 = if self.config.redir_mode {
                std::net::Ipv6Addr::UNSPECIFIED
            } else {
                v6.address()
            };
            tokio::try_join!(self.serve_tcp(addr.into()), self.serve_tcp(addr6.into()))?;
            Ok(())
        } else {
            self.serve_tcp(addr.into()).await
        }
    }

    async fn serve_tcp(&self, ip: IpAddr) -> Result<()> {
        let listener = bind_relay_listener(SocketAddr::new(ip, REDIR_LISTEN_PORT))?;
        loop {
            let (conn, peer_addr) = match listener.accept().await {
                Ok(v) => v,
                Err(error) => {
                    tracing::warn!(?error, "TCP accept failed");
                    continue;
                }
            };
            let session_manager = self.session_manager.clone();
            let resolver = self.resolver.clone();
            let dns_client = self.dns_client.clone();
            let config = self.config.clone();
            let server_chooser = self.server_chooser.clone();
            let connectivity = self.connectivity.clone();
            let uid = self.uid;

            trace!(peer_addr = ?peer_addr, "new connection");
            let session_port = peer_addr.port();

            // A slow upstream AAAA lookup must not block the next accept.
            tokio::task::spawn(async move {
                let (real_src, real_dest, host) = match (config.redir_mode, &session_manager) {
                    (true, _) => {
                        let Ok(original_addr) =
                            get_original_addr_from_socket(&conn).inspect_err(|e| {
                                tracing::warn!(
                                    ?peer_addr,
                                    ?e,
                                    "failed to recover redirected destination"
                                );
                            })
                        else {
                            return;
                        };
                        let Ok((dest, host)) = resolve_relay_destination(
                            original_addr,
                            in_tun(original_addr.ip(), &config),
                            &resolver,
                            &dns_client,
                        )
                        .await
                        .inspect_err(|err| {
                            tracing::warn!(?original_addr, ?err, "redirect lookup failed")
                        }) else {
                            return;
                        };
                        (peer_addr, dest, host)
                    }
                    (false, Some(session_manager)) => {
                        let Ok(ret) = get_real_src_real_dest_and_host(
                            session_port,
                            session_manager,
                            &resolver,
                            &dns_client,
                            &config,
                        )
                        .await
                        else {
                            session_manager.recycle_port(session_port);
                            return;
                        };
                        ret
                    }
                    (false, None) => panic!("session manager is None in non-redir mode"),
                };

                tracing::info!("real_src: {real_src:?}, real_desc: {real_dest:?}, host: {host:?}");

                let session_manager_clone = session_manager.clone();
                let _ = relay_tcp_stream(
                    conn,
                    real_src,
                    real_dest,
                    host,
                    config,
                    server_chooser,
                    connectivity,
                    uid,
                    move || {
                        if let Some(session_manager) = &session_manager_clone {
                            session_manager.update_activity_for_port(session_port)
                        } else {
                            true
                        }
                    },
                )
                .await;
                if let Some(session_manager) = &session_manager {
                    session_manager.recycle_port(session_port);
                }
            });
        }
    }

    pub async fn run(mut self) -> Result<()> {
        let Some(tasks) = self.background_tasks.take() else {
            panic!("run() called without background tasks");
        };

        let network_change_task = run_network_change_handler(
            tasks.network_change_rx,
            self.server_chooser.clone(),
            self.udp_manager.clone(),
            self.dns_setup.clone(),
        );

        tokio::select! {
            r = self.run_tcp_relay_server().instrument(trace_span!("run_tcp_relay_server")) => {
                unexpected_server_stop("TCP relay server", r)
            },
            r = self.run_udp_relay_server_if_enabled() => {
                unexpected_server_stop("UDP relay server", r)
            },
            r = wait_for_result_handle(tasks.chooser, "server chooser") => r,
            r = wait_for_result_handle(tasks.dns, "DNS server") => r,
            r = wait_for_handle(tasks.nat, "NAT") => r,
            r = wait_for_handle(Some(tasks.connection_cleanup), "connection cleanup") => r,
            r = wait_for_handle(Some(tasks.database_vacuum), "database vacuum") => r,
            _ = network_change_task => {
                Err(Error::other("network change handler stopped unexpectedly"))
            }
        }
    }

    async fn run_udp_relay_server_if_enabled(&self) -> Result<()> {
        if self.config.redir_mode {
            return pending::<Result<()>>().await;
        }
        self.run_udp_relay_server()
            .instrument(trace_span!("run_udp_relay_server"))
            .await
            .inspect_err(|e| tracing::error!(?e, "run udp relay server error"))
    }

    async fn get_proxy_udp_socket(
        &self,
        tun_socket: Arc<UdpSocket>,
        tun_addr: SocketAddr,
    ) -> Result<(CandidateUdpSocket, SocketAddr, Address)> {
        let port = tun_addr.port();
        if let Some(r) = self.udp_manager.read().get(&port) {
            return Ok(r.clone());
        }

        let Some(session_manager) = self.session_manager.clone() else {
            return Err(Error::other("session manager not initialized"));
        };
        relay_udp_socket(
            tun_socket,
            tun_addr,
            session_manager,
            self.resolver.clone(),
            self.dns_client.clone(),
            self.config.clone(),
            self.server_chooser.clone(),
            self.connectivity.clone(),
            self.uid,
            self.udp_manager.clone(),
        )
        .await
    }

    async fn run_udp_relay_server(&self) -> Result<()> {
        assert!(
            !self.config.redir_mode,
            "UDP is not supported in redir mode, skipping"
        );
        let addr = self.config.tun_ip.into();
        if let Some(v6) = self.config.tun_ipv6 {
            tokio::try_join!(self.serve_udp(addr), self.serve_udp(v6.address().into()))?;
            Ok(())
        } else {
            self.serve_udp(addr).await
        }
    }

    async fn serve_udp(&self, ip: IpAddr) -> Result<()> {
        let udp_listener = Arc::new(UdpSocket::bind(SocketAddr::new(ip, REDIR_LISTEN_PORT)).await?);
        let mut buf = vec![0; 2001];
        loop {
            let (size, peer_addr) = udp_listener.recv_from(&mut buf).await.map_err(|e| {
                error!(?e, "udp recv error");
                e
            })?;
            if size == buf.len() {
                tracing::warn!(?peer_addr, "dropping possibly truncated UDP datagram");
                continue;
            }
            let session_port = peer_addr.port();

            let tun_socket = udp_listener.clone();
            let (candidate_udp_socket, real_dest, host) =
                match self.get_proxy_udp_socket(tun_socket, peer_addr).await {
                    Ok(r) => r,
                    Err(e) => {
                        error!(?e, "get proxy udp socket error: {:?}", e);
                        continue;
                    }
                };
            let proxy_udp_socket = candidate_udp_socket.socket;
            let ret = timeout(
                self.config.write_timeout,
                proxy_udp_socket.send_to(&buf[..size], real_dest),
            )
            .await;
            if let Err(e) = ret {
                error!("send udp packet error {}: {:?}", host, e);
                if let Some(performance_tracker) = self
                    .server_chooser
                    .get_performance_tracker(&candidate_udp_socket.proxy_group_name)
                    && let Some(server_config) = candidate_udp_socket.server_config
                {
                    performance_tracker.add_result(
                        &server_config,
                        std::time::Duration::ZERO,
                        0.0,
                        vec![],
                    );
                }
                if let Some(session_manager) = &self.session_manager {
                    session_manager.recycle_port(session_port);
                }
            }
        }
    }
}

#[instrument(skip(real_src, real_dest, connectivity, config), ret)]
pub(crate) async fn get_action_for_addr(
    real_src: SocketAddr,
    real_dest: SocketAddr,
    addr: &Address,
    config: &Config,
    connectivity: &ProbeConnectivity,
    user_id: Option<u32>,
) -> Result<Action> {
    let mut pass_proxy = false;
    let (domain, ip) = match &addr {
        // 如果是 IP 说明是用户手动改了路由表，必须要走代理。
        Address::SocketAddress(sock_addr) => (None, Some(sock_addr.ip())),
        Address::DomainNameAddress(domain, _port) => {
            (Some(domain.to_string()), Some(real_dest.ip()))
        }
    };
    if let Some(uid) = user_id
        && !socket_addr_belong_to_user(real_src, uid)?
    {
        pass_proxy = true;
    }
    let action = if pass_proxy {
        Action::Direct
    } else {
        config
            .rules
            .action_for_domain(domain.as_deref(), ip)
            .unwrap_or_else(|| config.rules.default_action())
    };

    if let Action::Probe(name) = action {
        return Ok(connectivity.probe_connectivity(real_dest, addr, name).await);
    }

    Ok(action)
}

fn setup_nat(
    config: &Config,
    resolver: &RuleBasedDnsResolver,
    dns_client: &DnsClient,
) -> (
    Option<SessionManager>,
    Option<JoinHandle<()>>,
    Vec<IcmpRelay>,
) {
    if config.redir_mode {
        return (None, None, vec![]);
    }

    let additional_cidrs = config.rules.additional_cidrs();

    let mut relays = Vec::new();
    let mut channels = IcmpChannels::default();
    match IcmpRelay::start(config.tun_ip, resolver.clone(), dns_client.clone()) {
        Ok((relay, tx)) => {
            relays.push(relay);
            channels.v4 = Some(tx);
        }
        Err(e) => tracing::warn!("Failed to start ICMP relay: {e}"),
    }
    if let Some(cidr) = config.tun_ipv6 {
        match IcmpRelay::start(cidr.address(), resolver.clone(), dns_client.clone()) {
            Ok((relay, tx)) => {
                relays.push(relay);
                channels.v6 = Some(tx);
            }
            Err(e) => tracing::warn!("Failed to start ICMPv6 relay: {e}"),
        }
    }

    let (session_manager, nat_join_handle) = run_dual_stack_nat(
        &config.tun_name,
        config.tun_ip,
        config.tun_cidr,
        config.tun_ipv6,
        REDIR_LISTEN_PORT,
        &additional_cidrs,
        config.queue_number,
        config.threads_per_queue,
        channels,
    )
    .expect("run nat");

    let handle = tokio::task::spawn(async move {
        while !nat_join_handle.is_finished() {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });

    (Some(session_manager), Some(handle), relays)
}

async fn setup_dns_server(
    config: &Config,
    resolver: TokioResolver,
) -> (RuleBasedDnsResolver, JoinHandle<Result<()>>) {
    let (dns_server, resolver) = create_dns_server_with_ipv6(
        config.dns_listens.clone(),
        config.tun_bypass_direct,
        config.rules.clone(),
        resolver,
        config.tun_ipv6.map(|cidr| cidr.address()),
    )
    .await;
    let handle = tokio::task::spawn(async {
        dns_server
            .run_server()
            .instrument(trace_span!("Dns_server.run_server"))
            .await
    });
    (resolver, handle)
}

/// Spawn a periodic task that re-fetches `remote_config_urls` and atomically
/// swaps the server list inside each `GroupServersChooser`.
///
/// No-op when `remote_config_urls` is empty. When unset, the refresh interval
/// defaults to 1 hour.
fn spawn_remote_config_refresher(config: Config, server_chooser: ServerChooser) {
    if config.remote_config_urls.is_empty() {
        return;
    }
    let interval = config
        .remote_config_refresh_interval
        .unwrap_or_else(|| std::time::Duration::from_secs(3600));
    if interval.is_zero() {
        tracing::info!("remote_config_refresh_interval is zero; periodic refresh disabled");
        return;
    }

    tracing::info!(
        interval_secs = interval.as_secs(),
        urls = config.remote_config_urls.len(),
        "Spawning remote config refresh task"
    );

    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate first tick — fresh data was just loaded at startup.
        tick.tick().await;
        loop {
            tick.tick().await;
            let cfg = config.clone();
            let refreshed = tokio::task::spawn_blocking(move || cfg.refresh_remote_servers())
                .await
                .unwrap_or(None);
            let Some(new_servers) = refreshed else {
                tracing::warn!("Remote config refresh failed; keeping in-memory data");
                continue;
            };
            tracing::info!(
                count = new_servers.len(),
                "Remote config refresh succeeded; applying to groups"
            );
            server_chooser.update_servers_for_groups(&new_servers, &config.proxy_groups);
        }
    });
}

async fn setup_server_chooser(
    config: Config,
    dns_client: DnsClient,
    show_stats: bool,
) -> (ServerChooser, JoinHandle<Result<()>>) {
    let chooser = ServerChooser::new(config, dns_client, show_stats).await;
    let chooser_clone = chooser.clone();
    let handle = tokio::task::spawn(async move {
        chooser_clone
            .run_background_tasks()
            .instrument(trace_span!("ServerChooser.run_background_tasks"))
            .await
            .map_err(|error| Error::other(format!("server chooser failed: {error}")))
    });
    (chooser, handle)
}

async fn run_network_change_handler(
    mut rx: mpsc::UnboundedReceiver<()>,
    server_chooser: ServerChooser,
    udp_manager: UdpManager,
    dns_setup: Arc<parking_lot::Mutex<DNSSetup>>,
) {
    const DEBOUNCE_DURATION: std::time::Duration = std::time::Duration::from_secs(5);
    const STARTUP_GRACE_PERIOD: std::time::Duration = std::time::Duration::from_secs(10);

    // Skip initial network events fired by SCDynamicStore/Netlink at startup
    tokio::time::sleep(STARTUP_GRACE_PERIOD).await;
    while rx.try_recv().is_ok() {}

    while let Some(()) = rx.recv().await {
        // Debounce: wait and drain any additional events
        loop {
            tokio::select! {
                _ = tokio::time::sleep(DEBOUNCE_DURATION) => break,
                result = rx.recv() => {
                    if result.is_none() {
                        return;
                    }
                }
            }
        }

        tracing::info!("Network change detected, reapplying DNS and resetting all connections");
        let dns_setup_clone = dns_setup.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || {
            dns_setup_clone.lock().reapply();
        })
        .await
        {
            tracing::error!(?e, "failed to reapply DNS after network change");
        }
        server_chooser.reset_all();
        udp_manager.write().clear();
        tracing::info!("Connection reset completed");
    }
}

async fn wait_for_handle(handle: Option<JoinHandle<()>>, task_name: &str) -> Result<()> {
    match handle {
        Some(handle) => match handle.await {
            Ok(()) => Err(Error::other(format!(
                "{task_name} task stopped unexpectedly"
            ))),
            Err(error) => Err(Error::other(format!("{task_name} task failed: {error}"))),
        },
        None => pending::<Result<()>>().await,
    }
}

async fn wait_for_result_handle(handle: JoinHandle<Result<()>>, task_name: &str) -> Result<()> {
    match handle.await {
        Ok(Ok(())) => Err(Error::other(format!(
            "{task_name} task stopped unexpectedly"
        ))),
        Ok(Err(error)) => Err(Error::new(
            error.kind(),
            format!("{task_name} task failed: {error}"),
        )),
        Err(error) => Err(Error::other(format!("{task_name} task failed: {error}"))),
    }
}

fn unexpected_server_stop(task_name: &str, result: Result<()>) -> Result<()> {
    match result {
        Ok(()) => Err(Error::other(format!("{task_name} stopped unexpectedly"))),
        Err(error) => Err(Error::new(
            error.kind(),
            format!("{task_name} failed: {error}"),
        )),
    }
}

#[cfg(target_arch = "x86_64")]
fn socket_addr_belong_to_user(addr: SocketAddr, uid: u32) -> Result<bool> {
    use sysconfig::SocketInfo;
    let user_socks: HashMap<i32, Vec<SocketInfo>> = sysconfig::list_user_proc_socks(uid)?;
    Ok(user_socks
        .values()
        .any(|sockets| sockets.iter().any(|s| s.local == addr)))
}

#[cfg(not(target_arch = "x86_64"))]
fn socket_addr_belong_to_user(_addr: SocketAddr, _uid: u32) -> Result<bool> {
    Ok(true)
}

pub(crate) async fn get_real_src_real_dest_and_host(
    session_port: u16,
    session_manager: &SessionManager,
    resolver: &RuleBasedDnsResolver,
    dns_client: &DnsClient,
    config: &Config,
) -> Result<(SocketAddr, SocketAddr, Address)> {
    let (real_src, real_dest) = match session_manager.get_by_port(session_port) {
        Some(s) => s,
        None => {
            error!("session manager not found port");
            return Err(Error::other("session manager not found port"));
        }
    };

    trace!(src = ?real_src, dest = ?real_dest, "get real src and dest");
    let is_fake = in_tun(real_dest.ip(), config);
    if !is_fake && !in_tun(real_src.ip(), config) {
        return Err(Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid TUN source: {real_src}"),
        ));
    }
    let (sock_addr, host) =
        resolve_relay_destination(real_dest, is_fake, resolver, dns_client).await?;
    Ok((real_src, sock_addr, host))
}

fn in_tun(ip: IpAddr, config: &Config) -> bool {
    match ip {
        IpAddr::V4(ip) => config.tun_cidr.contains_addr(&ip),
        IpAddr::V6(ip) => config.tun_ipv6.is_some_and(|cidr| cidr.contains_addr(&ip)),
    }
}

async fn resolve_relay_destination(
    real_dest: SocketAddr,
    is_fake: bool,
    resolver: &RuleBasedDnsResolver,
    dns_client: &DnsClient,
) -> Result<(SocketAddr, Address)> {
    let ip = real_dest.ip();
    let host = if is_fake {
        let domain = resolver.lookup_ip(ip).ok_or_else(|| {
            Error::new(
                std::io::ErrorKind::InvalidData,
                format!("no host found for tun ip: {ip}"),
            )
        })?;
        Address::DomainNameAddress(domain, real_dest.port())
    } else {
        Address::SocketAddress(real_dest)
    };

    trace!(dest_host = ?host, "new relay connection");

    let sock_addr = match dns_client
        .lookup_for_destination(&host, ip)
        .instrument(tracing::trace_span!("lookup_address", ?host))
        .await
    {
        Ok(a) => a,
        Err(e) => {
            error!(?e, ?host, "error resolve dns");
            return Err(Error::other(format!("resolve dns error: {host}")));
        }
    };

    trace!(ip = ?ip, host = ?host, "lookup host");
    Ok((sock_addr, host))
}

fn bind_relay_listener(addr: SocketAddr) -> Result<TcpListener> {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

#[cfg(target_os = "linux")]
fn get_original_addr_from_socket(conn: &TcpStream) -> Result<SocketAddr> {
    use nix::sys::socket::{
        getsockopt,
        sockopt::{Ip6tOriginalDst, OriginalDst},
    };
    let local = conn.local_addr()?;
    let target = match local {
        SocketAddr::V4(_) => {
            let raw = getsockopt(conn, OriginalDst)?;
            SocketAddr::from((
                raw.sin_addr.s_addr.to_ne_bytes(),
                u16::from_be(raw.sin_port),
            ))
        }
        SocketAddr::V6(_) => {
            let raw = getsockopt(conn, Ip6tOriginalDst)?;
            SocketAddr::V6(std::net::SocketAddrV6::new(
                raw.sin6_addr.s6_addr.into(),
                u16::from_be(raw.sin6_port),
                u32::from_be(raw.sin6_flowinfo),
                raw.sin6_scope_id,
            ))
        }
    };
    if target.ip() == local.ip() && target.port() == local.port() {
        return Err(Error::new(
            std::io::ErrorKind::InvalidData,
            "connection was not redirected",
        ));
    }
    Ok(target)
}

#[cfg(not(target_os = "linux"))]
fn get_original_addr_from_socket(_conn: &TcpStream) -> Result<SocketAddr> {
    Err(Error::new(
        std::io::ErrorKind::Unsupported,
        "redir_mode requires Linux",
    ))
}

#[cfg(test)]
mod dual_stack_tests {
    use super::*;
    #[cfg(all(target_os = "linux", feature = "integration-tests"))]
    #[tokio::test]
    #[ignore = "run tests/redir.sh in an isolated Linux network namespace"]
    async fn redir_original_destination() {
        assert_eq!(
            std::env::var("SEEKER_REDIR_NETNS").as_deref(),
            Ok("isolated")
        );
        let v4 = bind_relay_listener("0.0.0.0:0".parse().unwrap()).unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = bind_relay_listener((std::net::Ipv6Addr::UNSPECIFIED, port).into()).unwrap();
        let mut rules = sysconfig::IptablesSetup::new(port, "198.18.0.0/15".into())
            .with_ipv6("fd00:1234::1".parse().unwrap());
        rules.start().unwrap();
        for (listener, dest) in [(v4, "198.18.1.2:8080"), (v6, "[fd00:1234::1234]:8081")] {
            let dest: SocketAddr = dest.parse().unwrap();
            let peer = tokio::process::Command::new("ip")
                .args(["netns", "exec", "client", "python3", "-c"])
                .arg(
                    r#"
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), 5) as stream:
    assert stream.recv(2, socket.MSG_WAITALL) == b'ok'
"#,
                )
                .arg(dest.ip().to_string())
                .arg(dest.port().to_string())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let (mut stream, _) = timeout(std::time::Duration::from_secs(8), listener.accept())
                .await
                .expect("REDIRECT did not forward the client SYN")
                .unwrap();
            assert_eq!(get_original_addr_from_socket(&stream).unwrap(), dest);
            tokio::io::AsyncWriteExt::write_all(&mut stream, b"ok")
                .await
                .unwrap();
            assert!(peer.wait_with_output().await.unwrap().status.success());
        }
        drop(rules);
        for program in ["iptables", "ip6tables"] {
            let output = std::process::Command::new(program)
                .args(["-t", "nat", "-S", "PREROUTING"])
                .output()
                .unwrap();
            assert!(output.status.success());
            assert!(!String::from_utf8_lossy(&output.stdout).contains("REDIRECT"));
        }
    }

    #[tokio::test]
    async fn ipv6_listener_shares_port_with_ipv4() {
        let v4 = bind_relay_listener("0.0.0.0:0".parse().unwrap()).unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = bind_relay_listener((std::net::Ipv6Addr::UNSPECIFIED, port).into()).unwrap();
        for (listener, ip) in [
            (v4, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            (v6, IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
        ] {
            let client = TcpStream::connect(SocketAddr::new(ip, port)).await.unwrap();
            let (server, peer) = listener.accept().await.unwrap();
            assert_eq!(peer.ip(), ip);
            assert_eq!(server.local_addr().unwrap(), client.peer_addr().unwrap());
            #[cfg(target_os = "linux")]
            assert!(get_original_addr_from_socket(&server).is_err());
        }
    }
}
