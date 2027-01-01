#![type_length_limit = "2374570"]
#[macro_use]
mod macros;
mod api_server;
mod config_encryptor;
mod config_watcher;
mod dns_client;
#[cfg(all(test, feature = "integration-tests"))]
mod dual_stack_tests;
mod group_servers_chooser;
mod hy2_pool;
mod icmp_relay;
mod logger;
mod network_monitor;
mod probe_connectivity;
mod proxy_client;
mod proxy_connection;
mod proxy_tcp_stream;
mod proxy_udp_socket;
mod relay_tcp_stream;
mod relay_udp_socket;
mod server_chooser;
mod server_performance;
mod traffic;
mod upgrade;

use clap::{Parser, Subcommand};
use parking_lot::Mutex;
use std::env::current_dir;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::config_encryptor::encrypt_config_file;
use crate::config_watcher::watch_config;
use crate::logger::setup_logger;
use crate::proxy_client::ProxyClient;
use anyhow::{Context, bail};
use config::Config;
use crypto::CipherType;
use sysconfig::{DNSSetup, IpForward, IptablesSetup, get_current_dns, set_rlimit_no_file};
use tracing::Instrument;

const REDIR_LISTEN_PORT: u16 = 1300;

/// CLI program for a proxy
#[derive(Parser, Debug)]
#[clap(
    name = "Seeker",
    version,
    args_conflicts_with_subcommands = true,
    author = "gfreezy <gfreezy@gmail.com>",
    about = "Tun to Shadowsockets proxy. https://github.com/gfreezy/seeker"
)]
struct SeekerArgs {
    #[command(subcommand)]
    command: Option<SeekerCommand>,

    /// Set config file. The sample config at https://github.com/gfreezy/seeker/blob/master/sample_config.yml
    #[clap(short, long, value_name = "FILE")]
    config: Option<String>,

    /// URL to config
    #[clap(long, value_name = "CONFIG_URL")]
    config_url: Option<String>,

    /// Key for encryption/decryption
    #[clap(long, value_name = "KEY")]
    key: Option<String>,

    /// User id to proxy
    #[clap(short = 'u', long, value_name = "UID")]
    user_id: Option<u32>,

    /// Encrypt config file and output to terminal
    #[clap(long)]
    encrypt: bool,

    /// Log file
    #[clap(short = 'l', long, value_name = "PATH")]
    log: Option<String>,

    /// Write a trace log
    #[clap(short = 't', long)]
    trace: bool,

    /// Show connection stats
    #[clap(short = 's', long)]
    stats: bool,
}

#[derive(Subcommand, Debug)]
enum SeekerCommand {
    /// Download the latest GitHub release and replace this executable
    Upgrade,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = SeekerArgs::parse();
    if let Some(SeekerCommand::Upgrade) = args.command {
        return upgrade::upgrade();
    }
    eprint!("Starting.");
    let path = args.config.as_ref().map(String::as_ref);
    let key = args.key.as_ref().map(String::as_ref);
    let to_encrypt = args.encrypt;
    let to_trace = args.trace;
    let log_path = args.log;
    let _guard = setup_logger(log_path.as_deref(), to_trace)?;

    if to_encrypt {
        println!(
            "Encrypted content is as below:\n\n\n{}\n\n",
            encrypt_config_file(path, key)?
        );
        return Ok(());
    }
    let config_url = args.config_url;

    let config = load_config(path, config_url.as_deref(), get_current_dns(), key)?;

    // watch config file if path is provided
    let _watcher_handler = if let Some(p) = path {
        let config_clone = config.clone();
        let mut config_path = Path::new(p).to_path_buf();
        if !config_path.is_absolute() {
            config_path = current_dir()
                .expect("get current dir")
                .join(config_path)
                .canonicalize()
                .expect("canonicalize path");
        }
        let watch_path = config_path.clone();
        let path = config_path.to_str().expect("path to str").to_string();
        tracing::info!("start watching config file: {:?}", watch_path);
        let debouncer = watch_config(watch_path, move |e| {
            tracing::info!("config file changed, reload rules: {:?}", e);
            match load_config(Some(&path), None, vec![], None) {
                Ok(new_config) => {
                    config_clone
                        .rules
                        .replace_rules(new_config.rules.take_rules());
                    tracing::info!("Update rules success.");
                }
                Err(e) => {
                    tracing::error!(?e, "Reload config error");
                }
            }
        });
        Some(debouncer)
    } else {
        None
    };

    let dns = config
        .dns_listens
        .iter()
        .map(|addr| {
            let ip = addr
                .parse::<SocketAddr>()
                .with_context(|| format!("invalid dns_listens address: {addr}"))?
                .ip();
            Ok(match ip {
                std::net::IpAddr::V4(ip) if ip.is_unspecified() => "127.0.0.1".to_string(),
                std::net::IpAddr::V6(ip) if ip.is_unspecified() => "::1".to_string(),
                ip => ip.to_string(),
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let dns_setup = Arc::new(Mutex::new(DNSSetup::new(dns)));

    let uid = args.user_id;
    let show_stats = args.stats;
    let api_addr = config.api_addr.clone();

    eprint!(".");
    set_rlimit_no_file(10240)?;
    eprint!(".");
    let _ip_forward = if config.gateway_mode {
        // In gateway mode, dns server need be accessible from the network.
        Some(IpForward::new())
    } else {
        None
    };
    eprint!(".");
    // oneshot channel
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })
    .expect("Error setting Ctrl-C handler");

    {
        let cidr = config.tun_cidr.to_string();
        let redir_mode = config.redir_mode;
        let tun_ipv6 = config.tun_ipv6;
        let client = ProxyClient::new(config, uid, show_stats, dns_setup.clone())
            .instrument(tracing::trace_span!("ProxyClient.new"))
            .await;
        eprint!(".");

        dns_setup.lock().start();
        eprintln!("Started!");

        let mut _iptables_setup: Option<IptablesSetup> = None;
        if redir_mode {
            let mut setup = IptablesSetup::new(REDIR_LISTEN_PORT, cidr);
            if let Some(v6) = tun_ipv6 {
                setup = setup.with_ipv6(v6.address());
            }
            setup.start()?;
            _iptables_setup = Some(setup);
        }

        let api_server_handle = if let Some(ref api_addr) = api_addr {
            let addr: std::net::SocketAddr = api_addr.parse().expect("invalid api_addr");
            let chooser = client.server_chooser().clone();
            Some(tokio::spawn(api_server::run_api_server(addr, chooser)))
        } else {
            None
        };

        let run_result: anyhow::Result<()> = tokio::select! {
            result = client.run().instrument(tracing::trace_span!("ProxyClient.run")) => {
                result.context("Proxy client stopped with an error")
            },
            _ = rx.recv().instrument(tracing::trace_span!("Signal receiver")) => {
                println!("Received shutdown signal");
                Ok(())
            }
            result = async { api_server_handle.unwrap().await }, if api_server_handle.is_some() => {
                match result {
                    Ok(()) => Err(anyhow::anyhow!("API server stopped unexpectedly")),
                    Err(error) => Err(anyhow::anyhow!("API server task failed: {error}")),
                }
            },
        };
        hy2_pool::shutdown().await;
        run_result?;
    }

    println!("Stop server. Bye bye....");
    Ok(())
}

fn load_config(
    path: Option<&str>,
    url: Option<&str>,
    original_dns: Vec<String>,
    decrypt_key: Option<&str>,
) -> anyhow::Result<Config> {
    let mut c = match (path, url, decrypt_key) {
        (Some(p), ..) => Config::from_config_file(p).context("Load config from path error")?,
        (_, Some(url), Some(key)) => {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(5)))
                .build()
                .into();
            let ret = agent.get(url).call();
            let resp = match ret {
                Err(e) => {
                    return Err(anyhow::anyhow!("Load config from remote host error: {}", e));
                }
                Ok(resp) => resp,
            };
            let config = config_encryptor::decrypt_config(
                resp.into_body().into_reader(),
                CipherType::ChaCha20Ietf,
                key,
            )
            .context("Decrypt remote config error")?;
            Config::from_reader(config.as_slice()).context("Load Config error")?
        }
        _ => bail!("Parameters error"),
    };

    // If dns_servers is empty, use original dns servers.
    if c.dns_servers.is_empty() {
        for dns in original_dns {
            c.dns_servers
                .push(config::DnsServerAddr::UdpSocketAddr(SocketAddr::new(
                    dns.parse()?,
                    53,
                )));
        }
    }
    Ok(c)
}
