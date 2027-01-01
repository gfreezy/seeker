pub mod icmp;
pub mod tun_device;

use crate::icmp::parse_icmp_echo_request;
use crate::tun_device::TunDevice;
use bitvec::vec::BitVec;
use object_pool::{Pool, ReusableOwned};
use parking_lot::RwLock;
use route_manager::{Route, RouteManager};
use smoltcp::wire::{
    IpAddress, IpCidr, IpProtocol, Ipv4Cidr, Ipv4Packet, Ipv6Cidr, Ipv6Packet, TcpPacket, UdpPacket,
};
use std::collections::HashMap;
use std::io::Result;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::SystemTime;

pub use icmp::IcmpEchoRequest;

#[derive(Default, Clone)]
pub struct IcmpChannels {
    pub v4: Option<crossbeam_channel::Sender<IcmpEchoRequest>>,
    pub v6: Option<crossbeam_channel::Sender<IcmpEchoRequest<Ipv6Addr>>>,
}

const BEGIN_PORT: u16 = 50000;
const END_PORT: u16 = 60000;
const EXPIRE_SECONDS: u64 = 24 * 60 * 60;

pub struct NatJoinHandle {
    handle: Option<JoinHandle<()>>,
    should_quit: Arc<AtomicBool>,
    tun: TunDevice,
}

impl NatJoinHandle {
    pub fn is_finished(&self) -> bool {
        self.handle
            .as_ref()
            .map(|h| h.is_finished())
            .unwrap_or(false)
    }
}

impl Drop for NatJoinHandle {
    fn drop(&mut self) {
        self.should_quit.store(true, Ordering::Relaxed);
        self.tun.trigger_interrupt().expect("trigger interrupt");
        if let Some(handle) = self.handle.take() {
            handle.join().expect("quit nat join handle");
        }
        tracing::info!("nat join handle dropped");
    }
}

/// Rewrite the transport header and return the addresses for the IP header.
/// Both directions use the same session and transport pseudo-header logic.
fn translate_transport(
    protocol: IpProtocol,
    src: IpAddr,
    dst: IpAddr,
    relay: SocketAddr,
    sessions: &RwLock<InnerSessionManager>,
    payload: &mut [u8],
) -> Option<(IpAddr, IpAddr)> {
    macro_rules! rewrite {
        ($ty:ident) => {{
            let mut packet = $ty::new_checked(payload).ok()?;
            let from = SocketAddr::new(src, packet.src_port());
            let to = SocketAddr::new(dst, packet.dst_port());
            let (new_src, new_dst) = if from == relay {
                let manager = sessions.read();
                let assoc = manager.get_by_port(to.port())?;
                if assoc.dest_addr != dst || assoc.protocol != protocol {
                    return None;
                }
                (
                    SocketAddr::new(assoc.dest_addr, assoc.dest_port),
                    SocketAddr::new(assoc.src_addr, assoc.src_port),
                )
            } else {
                let mut manager = sessions.write();
                let port =
                    manager.get_or_create_session(protocol, src, from.port(), dst, to.port());
                manager.update_activity_for_port(port);
                (SocketAddr::new(dst, port), relay)
            };
            packet.set_src_port(new_src.port());
            packet.set_dst_port(new_dst.port());
            packet.fill_checksum(
                &IpAddress::from(new_src.ip()),
                &IpAddress::from(new_dst.ip()),
            );
            Some((new_src.ip(), new_dst.ip()))
        }};
    }
    match protocol {
        IpProtocol::Udp => rewrite!(UdpPacket),
        IpProtocol::Tcp => rewrite!(TcpPacket),
        _ => None,
    }
}

fn translate_packet(
    buf: &mut [u8],
    relay: (Ipv4Addr, Option<Ipv6Addr>),
    port: u16,
    sessions: &RwLock<InnerSessionManager>,
    icmp: Option<&IcmpChannels>,
) -> Option<()> {
    match buf.first()? >> 4 {
        4 => {
            let mut packet = Ipv4Packet::new_checked(&mut *buf).ok()?;
            let dst = packet.dst_addr();
            if dst == relay.0
                || dst.is_broadcast()
                || dst.is_multicast()
                || packet.more_frags()
                || packet.frag_offset() != 0
            {
                return None;
            }
            if packet.next_header() == IpProtocol::Icmp {
                if let Some(tx) = icmp.and_then(|channels| channels.v4.as_ref())
                    && let Some(request) = parse_icmp_echo_request(buf)
                {
                    let _ = tx.send(request);
                }
                return None;
            }
            let (IpAddr::V4(src), IpAddr::V4(dst)) = translate_transport(
                packet.next_header(),
                packet.src_addr().into(),
                dst.into(),
                SocketAddr::new(relay.0.into(), port),
                sessions,
                packet.payload_mut(),
            )?
            else {
                return None;
            };
            packet.set_src_addr(src);
            packet.set_dst_addr(dst);
            packet.fill_checksum();
        }
        6 => {
            let relay = relay.1?;
            let mut packet = Ipv6Packet::new_checked(&mut *buf).ok()?;
            let dst = packet.dst_addr();
            if dst == relay || dst.is_multicast() || dst.is_unspecified() {
                return None;
            }
            if packet.next_header() == IpProtocol::Icmpv6 {
                if let Some(tx) = icmp.and_then(|channels| channels.v6.as_ref())
                    && let Some(request) = icmp::parse_icmpv6_echo_request(buf)
                {
                    let _ = tx.send(request);
                }
                return None;
            }
            let (IpAddr::V6(src), IpAddr::V6(dst)) = translate_transport(
                packet.next_header(),
                packet.src_addr().into(),
                dst.into(),
                SocketAddr::new(relay.into(), port),
                sessions,
                packet.payload_mut(),
            )?
            else {
                return None;
            };
            packet.set_src_addr(src);
            packet.set_dst_addr(dst);
        }
        _ => return None,
    }
    Some(())
}

/// Run NAT without ICMP support (backward compatible).
pub fn run_nat(
    tun_name: &str,
    tun_ip: Ipv4Addr,
    tun_cidr: Ipv4Cidr,
    relay_port: u16,
    addition_cidrs: &[Ipv4Cidr],
    queue_number: usize,
    threads_per_queue: usize,
) -> Result<(SessionManager, NatJoinHandle)> {
    run_nat_with_icmp(
        tun_name,
        tun_ip,
        tun_cidr,
        relay_port,
        addition_cidrs,
        queue_number,
        threads_per_queue,
        None,
    )
}

/// Run NAT with optional ICMP channel support.
///
/// # Arguments
/// * `icmp_request_tx` - Optional channel for sending ICMP Echo Requests to external handler.
///   Replies are handled directly by the kernel (not routed through TUN).
#[allow(clippy::too_many_arguments)]
pub fn run_nat_with_icmp(
    tun_name: &str,
    tun_ip: Ipv4Addr,
    tun_cidr: Ipv4Cidr,
    relay_port: u16,
    addition_cidrs: &[Ipv4Cidr],
    queue_number: usize,
    threads_per_queue: usize,
    icmp_request_tx: Option<crossbeam_channel::Sender<IcmpEchoRequest>>,
) -> Result<(SessionManager, NatJoinHandle)> {
    let routes: Vec<_> = addition_cidrs.iter().copied().map(IpCidr::Ipv4).collect();
    run_dual_stack_nat(
        tun_name,
        tun_ip,
        tun_cidr,
        None,
        relay_port,
        &routes,
        queue_number,
        threads_per_queue,
        IcmpChannels {
            v4: icmp_request_tx,
            v6: None,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_dual_stack_nat(
    tun_name: &str,
    tun_ip: Ipv4Addr,
    tun_cidr: Ipv4Cidr,
    tun_ipv6: Option<Ipv6Cidr>,
    relay_port: u16,
    addition_cidrs: &[IpCidr],
    queue_number: usize,
    threads_per_queue: usize,
    icmp_channels: IcmpChannels,
) -> Result<(SessionManager, NatJoinHandle)> {
    const BUF_SIZE: usize = 2000;

    // Both families share the device, queues and session port allocator.
    let netmask = tun_cidr.prefix_len();
    let tun = TunDevice::new_with_ipv4(tun_name, tun_ip, netmask, None)?;
    if let Some(cidr) = tun_ipv6 {
        tun.add_ipv6_address(cidr.address(), cidr.prefix_len())?;
    }
    let device_name = tun.name()?;
    tracing::info!(tun_name = %device_name, "TUN device created");

    // Enable the device
    tun.set_enabled(true)?;

    // Handle additional CIDRs routing using route_manager
    if addition_cidrs
        .iter()
        .any(|c| matches!(c, IpCidr::Ipv4(_)) || tun_ipv6.is_some())
    {
        let mut route_manager = RouteManager::new()
            .map_err(|e| std::io::Error::other(format!("Failed to create route manager: {e}")))?;

        for additional_cidr in addition_cidrs {
            let network_addr: IpAddr = additional_cidr.address().into();
            let route = Route::new(network_addr, additional_cidr.prefix_len())
                .with_if_name(device_name.clone());
            let route = match network_addr {
                IpAddr::V4(_) => route.with_gateway(tun_ip.into()),
                IpAddr::V6(_) if tun_ipv6.is_some() => route,
                IpAddr::V6(_) => continue,
            };

            if let Err(e) = route_manager.add(&route) {
                tracing::warn!("Failed to add route for CIDR {}: {}", additional_cidr, e);
            } else {
                tracing::info!(
                    "Added route for CIDR {} on {}",
                    additional_cidr,
                    device_name
                );
            }
        }
    }

    let relay_addr = (tun_ip, tun_ipv6.map(|v| v.address()));

    let session_manager = Arc::new(RwLock::new(InnerSessionManager::new(BEGIN_PORT, END_PORT)));
    let session_manager_clone = session_manager.clone();

    // Create atomic bool to control shutdown
    let should_quit = Arc::new(AtomicBool::new(false));
    let should_quit_clone = should_quit.clone();

    // 创建内存池
    let pool = Arc::new(Pool::new(100, || vec![0u8; BUF_SIZE]));

    // 创建通道用于发送和接收数据包
    let (tx, rx) = crossbeam_channel::unbounded();
    let (processed_tx, processed_rx) = crossbeam_channel::unbounded::<ReusableOwned<Vec<u8>>>();

    // Log ICMP support status
    if icmp_channels.v4.is_some() || icmp_channels.v6.is_some() {
        tracing::info!("ICMP channel support enabled (direct reply mode)");
    }

    let queue_num = if cfg!(target_os = "linux") {
        queue_number.max(1)
    } else {
        1
    };

    let mut tun_queues = (0..(queue_num - 1))
        .map(|_| tun.new_queue())
        .collect::<Result<Vec<_>>>()?;
    tun_queues.push(tun.clone());
    // 创建处理线程
    let num_workers = queue_num * threads_per_queue;
    let workers: Vec<_> = (0..num_workers)
        .map(|i| {
            let rx = rx.clone();
            let processed_tx = processed_tx.clone();
            let sm = session_manager.clone();
            let should_quit = should_quit_clone.clone();
            let icmp_tx = icmp_channels.clone();
            thread::Builder::new()
                .name(format!("tun-nat-worker-{i}"))
                .spawn(move || {
                    process_packets(
                        rx,
                        processed_tx,
                        sm,
                        relay_addr,
                        relay_port,
                        should_quit,
                        icmp_tx,
                    );
                })
                .expect("Failed to spawn worker thread")
        })
        .collect();

    // 从 tun 读取数据
    let mut read_handles = Vec::with_capacity(queue_num);
    let mut write_handles = Vec::with_capacity(queue_num);

    for (i, tun_queue) in tun_queues.iter().enumerate() {
        let pool_clone = pool.clone();
        let tx_clone = tx.clone();
        let mut tun_clone = tun_queue.clone();
        let should_quit_read = should_quit_clone.clone();

        // Read thread for each queue
        let read_handle = thread::Builder::new()
            .name(format!("tun-nat-read-{i}"))
            .spawn(move || {
                // println!("Start tun-nat-read-{i} thread.");
                loop {
                    if should_quit_read.load(Ordering::Relaxed) {
                        break;
                    }
                    let mut buf = pool_clone.pull_owned(|| vec![0; BUF_SIZE]);
                    // 从 pool 取出的 buf 不确定是多少，需要重新设置长度。因为 pool 里面的 buf 固定是 2000，所以这里 unsafe 设置长度是 safe 的。
                    unsafe {
                        buf.set_len(BUF_SIZE);
                    }
                    let size = match tun_clone.read(&mut buf) {
                        Ok(0) => {
                            eprintln!("tun read return 0, exit now");
                            break;
                        }
                        Ok(size) => size,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                            continue;
                        }
                        Err(e) => {
                            eprintln!("tun read error: {e:?}");
                            continue;
                        }
                    };

                    // 从 tun 读取到的 buf 长度是确定的，所以这里 unsafe 设置长度是 safe 的。
                    unsafe {
                        buf.set_len(size);
                    }
                    if let Err(e) = tx_clone.send(buf) {
                        eprintln!("Failed to send packet to worker: {e:?}");
                    }
                }

                drop(tx_clone); // 关闭发送端，通知所有工作线程退出

                // println!("Exit tun-nat-read-{i} thread.");
            })
            .expect("Failed to spawn read thread");

        read_handles.push(read_handle);

        // Write thread for each queue
        let processed_rx_clone = processed_rx.clone();
        let mut tun_clone = tun_queue.clone();
        let should_quit_write = should_quit_clone.clone();

        let write_handle = thread::Builder::new()
            .name(format!("tun-nat-write-{i}"))
            .spawn(move || {
                loop {
                    if should_quit_write.load(Ordering::Relaxed) {
                        break;
                    }

                    match processed_rx_clone.recv() {
                        Ok(processed_buf) => {
                            if let Err(err) = tun_clone.write(&processed_buf)
                                && err.kind() != std::io::ErrorKind::Interrupted
                            {
                                eprintln!("tun_nat: write packet error: {err:?}");
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
            .expect("Failed to spawn write thread");

        write_handles.push(write_handle);
    }

    // Main thread to join all worker, read, and write threads
    let handle = thread::Builder::new()
        .name("tun-nat-main".to_string())
        .spawn(move || {
            for worker in workers {
                worker.join().expect("Failed to join worker thread");
            }

            for read_handle in read_handles {
                read_handle.join().expect("Failed to join read thread");
            }

            for write_handle in write_handles {
                write_handle.join().expect("Failed to join write thread");
            }

            // println!("All tun-nat threads have exited.");
        })
        .expect("Failed to spawn main thread");

    Ok((
        SessionManager {
            inner: session_manager_clone,
        },
        NatJoinHandle {
            handle: Some(handle),
            should_quit,
            tun,
        },
    ))
}

fn process_packets(
    rx: crossbeam_channel::Receiver<ReusableOwned<Vec<u8>>>,
    processed_tx: crossbeam_channel::Sender<ReusableOwned<Vec<u8>>>,
    session_manager: Arc<RwLock<InnerSessionManager>>,
    relay_addr: (Ipv4Addr, Option<Ipv6Addr>),
    relay_port: u16,
    should_quit: Arc<AtomicBool>,
    icmp_channels: IcmpChannels,
) {
    while !should_quit.load(Ordering::Relaxed) {
        let mut buf = match rx.recv() {
            Ok(buf) => buf,
            Err(_) => break,
        };
        if translate_packet(
            &mut buf,
            relay_addr,
            relay_port,
            &session_manager,
            Some(&icmp_channels),
        )
        .is_none()
        {
            continue;
        }
        if let Err(e) = processed_tx.send(buf) {
            eprintln!("Failed to send processed packet back: {e:?}");
        }
    }
}

pub struct Association {
    protocol: IpProtocol,
    pub src_addr: IpAddr,
    pub src_port: u16,
    pub dest_addr: IpAddr,
    pub dest_port: u16,
    last_activity_ts: u64,
    recycling: bool,
}

#[derive(Clone)]
pub struct SessionManager {
    inner: Arc<RwLock<InnerSessionManager>>,
}

impl SessionManager {
    pub fn get_by_port(&self, port: u16) -> Option<(SocketAddr, SocketAddr)> {
        let inner = self.inner.read();
        inner.map.get(&port).map(|assoc| {
            (
                SocketAddr::new(assoc.src_addr, assoc.src_port),
                SocketAddr::new(assoc.dest_addr, assoc.dest_port),
            )
        })
    }

    pub fn update_activity_for_port(&self, port: u16) -> bool {
        self.inner.write().update_activity_for_port(port)
    }

    pub fn recycle_port(&self, port: u16) {
        self.inner.write().recycle_port(port);
    }

    pub fn reset(&self) {
        self.inner.write().reset();
    }
}

struct InnerSessionManager {
    map: HashMap<u16, Association>,
    reverse_map: HashMap<(IpProtocol, IpAddr, u16, IpAddr, u16), u16>,
    begin_port: u16,
    next_index: u16,
    available_ports: BitVec,
}

impl InnerSessionManager {
    pub fn new(begin_port: u16, end_port: u16) -> Self {
        let range = (end_port - begin_port) as usize;
        let mut ports = BitVec::with_capacity(range);
        ports.resize(range, true);

        InnerSessionManager {
            map: HashMap::new(),
            reverse_map: HashMap::new(),
            available_ports: ports,
            next_index: 0,
            begin_port,
        }
    }

    fn fetch_next_available_port(&mut self) -> u16 {
        let mut looped = false;
        let index = loop {
            if let Some(i) = self
                .available_ports
                .iter()
                .skip(self.next_index as usize)
                .position(|p| *p)
            {
                break i;
            } else if looped {
                panic!("no available port");
            } else {
                self.next_index = 0;
                looped = true;
            }
        };
        let real_index = self.next_index + index as u16;
        self.available_ports.set(real_index as usize, false);
        self.next_index = real_index + 1;
        real_index + self.begin_port
    }

    pub fn get_by_port(&self, port: u16) -> Option<&Association> {
        self.map.get(&port)
    }

    pub fn update_activity_for_port(&mut self, port: u16) -> bool {
        if let Some(assoc) = self.map.get_mut(&port) {
            // if `recycling` is true, the port is marked recycle. We shouldn't update activity ts.
            if !assoc.recycling {
                assoc.last_activity_ts = now();
                tracing::debug!(
                    "update port: {:?}, addr: {:?}, last_activity_ts: {}",
                    port,
                    (
                        assoc.src_addr,
                        assoc.src_port,
                        assoc.dest_addr,
                        assoc.dest_port,
                    ),
                    assoc.last_activity_ts
                );
                return true;
            }
        } else {
            eprintln!("update_activity_or_port: port {port} not exists");
        }
        self.clear_expired();
        false
    }

    pub fn recycle_port(&mut self, port: u16) {
        if let Some(assoc) = self.map.get_mut(&port) {
            // we have 30 seconds to clean the connection.
            assoc.last_activity_ts = now() - EXPIRE_SECONDS + 30;
            assoc.recycling = true;
            tracing::debug!(
                "recycle port: {:?}, addr: {:?}, last_activity_ts: {}",
                port,
                (
                    assoc.src_addr,
                    assoc.src_port,
                    assoc.dest_addr,
                    assoc.dest_port,
                ),
                assoc.last_activity_ts
            );
        } else {
            tracing::warn!("recycle_port: port {} not exists", port);
        }
        self.clear_expired();
    }

    fn reset(&mut self) {
        tracing::info!(
            "resetting session manager, clearing {} sessions",
            self.map.len()
        );
        self.map.clear();
        self.reverse_map.clear();
        self.available_ports.fill(true);
        self.next_index = 0;
    }

    pub fn get_or_create_session(
        &mut self,
        protocol: IpProtocol,
        src_addr: IpAddr,
        src_port: u16,
        dest_addr: IpAddr,
        dest_port: u16,
    ) -> u16 {
        if let Some(port) = self
            .reverse_map
            .get(&(protocol, src_addr, src_port, dest_addr, dest_port))
        {
            return *port;
        }

        // Clean up expired sessions before allocating a new port
        self.clear_expired();

        let port = self.fetch_next_available_port();

        let now = now();
        self.map.insert(
            port,
            Association {
                protocol,
                src_addr,
                src_port,
                dest_addr,
                dest_port,
                last_activity_ts: now,
                recycling: false,
            },
        );
        self.reverse_map
            .insert((protocol, src_addr, src_port, dest_addr, dest_port), port);

        tracing::debug!(
            "insert port: {:?}, addr: {:?}",
            port,
            (src_addr, src_port, dest_addr, dest_port,)
        );
        port
    }

    fn clear_expired(&mut self) {
        let now = now();
        let map = &mut self.map;
        let reverse_map = &mut self.reverse_map;
        let available_ports = &mut self.available_ports;
        let begin_port = self.begin_port;
        map.retain(|port, assoc| {
            // when sleeping on Mac m1, subtract with overflow happens.
            let retain = now.wrapping_sub(assoc.last_activity_ts) < EXPIRE_SECONDS;
            if !retain {
                tracing::debug!(
                    "remove port: {:?}, addr: {:?}, last_activity_ts: {}",
                    port,
                    (
                        assoc.src_addr,
                        assoc.src_port,
                        assoc.dest_addr,
                        assoc.dest_port,
                    ),
                    assoc.last_activity_ts
                );
                reverse_map.remove(&(
                    assoc.protocol,
                    assoc.src_addr,
                    assoc.src_port,
                    assoc.dest_addr,
                    assoc.dest_port,
                ));
                let idx = *port - begin_port;
                available_ports.set(idx as usize, true);
            }
            retain
        });
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[cfg(test)]
mod packet_tests {
    use super::*;

    #[test]
    fn ipv6_echo_requests_keep_ident_and_payload() {
        let sessions = RwLock::new(InnerSessionManager::new(50000, 50010));
        let (tx, rx) = crossbeam_channel::bounded(1);
        let channels = IcmpChannels {
            v6: Some(tx),
            ..Default::default()
        };
        let relay = (Ipv4Addr::LOCALHOST, Some(Ipv6Addr::LOCALHOST));
        let mut buf = [0u8; 51];
        buf[0] = 0x60;
        buf[5] = 11;
        buf[6] = 58;
        buf[7] = 64;
        buf[23] = 1;
        buf[39] = 2;
        buf[40] = 128;
        buf[44..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7]);
        assert!(translate_packet(&mut buf, relay, 1300, &sessions, Some(&channels)).is_none());
        let req = rx.try_recv().unwrap();
        assert_eq!(req.ident, 0x0102);
        assert_eq!(req.seq_no, 0x0304);
        assert_eq!(req.payload, [5, 6, 7]);
        buf[40] = 129;
        assert!(translate_packet(&mut buf, relay, 1300, &sessions, Some(&channels)).is_none());
        assert!(rx.is_empty());
    }

    #[test]
    fn ipv4_udp_round_trip_with_dual_stack_enabled() {
        let sessions = RwLock::new(InnerSessionManager::new(50000, 50010));
        let client = Ipv4Addr::new(10, 0, 0, 1);
        let target = Ipv4Addr::new(10, 0, 0, 10);
        let relay = (client, Some(Ipv6Addr::LOCALHOST));
        let mut buf = [0u8; 32];
        let mut ip = Ipv4Packet::new_unchecked(&mut buf[..]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(32);
        ip.set_next_header(IpProtocol::Udp);
        ip.set_src_addr(client);
        ip.set_dst_addr(target);
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp.set_len(12);
        udp.set_src_port(4000);
        udp.set_dst_port(53);
        udp.payload_mut().copy_from_slice(b"test");
        for (src, dst) in [(50000, 1300), (53, 4000)] {
            translate_packet(&mut buf, relay, 1300, &sessions, None).unwrap();
            let ip = Ipv4Packet::new_checked(&buf[..]).unwrap();
            assert!(ip.verify_checksum());
            assert_eq!((ip.src_addr(), ip.dst_addr()), (target, client));
            let udp = UdpPacket::new_checked(ip.payload()).unwrap();
            assert_eq!((udp.src_port(), udp.dst_port()), (src, dst));
            assert!(udp.verify_checksum(&target.into(), &client.into()));
            assert_eq!(udp.payload(), b"test");
            let mut ip = Ipv4Packet::new_unchecked(&mut buf[..]);
            ip.set_src_addr(client);
            ip.set_dst_addr(target);
            let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
            udp.set_src_port(1300);
            udp.set_dst_port(src);
        }
    }

    #[test]
    fn ipv6_tcp_and_udp_round_trip() {
        let sessions = RwLock::new(InnerSessionManager::new(50000, 50010));
        let client: Ipv6Addr = "fd12:3456::1".parse().unwrap();
        let target: Ipv6Addr = "fd12:3456::b00:a".parse().unwrap();
        let relay = (Ipv4Addr::LOCALHOST, Some(client));
        let mut ports = Vec::new();

        for protocol in [IpProtocol::Udp, IpProtocol::Tcp] {
            let mut buf = [0u8; 64];
            let mut ip = Ipv6Packet::new_unchecked(&mut buf[..]);
            ip.set_version(6);
            ip.set_src_addr(client);
            ip.set_dst_addr(target);
            ip.set_payload_len(24);
            ip.set_next_header(protocol);
            let body = ip.payload_mut();
            body[..2].copy_from_slice(&4000u16.to_be_bytes());
            body[2..4].copy_from_slice(&443u16.to_be_bytes());
            if protocol == IpProtocol::Udp {
                UdpPacket::new_unchecked(&mut *body).set_len(24);
            } else {
                TcpPacket::new_unchecked(&mut *body).set_header_len(20);
            }
            body[20..].copy_from_slice(b"test");
            assert!(translate_packet(&mut buf, (relay.0, None), 1300, &sessions, None).is_none());
            translate_packet(&mut buf, relay, 1300, &sessions, None).unwrap();
            let ip = Ipv6Packet::new_checked(&buf[..]).unwrap();
            assert_eq!((ip.src_addr(), ip.dst_addr()), (target, client));
            let session = u16::from_be_bytes(ip.payload()[..2].try_into().unwrap());
            ports.push(session);
            assert_eq!(&ip.payload()[2..4], &1300u16.to_be_bytes());
            verify_checksum(&ip);
            let mut ip = Ipv6Packet::new_unchecked(&mut buf[..]);
            ip.set_src_addr(client);
            ip.set_dst_addr(target);
            ip.payload_mut()[..2].copy_from_slice(&1300u16.to_be_bytes());
            ip.payload_mut()[2..4].copy_from_slice(&session.to_be_bytes());
            translate_packet(&mut buf, relay, 1300, &sessions, None).unwrap();
            let ip = Ipv6Packet::new_checked(&buf[..]).unwrap();
            assert_eq!((ip.src_addr(), ip.dst_addr()), (target, client));
            assert_eq!(&ip.payload()[..2], &443u16.to_be_bytes());
            assert_eq!(&ip.payload()[2..4], &4000u16.to_be_bytes());
            assert_eq!(&ip.payload()[20..], b"test");
            verify_checksum(&ip);
        }
        assert_ne!(ports[0], ports[1]);
    }

    fn verify_checksum(ip: &Ipv6Packet<&[u8]>) {
        let src = IpAddress::Ipv6(ip.src_addr());
        let dst = IpAddress::Ipv6(ip.dst_addr());
        match ip.next_header() {
            IpProtocol::Tcp => assert!(
                TcpPacket::new_checked(ip.payload())
                    .unwrap()
                    .verify_checksum(&src, &dst)
            ),
            IpProtocol::Udp => assert!(
                UdpPacket::new_checked(ip.payload())
                    .unwrap()
                    .verify_checksum(&src, &dst)
            ),
            _ => unreachable!(),
        }
    }

    #[test]
    fn malformed_or_unmatched_packets_are_dropped() {
        let sessions = RwLock::new(InnerSessionManager::new(50000, 50010));
        let relay = (Ipv4Addr::LOCALHOST, Some(Ipv6Addr::LOCALHOST));
        let mut buf = [0u8; 48];
        buf[0] = 0x60;
        buf[6] = 17;
        buf[39] = 2;
        for len in 0..=48 {
            assert!(translate_packet(&mut buf[..len], relay, 1300, &sessions, None).is_none());
        }
        buf[5] = 8;
        let mut udp = UdpPacket::new_unchecked(&mut buf[40..]);
        udp.set_len(8);
        udp.set_src_port(1300);
        udp.set_dst_port(50000);
        buf[23] = 1;
        assert!(translate_packet(&mut buf, relay, 1300, &sessions, None).is_none());
        assert!(sessions.read().map.is_empty());
    }
}
