//! ICMP relay module for transparent proxy.
//!
//! This module handles ICMP Echo Request forwarding:
//! 1. Receives ICMP Echo Requests from tun_nat via channel
//! 2. Resolves fake IP -> domain -> real IP
//! 3. Sends actual ICMP ping to real IP via raw socket
//! 4. The reply is delivered directly by the kernel to the original ping process
//!
//! Note: Replies come from the real IP, not the fake IP.

use crate::dns_client::DnsClient;
use dnsserver::resolver::RuleBasedDnsResolver;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tun_nat::IcmpEchoRequest;

/// ICMP Relay handles the actual ping forwarding.
pub struct IcmpRelay {
    handle: JoinHandle<()>,
}

impl IcmpRelay {
    /// Keep independent sockets: lack of raw IPv6 support must not disable IPv4.
    pub fn start<A: Copy + Into<IpAddr> + Send + 'static>(
        local_ip: A,
        resolver: RuleBasedDnsResolver,
        dns_client: DnsClient,
    ) -> std::io::Result<(Self, crossbeam_channel::Sender<IcmpEchoRequest<A>>)> {
        let (domain, protocol) = match local_ip.into() {
            IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4),
            IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6),
        };
        let send_socket = Arc::new(Socket::new(domain, Type::RAW, Some(protocol))?);
        let (request_tx, request_rx) = crossbeam_channel::unbounded();

        // Convert crossbeam receiver to tokio mpsc
        let (tx, rx) = mpsc::unbounded_channel();

        // Spawn a thread to bridge crossbeam -> tokio
        std::thread::Builder::new()
            .name("icmp-bridge".to_string())
            .spawn(move || {
                while let Ok(request) = request_rx.recv() {
                    if tx.send(request).is_err() {
                        break;
                    }
                }
            })?;

        let handle = tokio::spawn(Self::relay_loop(rx, dns_client, resolver, send_socket));

        tracing::info!("ICMP relay started (async, direct reply mode)");

        Ok((Self { handle }, request_tx))
    }

    async fn relay_loop<A: Copy + Into<IpAddr> + Send + 'static>(
        mut request_rx: mpsc::UnboundedReceiver<IcmpEchoRequest<A>>,
        dns_client: DnsClient,
        resolver: RuleBasedDnsResolver,
        send_socket: Arc<Socket>,
    ) {
        while let Some(request) = request_rx.recv().await {
            let dns_client = dns_client.clone();
            let send_socket = send_socket.clone();
            let resolver = resolver.clone();

            // Handle each request concurrently
            tokio::spawn(async move {
                Self::handle_request(request, dns_client, resolver, send_socket).await;
            });
        }
    }

    async fn handle_request<A: Copy + Into<IpAddr>>(
        request: IcmpEchoRequest<A>,
        dns_client: DnsClient,
        resolver: RuleBasedDnsResolver,
        send_socket: Arc<Socket>,
    ) {
        let fake = request.dst_ip.into();
        let Some(domain) = resolver.lookup_ip(fake).filter(|s| !s.is_empty()) else {
            return;
        };
        let target = config::Address::DomainNameAddress(domain, 0);
        let Ok(dest_addr) = dns_client.lookup_for_destination(&target, fake).await else {
            return;
        };
        let real_ip = dest_addr.ip();
        if fake.is_ipv6() != real_ip.is_ipv6() {
            return;
        }
        let icmp_packet = build_icmp_echo_request(
            real_ip.is_ipv6(),
            request.ident,
            request.seq_no,
            &request.payload,
        );
        // Send via blocking task since socket2 is sync
        let result = tokio::task::spawn_blocking(move || {
            send_socket.send_to(&icmp_packet, &dest_addr.into())
        })
        .await;

        match result {
            Ok(Ok(sent)) => {
                tracing::debug!(
                    "ICMP relay: sent {} bytes to {} (ident={}, seq={})",
                    sent,
                    real_ip,
                    request.ident,
                    request.seq_no
                );
            }
            Ok(Err(e)) => {
                tracing::error!("ICMP relay: failed to send to {}: {}", real_ip, e);
            }
            Err(e) => {
                tracing::error!("ICMP relay: spawn_blocking failed: {}", e);
            }
        }
    }
}

impl Drop for IcmpRelay {
    fn drop(&mut self) {
        self.handle.abort();
        tracing::info!("ICMP relay stopped");
    }
}

/// Build an ICMP Echo Request packet (without IP header - kernel adds it)
fn build_icmp_echo_request(ipv6: bool, ident: u16, seq_no: u16, payload: &[u8]) -> Vec<u8> {
    let len = 8 + payload.len();
    let mut packet = vec![0u8; len];

    packet[0] = if ipv6 { 128 } else { 8 };
    packet[4..6].copy_from_slice(&ident.to_be_bytes());
    packet[6..8].copy_from_slice(&seq_no.to_be_bytes());
    packet[8..].copy_from_slice(payload);
    // On ICMPv6 raw sockets the kernel includes its chosen source in
    // the pseudo-header and fills the checksum before transmission.
    if !ipv6 {
        let checksum = calc_checksum(&packet);
        packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    }
    packet
}

fn calc_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;

    while i < data.len() {
        let word = if i + 1 < data.len() {
            ((data[i] as u32) << 8) | (data[i + 1] as u32)
        } else {
            (data[i] as u32) << 8
        };
        sum = sum.wrapping_add(word);
        i += 2;
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    !sum as u16
}

#[test]
fn ipv6_echo_header_leaves_checksum_to_kernel() {
    assert_eq!(
        build_icmp_echo_request(true, 0x1234, 0x5678, b"abc"),
        b"\x80\x00\x00\x00\x12\x34\x56\x78abc"
    );
    assert_eq!(
        calc_checksum(&build_icmp_echo_request(false, 1, 2, b"abc")),
        0
    );
}
