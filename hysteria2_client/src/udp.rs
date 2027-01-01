use crate::client::Hy2Client;
use crate::protocol::{UdpMessage, decode_udp_message, encode_udp_message};
use bytes::BytesMut;
use std::io::{self, Error, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use tracing::{debug, error};

// Bound incomplete packets if the network loses fragments.
#[derive(Default)]
struct Reassembly(std::collections::VecDeque<PartialPacket>);

struct PartialPacket {
    packet_id: u16,
    addr: config::Address,
    started: std::time::Instant,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    size: usize,
}

impl Reassembly {
    fn push(&mut self, mut msg: UdpMessage) -> Option<UdpMessage> {
        let count = usize::from(msg.fragment_count);
        let index = usize::from(msg.fragment_id);
        if index >= count {
            return None;
        }
        while self
            .0
            .front()
            .is_some_and(|p| p.started.elapsed() >= std::time::Duration::from_secs(5))
        {
            self.0.pop_front();
        }
        let position = self
            .0
            .iter()
            .position(|p| p.packet_id == msg.packet_id && p.addr == msg.addr);
        let pos = match position {
            Some(i) if self.0[i].parts.len() == count => i,
            other => {
                if let Some(i) = other {
                    self.0.remove(i);
                }
                if self.0.len() == 16 {
                    self.0.pop_front();
                }
                self.0.push_back(PartialPacket {
                    packet_id: msg.packet_id,
                    addr: msg.addr.clone(),
                    started: std::time::Instant::now(),
                    parts: vec![None; count],
                    received: 0,
                    size: 0,
                });
                self.0.len() - 1
            }
        };
        let packet = &mut self.0[pos];
        if packet.parts[index].is_some() {
            return None;
        }
        packet.size += msg.payload.len();
        if packet.size > u16::MAX as usize {
            self.0.remove(pos);
            return None;
        }
        packet.parts[index] = Some(msg.payload);
        packet.received += 1;
        if packet.received != count {
            return None;
        }
        let packet = self.0.remove(pos)?;
        msg.payload = packet.parts.into_iter().flatten().flatten().collect();
        Some(msg)
    }
}

/// A UDP socket proxied through Hysteria 2 (QUIC datagrams)
pub struct Hy2UdpSocket {
    client: Arc<Hy2Client>,
    session_id: u32,
    next_packet_id: AtomicU16,
    fragments: parking_lot::Mutex<Reassembly>,
}

static NEXT_SESSION_ID: AtomicU32 = AtomicU32::new(1);

impl Hy2UdpSocket {
    /// Create a new UDP socket over the Hysteria 2 connection
    pub async fn new(client: Arc<Hy2Client>) -> io::Result<Self> {
        // Ensure connection is established
        let _ = client.get_connection().await?;

        if !client.udp_enabled() {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "server does not support UDP",
            ));
        }

        let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);

        debug!(session_id, "created Hysteria 2 UDP socket");

        Ok(Self {
            client,
            session_id,
            next_packet_id: AtomicU16::new(1),
            fragments: Default::default(),
        })
    }

    /// Send a UDP payload to the given address through the proxy
    pub async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        if buf.len() > usize::from(u16::MAX) {
            return Err(Error::new(ErrorKind::InvalidInput, "UDP payload too large"));
        }
        let conn = self.client.get_connection().await?;
        let packet_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
        let target = config::Address::SocketAddress(addr);

        // The QUIC limit includes the variable-length destination address.
        let mut msg = UdpMessage {
            session_id: self.session_id,
            packet_id,
            fragment_id: 0,
            fragment_count: 1,
            addr: target,
            payload: Vec::new(),
        };
        let mut frame = BytesMut::new();
        encode_udp_message(&msg, &mut frame);
        let capacity = conn
            .max_datagram_size()
            .and_then(|size| size.checked_sub(frame.len()))
            .filter(|&size| size > 0)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::Unsupported,
                    "QUIC datagram cannot fit UDP header",
                )
            })?;
        msg.fragment_count = u8::try_from(buf.len().div_ceil(capacity).max(1))
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "too many UDP fragments"))?;
        for i in 0..msg.fragment_count {
            let start = usize::from(i) * capacity;
            let end = buf.len().min(start + capacity);
            msg.fragment_id = i;
            frame.clear();
            encode_udp_message(&msg, &mut frame);
            frame.extend_from_slice(&buf[start..end]);
            conn.send_datagram(frame.split().freeze()).map_err(|e| {
                error!("failed to send UDP datagram: {e}");
                Error::new(ErrorKind::ConnectionAborted, e.to_string())
            })?;
        }

        Ok(buf.len())
    }

    /// Receive a UDP payload from the proxy
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let conn = self.client.get_connection().await?;

        loop {
            let datagram = conn.read_datagram().await.map_err(|e| {
                error!("failed to receive UDP datagram: {e}");
                Error::new(ErrorKind::ConnectionAborted, e.to_string())
            })?;

            let mut data = datagram.as_ref();
            let msg = decode_udp_message(&mut data)?;

            // Only accept messages for our session
            if msg.session_id != self.session_id {
                continue;
            }

            let msg = match msg.fragment_count {
                1 if msg.fragment_id == 0 => msg,
                0 | 1 => continue,
                _ => match self.fragments.lock().push(msg) {
                    Some(message) => message,
                    None => continue,
                },
            };
            let addr = match &msg.addr {
                config::Address::SocketAddress(a) => *a,
                config::Address::DomainNameAddress(host, port) => {
                    // For domain addresses, we can't easily return a SocketAddr
                    // Use 0.0.0.0 as placeholder — callers usually don't need the source
                    debug!(%host, %port, "received UDP from domain address");
                    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), *port)
                }
            };
            let copy_len = msg.payload.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&msg.payload[..copy_len]);
            return Ok((copy_len, addr));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment(packet_id: u16, fragment_id: u8, payload: &[u8]) -> UdpMessage {
        UdpMessage {
            session_id: 7,
            packet_id,
            fragment_id,
            fragment_count: 2,
            addr: "[::1]:53".parse().unwrap(),
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn reassembles_interleaved_out_of_order_fragments_once() {
        let mut packets = Reassembly::default();
        assert!(packets.push(fragment(1, 1, b"b")).is_none());
        assert!(packets.push(fragment(1, 1, b"duplicate")).is_none());
        assert!(packets.push(fragment(2, 0, b"c")).is_none());
        assert!(packets.push(fragment(1, 2, b"invalid")).is_none());
        assert_eq!(packets.push(fragment(1, 0, b"a")).unwrap().payload, b"ab");
        assert_eq!(packets.push(fragment(2, 1, b"d")).unwrap().payload, b"cd");
        assert!(packets.0.is_empty());
    }
}
