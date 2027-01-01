//! client for sending DNS queries to other servers

use std::collections::HashMap;
use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Mutex;

use crate::dns::buffer::{BytePacketBuffer, PacketBuffer};
use crate::dns::protocol::{DnsPacket, DnsQuestion, QueryType};
use async_trait::async_trait;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Duration, timeout};
use tracing::{Instrument, error, trace, trace_span};

#[expect(
    clippy::double_must_use,
    reason = "async_trait adds must_use to a method returning an already must-use Future"
)]
#[async_trait]
pub trait DnsClient {
    fn get_sent_count(&self) -> usize;
    fn get_failed_count(&self) -> usize;

    async fn send_query(
        &self,
        qname: &str,
        qtype: QueryType,
        server: (&str, u16),
        recursive: bool,
    ) -> Result<DnsPacket>;
}

/// The UDP client
///
/// This includes a fair bit of synchronization due to the stateless nature of UDP.
/// When many queries are sent in parallell, the response packets can come back
/// in any order. For that reason, we fire off replies on the sending thread, but
/// handle replies on a single thread. A channel is created for every response,
/// and the caller will block on the channel until the a response is received.
#[derive(Clone)]
pub struct DnsNetworkClient {
    total_sent: Arc<AtomicUsize>,
    total_failed: Arc<AtomicUsize>,

    /// Counter for assigning packet ids
    seq: Arc<AtomicUsize>,
    port: u16,
    timeout: Duration,

    sender: mpsc::Sender<DnsRequest>,
    receiver: Arc<Mutex<mpsc::Receiver<DnsRequest>>>,
}

struct DnsRequest {
    packet: DnsPacket,
    server: (String, u16),
    resp: oneshot::Sender<DnsPacket>,
}

impl DnsNetworkClient {
    pub async fn new(bind_port: u16, timeout: Duration) -> DnsNetworkClient {
        let (sender, receiver) = mpsc::channel(1);
        let client = DnsNetworkClient {
            total_sent: Arc::new(AtomicUsize::new(0)),
            total_failed: Arc::new(AtomicUsize::new(0)),
            seq: Arc::new(AtomicUsize::new(0)),
            port: bind_port,
            timeout,
            sender,
            receiver: Arc::new(Mutex::new(receiver)),
        };

        let c = client.clone();
        tokio::task::spawn(async move {
            async move {
                loop {
                    match c.run().await {
                        Ok(_) => {}
                        Err(e) => {
                            error!(error=?e, "dns error");
                        }
                    }
                }
            }
            .instrument(trace_span!("background dns runner"))
            .await
        });
        client
    }

    #[allow(unreachable_code)]
    pub async fn run(&self) -> Result<()> {
        let addr = format!("0.0.0.0:{}", self.port);
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        let socket_v6 = match UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, self.port)).await {
            Ok(socket) => Some(Arc::new(socket)),
            Err(e) => {
                tracing::debug!(?e, "IPv6 DNS client socket unavailable");
                None
            }
        };
        let req_resp_map: Arc<Mutex<HashMap<u16, oneshot::Sender<DnsPacket>>>> =
            Arc::new(Mutex::new(HashMap::with_capacity(10)));

        let req_resp_map2 = req_resp_map.clone();
        let socket2 = socket.clone();
        let read_v6 = socket_v6.clone();
        let t2 = self.timeout;

        let read_task = async move {
            // Read data into a buffer
            let mut res_buffer = BytePacketBuffer::new();
            loop {
                res_buffer.seek(0)?;
                let socket = if let Some(v6) = &read_v6 {
                    tokio::select! {
                        ready = socket2.readable() => { ready?; &socket2 }
                        ready = v6.readable() => { ready?; v6 }
                    }
                } else {
                    &socket2
                };
                let (size, src) = match socket.try_recv_from(&mut res_buffer.buf) {
                    Ok(v) => v,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e),
                };
                trace!(size = size, src = ?src, "recv dns packet from udp");
                assert!(res_buffer.buf.len() >= size);

                // Construct a DnsPacket from buffer, skipping the packet if parsing
                // failed
                if let Ok(packet) = DnsPacket::from_buffer(&mut res_buffer) {
                    let resp = { req_resp_map2.lock().await.remove(&packet.header.id) };
                    if let Some(resp) = resp {
                        let _ = resp.send(packet);
                    }
                } else {
                    error!("invalid udp packet");
                }
            }
            Ok::<(), Error>(())
        };

        let req_receiver = self.receiver.clone();
        let write_task = async move {
            let mut req_buffer = BytePacketBuffer::new();
            loop {
                let mut req = match req_receiver.lock().await.recv().await {
                    Some(req) => req,
                    None => break,
                };
                let server = (req.server.0.as_str(), req.server.1);
                req_buffer.seek(0)?;
                req.packet.write(&mut req_buffer, 512)?;
                let socket = if server.0.parse::<std::net::Ipv6Addr>().is_ok() {
                    let Some(v6) = &socket_v6 else { continue };
                    v6
                } else {
                    &socket
                };
                let id = req.packet.header.id;
                req_resp_map.lock().await.insert(id, req.resp);
                if !matches!(
                    timeout(
                        t2,
                        socket.send_to(&req_buffer.buf[..req_buffer.pos], server)
                    )
                    .await,
                    Ok(Ok(_))
                ) {
                    req_resp_map.lock().await.remove(&id);
                }
            }
            Ok::<(), Error>(())
        };

        tokio::select! {
            res = read_task => res?,
            res = write_task => res?,
        }
        Ok(())
    }

    /// Send a DNS query using UDP transport
    ///
    /// This will construct a query packet, and fire it off to the specified server.
    /// The query is sent from the callee thread, but responses are read on a
    /// worker thread, and returned to this thread through a channel. Thus this
    /// method is thread safe, and can be used from any number of threads in
    /// parallell.
    async fn send_udp_query(
        &self,
        qname: &str,
        qtype: QueryType,
        (server, port): (&str, u16),
        recursive: bool,
    ) -> Result<DnsPacket> {
        let _ = self.total_sent.fetch_add(1, Ordering::Release);

        // Prepare request
        let mut packet = DnsPacket::new();

        packet.header.id = self.seq.fetch_add(1, Ordering::SeqCst) as u16;
        if packet.header.id + 1 == 0xFFFF {
            let _ = self
                .seq
                .compare_exchange(0xFFFF, 0, Ordering::SeqCst, Ordering::SeqCst);
        }

        packet.header.questions = 1;
        packet.header.recursion_desired = recursive;

        packet
            .questions
            .push(DnsQuestion::new(qname.to_string(), qtype));

        let (sender, receiver) = oneshot::channel();

        self.sender
            .send(DnsRequest {
                packet,
                server: (server.to_string(), port),
                resp: sender,
            })
            .await
            .expect("send error");

        match timeout(self.timeout, receiver).await {
            Ok(Ok(qr)) => Ok(qr),
            Ok(Err(_)) => {
                let _ = self.total_failed.fetch_add(1, Ordering::Release);
                Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("Domain {qname} not found"),
                ))
            }
            Err(_) => {
                let _ = self.total_failed.fetch_add(1, Ordering::Release);
                Err(Error::new(
                    ErrorKind::TimedOut,
                    format!("Domain \"{qname}\" resolve timed out"),
                ))
            }
        }
    }
}

#[async_trait]
impl DnsClient for DnsNetworkClient {
    fn get_sent_count(&self) -> usize {
        self.total_sent.load(Ordering::Acquire)
    }

    fn get_failed_count(&self) -> usize {
        self.total_failed.load(Ordering::Acquire)
    }

    async fn send_query(
        &self,
        qname: &str,
        qtype: QueryType,
        server: (&str, u16),
        recursive: bool,
    ) -> Result<DnsPacket> {
        let packet = self.send_udp_query(qname, qtype, server, recursive).await?;
        if !packet.header.truncated_message {
            return Ok(packet);
        }

        eprint!("error resolve domain: {qname}");
        Err(Error::new(ErrorKind::UnexpectedEof, "truncated message"))
    }
}

#[cfg(test)]
pub mod tests {
    use std::io::Result;
    use std::time::Duration;

    use tokio::time::timeout;

    use crate::dns::protocol::{DnsPacket, DnsRecord, QueryType};

    use super::*;

    pub type StubCallback = dyn Fn(&str, QueryType, (&str, u16), bool) -> Result<DnsPacket>;

    pub struct DnsStubClient {
        callback: Box<StubCallback>,
    }

    impl DnsStubClient {
        pub fn new(callback: Box<StubCallback>) -> DnsStubClient {
            DnsStubClient { callback }
        }
    }

    unsafe impl Send for DnsStubClient {}

    unsafe impl Sync for DnsStubClient {}

    #[async_trait]
    impl DnsClient for DnsStubClient {
        fn get_sent_count(&self) -> usize {
            0
        }

        fn get_failed_count(&self) -> usize {
            0
        }

        async fn send_query(
            &self,
            qname: &str,
            qtype: QueryType,
            server: (&str, u16),
            recursive: bool,
        ) -> Result<DnsPacket> {
            (self.callback)(qname, qtype, server, recursive)
        }
    }

    #[tokio::test]
    async fn test_udp_client() {
        use crate::dns::protocol::TransientTtl;
        use std::net::{Ipv4Addr, Ipv6Addr};

        let client = DnsNetworkClient::new(0, Duration::from_secs(3)).await;
        for (ip, qtype, answer) in [
            (
                "127.0.0.1",
                QueryType::A,
                DnsRecord::A {
                    domain: "local.test".into(),
                    addr: Ipv4Addr::LOCALHOST,
                    ttl: TransientTtl(60),
                },
            ),
            (
                "::1",
                QueryType::AAAA,
                DnsRecord::AAAA {
                    domain: "local.test".into(),
                    addr: Ipv6Addr::LOCALHOST,
                    ttl: TransientTtl(60),
                },
            ),
        ] {
            let server = UdpSocket::bind((ip, 0)).await.unwrap();
            let addr = server.local_addr().unwrap();
            let reply = async {
                let mut buf = BytePacketBuffer::new();
                let (_, peer) = server.recv_from(&mut buf.buf).await.unwrap();
                assert_eq!(peer.ip(), addr.ip());
                let mut request = DnsPacket::from_buffer(&mut buf).unwrap();
                assert_eq!(request.questions[0].name, "local.test");
                assert_eq!(request.questions[0].qtype, qtype);
                request.header.response = true;
                request.answers.push(answer.clone());
                let mut response = BytePacketBuffer::new();
                request.write(&mut response, 512).unwrap();
                server
                    .send_to(&response.buf[..response.pos], peer)
                    .await
                    .unwrap();
            };
            let query = client.send_udp_query("local.test", qtype, (ip, addr.port()), true);
            let (res, ()) = timeout(Duration::from_secs(5), async { tokio::join!(query, reply) })
                .await
                .unwrap();
            assert_eq!(res.unwrap().answers, vec![answer]);
        }
    }
}
