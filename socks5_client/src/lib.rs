mod tcp;
mod types;
mod udp;

pub use tcp::Socks5TcpStream;
pub use types::Address;
pub use udp::Socks5UdpSocket;

/// Bind a client socket in the same address family as its peer.
pub fn wildcard_for(peer: std::net::SocketAddr) -> std::net::SocketAddr {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    match peer {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
    };

    #[tokio::test]
    async fn ipv6_tcp_and_udp_association() {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let control = TcpListener::bind("[::1]:0").await.unwrap();
            let server = control.local_addr().unwrap();
            let relay = UdpSocket::bind("[::1]:0").await.unwrap();
            let dest: std::net::SocketAddr = "[2001:db8::abc]:443".parse().unwrap();
            let stub = tokio::spawn(async move {
                for command in [1, 3] {
                    let (mut tcp, _) = control.accept().await.unwrap();
                    let mut hello = [0; 3];
                    tcp.read_exact(&mut hello).await.unwrap();
                    assert_eq!(hello, [5, 1, 0]);
                    tcp.write_all(&[5, 0]).await.unwrap();
                    let mut req = [0u8; 22];
                    tcp.read_exact(&mut req).await.unwrap();
                    assert_eq!(&req[..4], &[5, command, 0, 4]);
                    let target = if command == 1 {
                        dest
                    } else {
                        crate::wildcard_for(server)
                    };
                    let std::net::IpAddr::V6(ip) = target.ip() else {
                        panic!()
                    };
                    assert_eq!(&req[4..20], &ip.octets());
                    assert_eq!(&req[20..], &target.port().to_be_bytes());
                    let mut reply = [0u8; 22];
                    reply[..4].copy_from_slice(&[5, 0, 0, 4]);
                    reply[20..].copy_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
                    tcp.write_all(&reply).await.unwrap();
                    if command == 1 {
                        tcp.write_all(b"tcp6").await.unwrap();
                    } else {
                        let mut packet = [0; 1600];
                        let (n, peer) = relay.recv_from(&mut packet).await.unwrap();
                        assert_eq!(n, 1522);
                        assert_eq!(&packet[..4], &[0, 0, 0, 4]);
                        relay.send_to(&packet[..n], peer).await.unwrap();
                    }
                }
            });
            let mut tcp = Socks5TcpStream::connect(server, dest.into()).await.unwrap();
            let mut bytes = [0u8; 4];
            tcp.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"tcp6");
            let udp = Socks5UdpSocket::new(server).await.unwrap();
            assert!(udp.local_addr().unwrap().is_ipv6());
            udp.send_to(&[42; 1500], dest).await.unwrap();
            let mut payload = [0; 1500];
            assert_eq!(udp.recv_from(&mut payload).await.unwrap(), (1500, dest));
            assert_eq!(payload, [42; 1500]);
            stub.await.unwrap();
        })
        .await
        .unwrap();
    }
}
