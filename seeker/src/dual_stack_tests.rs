//! Protocol E2E tests: real Docker services, production Seeker clients and
//! independent loopback targets. Both hops can choose their family separately.
mod servers;

use crate::dns_client::DnsClient;
use crate::proxy_tcp_stream::ProxyTcpStream;
use crate::proxy_udp_socket::ProxyUdpSocket;
use config::{ServerConfig, ServerProtocol};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const DEADLINE: Duration = Duration::from_secs(15);

async fn tcp_roundtrip(config: &ServerConfig, dns: &DnsClient, ip: IpAddr) -> std::io::Result<()> {
    let target = TcpListener::bind((ip, 0)).await?;
    let dest = target.local_addr()?;
    let request = format!("GET /{dest} HTTP/1.1\r\nHost: {dest}\r\nConnection: close\r\n\r\n");
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{dest}",
        dest.to_string().len()
    );
    let server = async {
        let (mut socket, peer) = target.accept().await?;
        assert_eq!(peer.ip(), ip);
        let mut data = vec![0; request.len()];
        socket.read_exact(&mut data).await?;
        assert_eq!(data, request.as_bytes());
        socket.write_all(reply.as_bytes()).await
    };
    let client = async {
        // The HTTPS fixture generates a fresh certificate per container.
        // Only this test connector accepts it; production verification stays enabled.
        let mut stream: Box<dyn TestIo> = if config.protocol() == ServerProtocol::Https {
            Box::new(
                http_proxy_client::HttpsProxyTcpStream::connect_with_connector(
                    dns.lookup_address(config.addr()).await?,
                    "localhost",
                    dest.into(),
                    None,
                    None,
                    tcp_connection::tls::get_tls_connector(true),
                )
                .await?,
            )
        } else {
            Box::new(ProxyTcpStream::connect(dest.into(), Some(config), dns.clone()).await?)
        };
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        let mut data = vec![0; reply.len()];
        stream.read_exact(&mut data).await?;
        assert_eq!(data, reply.as_bytes());
        std::io::Result::Ok(())
    };
    tokio::try_join!(server, client)?;
    Ok(())
}

trait TestIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> TestIo for T {}

async fn udp_roundtrip(config: &ServerConfig, dns: &DnsClient, ip: IpAddr) -> std::io::Result<()> {
    let echo = UdpSocket::bind((ip, 0)).await?;
    let dest = echo.local_addr()?;
    let udp = ProxyUdpSocket::new(Some(config), dns.clone(), dest).await?;
    let mut data = [0; 4096];
    let mut incoming = [0; 4096];
    // A third payload forces fragmentation even after QUIC path MTU discovery.
    let sizes: &[usize] = if config.protocol() == ServerProtocol::Hysteria2 {
        &[37, 1200, 3000]
    } else {
        &[37, 1200]
    };
    for &size in sizes {
        let payload: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
        assert_eq!(udp.send_to(&payload, dest).await?, size);
        let (n, from) = echo.recv_from(&mut data).await?;
        assert_eq!(from.ip(), ip);
        assert_eq!(data[..n], payload);
        data[..n].reverse();
        assert_eq!(echo.send_to(&data[..n], from).await?, n);
        let (len, source) = udp.recv_from(&mut incoming).await?;
        assert_eq!(source, dest);
        assert_eq!(&incoming[..len], &data[..n]);
    }
    Ok(())
}

async fn check_hop(
    transport: &str,
    roundtrip: impl std::future::Future<Output = std::io::Result<()>>,
) -> Result<(), String> {
    timeout(DEADLINE, roundtrip)
        .await
        .map_err(|_| format!("{transport} timeout"))?
        .map_err(|e| format!("{transport}: {e}"))
}

async fn check(protocol: &str, listen: IpAddr) {
    store::Store::setup_global_for_test();
    let dns = DnsClient::new(&[], Duration::from_secs(1)).await;
    let server = if matches!(protocol, "hy2" | "salamander") {
        UdpSocket::bind((listen, 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
    } else {
        TcpListener::bind((listen, 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
    };
    let fixture = servers::start(protocol, server).await;
    let config = servers::client(protocol, server);
    assert_eq!(config.addr(), &config::Address::SocketAddress(server));
    let supports_udp = match config.protocol() {
        ServerProtocol::Socks5
        | ServerProtocol::Shadowsocks
        | ServerProtocol::Hysteria2
        | ServerProtocol::Trojan
        | ServerProtocol::Vless => true,
        ServerProtocol::Http | ServerProtocol::Https | ServerProtocol::Vmess => false,
    };
    for dest in [V4, V6] {
        let label = format!("{protocol} node={server} target={dest}");
        let roundtrip = async {
            check_hop("TCP", tcp_roundtrip(&config, &dns, dest)).await?;
            if supports_udp {
                check_hop("UDP", udp_roundtrip(&config, &dns, dest)).await?;
            }
            Ok::<_, String>(())
        };
        if let Err(error) = roundtrip.await {
            let stdout = fixture.stdout_to_vec().await.unwrap_or_default();
            let stderr = fixture.stderr_to_vec().await.unwrap_or_default();
            panic!(
                "{label} {error}\n{}\n{}",
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr)
            );
        }
    }
    if config.protocol() == ServerProtocol::Hysteria2 {
        crate::hy2_pool::get_hy2_client(&config, server)
            .unwrap()
            .shutdown()
            .await;
    }
    fixture.rm().await.unwrap();
}

macro_rules! cases {
    ($($name:ident: $kind:literal),* $(,)?) => {$(
        mod $name {
            use super::*;
            #[tokio::test]
            async fn ipv4_server() { check($kind,V4).await; }
            #[tokio::test]
            async fn ipv6_server() { check($kind,V6).await; }
        }
    )*};
}

cases! {
    http:"http", https:"https", socks5:"socks5", shadowsocks:"ss",
    hysteria2:"hy2",hysteria2_salamander:"salamander",trojan:"trojan",
    vmess:"vmess",vmess_none:"vmess-none",vless:"vless",vless_vision:"vision",vless_websocket:"ws",
}
