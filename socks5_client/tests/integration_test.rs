#![cfg(feature = "integration-tests")]

#[path = "../../tests/support/udp.rs"]
mod dns;

use socks5_client::{Address, Socks5TcpStream, Socks5UdpSocket};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;
use testcontainers::core::WaitFor;
use testcontainers::runners::SyncRunner;
use testcontainers::{Container, GenericImage, ImageExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Atomic port counter so each test gets a unique port (tests run in parallel).
static NEXT_PORT: AtomicU16 = AtomicU16::new(11080);

fn next_port() -> u16 {
    NEXT_PORT.fetch_add(1, Ordering::Relaxed)
}

/// Wrapper that prevents Container's Drop from panicking inside an async runtime.
struct TestContainer(Option<Container<GenericImage>>);

impl TestContainer {
    fn new(c: Container<GenericImage>) -> Self {
        Self(Some(c))
    }

    async fn cleanup(mut self) {
        if let Some(c) = self.0.take() {
            tokio::task::spawn_blocking(move || drop(c)).await.ok();
        }
    }
}

impl Drop for TestContainer {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            std::mem::forget(c);
        }
    }
}

fn start_socks5_server(port: u16) -> Container<GenericImage> {
    let config = format!(
        r#"{{
            "inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"socks",
                "settings":{{"udp":true,"ip":"127.0.0.1"}}}}],"outbounds":[{{"protocol":"freedom"}}]
        }}"#
    );
    GenericImage::new("ghcr.io/xtls/xray-core", "26.3.27")
        .with_wait_for(WaitFor::message_on_stdout("started"))
        .with_startup_timeout(Duration::from_secs(30))
        .with_network("host")
        .with_copy_to("/usr/local/etc/xray/config.json", config.into_bytes())
        .with_cmd(["run", "-c", "/usr/local/etc/xray/config.json"])
        .start()
        .expect("failed to start socks5 container")
}

async fn start_socks5_server_async(port: u16) -> TestContainer {
    let container = tokio::task::spawn_blocking(move || start_socks5_server(port))
        .await
        .expect("failed to spawn blocking task for container start");
    wait_port_listening(port, Duration::from_secs(30)).await;
    TestContainer::new(container)
}

/// Poll `127.0.0.1:port` until a TCP connection succeeds, or the deadline passes.
/// The container's `WaitFor` signal sometimes fires before the service has actually
/// started listening, causing flaky "Connection refused" in subsequent connects.
async fn wait_port_listening(port: u16, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn test_socks5_tcp_proxy() {
    let port = next_port();
    let container = start_socks5_server_async(port).await;

    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let target = Address::DomainNameAddress("www.baidu.com".to_string(), 80);

    let mut stream = Socks5TcpStream::connect(proxy_addr, target)
        .await
        .expect("SOCKS5 connect failed");

    let request = "GET / HTTP/1.1\r\nHost: www.baidu.com\r\nConnection: close\r\n\r\n";
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write failed");

    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read failed");
    let response_str = String::from_utf8_lossy(&response);

    println!("response:\n{response_str}");
    assert!(
        response_str.contains("200 OK"),
        "expected 200 OK in response"
    );

    container.cleanup().await;
}

#[tokio::test]
async fn test_socks5_udp_dns() {
    let port = next_port();
    let container = start_socks5_server_async(port).await;

    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let udp = tokio::time::timeout(Duration::from_secs(5), Socks5UdpSocket::new(proxy_addr))
        .await
        .expect("UDP ASSOCIATE timed out")
        .expect("UDP ASSOCIATE failed");

    tokio::time::timeout(Duration::from_secs(5), async {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = server.local_addr().unwrap();
        udp.send_to(dns::QUERY, target)
            .await
            .expect("send DNS query");
        let expected = dns::answer(&server).await.expect("answer DNS query");
        let mut buf = [0; 512];
        let (n, source) = udp.recv_from(&mut buf).await.expect("receive DNS response");
        assert_eq!(source, target);
        assert_eq!(&buf[..n], expected);
    })
    .await
    .expect("UDP DNS round trip timed out");

    container.cleanup().await;
}
