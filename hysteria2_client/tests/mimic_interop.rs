//! Interoperability with an independent Mimic + Hy2 server (docs/mimic.md).
#![cfg(all(
    feature = "integration-tests",
    any(target_os = "linux", target_os = "macos")
))]

use config::MimicConfig;
use hysteria2_client::{Hy2Client, Hy2Config, Hy2TcpStream, Hy2UdpSocket};
use std::{io, net::SocketAddr, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
#[ignore = "requires TUN privileges and an isolated dual-stack Mimic/Hy2 peer"]
async fn mimic_dual_stack_interop() {
    let v4: SocketAddr = std::env::var("MIMIC_TEST_IPV4")
        .expect("set MIMIC_TEST_IPV4")
        .parse()
        .unwrap();
    let v6: SocketAddr = std::env::var("MIMIC_TEST_IPV6")
        .expect("set MIMIC_TEST_IPV6")
        .parse()
        .unwrap();
    assert!(v4.is_ipv4() && v6.is_ipv6());
    for server_addr in [v4, v6] {
        let client = Hy2Client::new(Hy2Config {
            server_addr,
            sni: "localhost".into(),
            password: "mimic-test".into(),
            obfs_password: std::env::var("MIMIC_TEST_SALAMANDER").ok(),
            insecure: true,
            recv_window: None,
            mimic: Some(MimicConfig {
                enabled: true,
                ..Default::default()
            }),
        });
        let result = tokio::time::timeout(Duration::from_secs(30), async {
            let mut tcp =
                Hy2TcpStream::connect(&client, "127.0.0.1:18080".parse().unwrap()).await?;
            let payload = b"GET / HTTP/1.0\r\n\r\n";
            tcp.write_all(payload).await?;
            tcp.flush().await?;
            let mut buf = [0; 4096];
            tcp.read_exact(&mut buf[..payload.len()]).await?;
            assert_eq!(&buf[..payload.len()], payload);
            let udp = Hy2UdpSocket::new(client.clone()).await?;
            for target in ["127.0.0.1:18081", "[::1]:18081"] {
                let dest = target.parse().unwrap();
                let data = vec![0xa5; 1200];
                assert_eq!(udp.send_to(&data, dest).await?, data.len());
                let (n, source) = udp.recv_from(&mut buf).await?;
                assert_eq!(source, dest);
                assert_eq!(&buf[..n], data);
            }
            io::Result::Ok(())
        })
        .await;
        client.shutdown().await;
        result
            .unwrap_or_else(|_| panic!("{server_addr} timed out"))
            .unwrap_or_else(|e| panic!("{server_addr}: {e}"));
    }
}
