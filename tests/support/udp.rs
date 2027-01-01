//! Local DNS fixture shared by the protocol integration tests.
use tokio::net::UdpSocket;

pub const QUERY: &[u8] =
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x00\x00\x01\x00\x01";

pub async fn answer(socket: &UdpSocket) -> std::io::Result<Vec<u8>> {
    let mut buf = [0; 512];
    let (n, peer) = socket.recv_from(&mut buf).await?;
    assert_eq!(&buf[..n], QUERY);
    let mut reply = QUERY.to_vec();
    reply[2..4].copy_from_slice(&[0x81, 0x80]);
    reply[7] = 1;
    // A record for the question name (pointer to offset 12), TTL 60.
    reply.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01");
    assert_eq!(socket.send_to(&reply, peer).await?, reply.len());
    Ok(reply)
}
