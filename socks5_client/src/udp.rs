use crate::types::{
    Address, Command, HandshakeRequest, HandshakeResponse, Reply, SOCKS5_AUTH_METHOD_NONE,
    TcpRequestHeader, TcpResponseHeader, UdpAssociateHeader,
};
use std::io::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

#[derive(Debug)]
pub struct Socks5UdpSocket {
    socket: UdpSocket,
    #[allow(dead_code)]
    associate_conn: TcpStream,
}

impl Socks5UdpSocket {
    pub async fn new(socks5_server: SocketAddr) -> Result<Self> {
        let mut conn = timeout(Duration::from_secs(1), TcpStream::connect(socks5_server)).await??;
        let handshake_req = HandshakeRequest::new(vec![SOCKS5_AUTH_METHOD_NONE]);
        handshake_req.write_to(&mut conn).await?;
        let handshake_resp = HandshakeResponse::read_from(&mut conn).await?;
        if handshake_resp.chosen_method != SOCKS5_AUTH_METHOD_NONE {
            return Err(Error::new(ErrorKind::InvalidData, "response methods error"));
        }
        let req_header = TcpRequestHeader::new(
            Command::UdpAssociate,
            Address::SocketAddress(crate::wildcard_for(socks5_server)),
        );
        req_header.write_to(&mut conn).await?;
        let resp_header = TcpResponseHeader::read_from(&mut conn).await?;
        if resp_header.reply != Reply::Succeeded {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("reply error: {:?}", resp_header.reply),
            ));
        }
        let server_bind_addr = match resp_header.address {
            Address::SocketAddress(addr) => addr,
            Address::DomainNameAddress(_, _) => {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "invalid udp bind addr, domain is not allowed",
                ));
            }
        };
        let mut relay = server_bind_addr;
        if relay.ip().is_unspecified() {
            let port = relay.port();
            relay = socks5_server;
            relay.set_port(port);
        }
        let socket = UdpSocket::bind(crate::wildcard_for(relay)).await?;
        socket.connect(relay).await?;
        Ok(Socks5UdpSocket {
            socket,
            associate_conn: conn,
        })
    }

    pub async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> Result<usize> {
        let header = UdpAssociateHeader::new(0, Address::SocketAddress(addr));
        let mut packet = Vec::with_capacity(header.serialized_len() + buf.len());
        header.write_to_buf(&mut packet);
        packet.extend_from_slice(buf);
        self.socket.send(&packet).await?;
        Ok(buf.len())
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        // RSV (2), FRAG (1), ATYP (1), IPv6 (16), port (2).
        const MAX_HEADER: usize = 22;
        // Allow one more byte to detect a truncated datagram.
        let mut buffer = vec![0; buf.len() + MAX_HEADER + 1];
        let size = self.socket.recv(&mut buffer).await?;
        if size == buffer.len() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "truncated SOCKS5 UDP datagram",
            ));
        }
        let mut data = &buffer[..size];
        let udp_header = UdpAssociateHeader::read_from(&mut data).await?;
        if udp_header.frag != 0 {
            return Err(Error::new(ErrorKind::InvalidData, "frag is not allowed"));
        }
        let addr = udp_header.address;
        if data.len() > buf.len() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "UDP payload exceeds receive buffer",
            ));
        }
        buf[..data.len()].copy_from_slice(data);
        let socket_addr = match addr {
            Address::SocketAddress(socket_addr) => socket_addr,
            Address::DomainNameAddress(_, _) => {
                return Err(Error::new(ErrorKind::InvalidData, "invalid addr format"));
            }
        };
        Ok((data.len(), socket_addr))
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.socket.local_addr()
    }
}
