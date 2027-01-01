use config::{Address, DnsServerAddr};
use hickory_proto::xfer::Protocol;
use hickory_resolver::config::{
    NameServerConfig, NameServerConfigGroup, ResolverConfig, ResolverOpts,
};
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::{Name, TokioResolver};
use std::io::{Error, ErrorKind, Result};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[derive(Clone)]
pub struct DnsClient {
    resolver: TokioResolver,
}

impl DnsClient {
    pub async fn new(dns_servers: &[DnsServerAddr], timeout: Duration) -> Self {
        let mut name_servers = NameServerConfigGroup::with_capacity(dns_servers.len());

        for addr in dns_servers {
            match addr {
                DnsServerAddr::UdpSocketAddr(addr) => {
                    let udp = NameServerConfig::new(*addr, Protocol::Udp);
                    name_servers.push(udp);
                }
                DnsServerAddr::TcpSocketAddr(addr) => {
                    if !["tcp", "tls"].contains(&addr.scheme()) {
                        panic!("Invalid dns server address")
                    }
                    let ip = addr
                        .host_str()
                        .and_then(|s| s.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                        .expect("DNS server must be an IP address");
                    let socket_addr =
                        SocketAddr::new(ip, addr.port().expect("missing DNS server port"));
                    let tcp = NameServerConfig::new(socket_addr, Protocol::Tcp);
                    name_servers.push(tcp);
                }
            }
        }

        let num_concurrent_reqs = name_servers.len();

        // Construct a new Resolver with default configuration options
        let mut opts = ResolverOpts::default();
        opts.timeout = timeout;
        opts.num_concurrent_reqs = num_concurrent_reqs;

        let resolver = TokioResolver::builder_with_config(
            ResolverConfig::from_parts(None, Vec::new(), name_servers),
            TokioConnectionProvider::default(),
        )
        .with_options(opts)
        .build();

        DnsClient { resolver }
    }

    pub fn resolver(&self) -> TokioResolver {
        self.resolver.clone()
    }

    pub async fn lookup(&self, domain: &str) -> Result<IpAddr> {
        let response = self
            .resolver
            .lookup_ip(Name::from_str_relaxed(domain)?)
            .await
            .map_err(|e| Error::new(ErrorKind::NotFound, format!("{domain} not resolved.\n{e}")))?;
        response.iter().next().ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!("no response returned for {domain}."),
            )
        })
    }

    /// Keep the address family selected by the application for rule evaluation
    /// and direct connections, falling back for single-stack destinations.
    pub async fn lookup_for_destination(
        &self,
        addr: &Address,
        destination: IpAddr,
    ) -> Result<SocketAddr> {
        if let Address::DomainNameAddress(domain, port) = addr
            && destination.is_ipv6()
            && let Ok(records) = self
                .resolver
                .ipv6_lookup(Name::from_str_relaxed(domain)?)
                .await
            && let Some(ip) = records.iter().next()
        {
            return Ok(SocketAddr::new(ip.0.into(), *port));
        }
        self.lookup_address(addr).await
    }

    #[tracing::instrument(skip(self))]
    pub async fn lookup_address(&self, addr: &Address) -> Result<SocketAddr> {
        match addr {
            Address::SocketAddress(a) => Ok(*a),
            Address::DomainNameAddress(domain, port) => {
                let ip = self.lookup(domain).await?;
                Ok(SocketAddr::new(ip, *port))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn ipv6_dns_upstream_addresses() {
        let servers = [
            DnsServerAddr::UdpSocketAddr("[::1]:5300".parse().unwrap()),
            DnsServerAddr::TcpSocketAddr("tcp://[2001:db8::1]:53".parse().unwrap()),
        ];
        let client = DnsClient::new(&servers, Duration::from_millis(100)).await;
        let dest: Address = "[2001:db8::1]:123".parse().unwrap();
        assert_eq!(
            client.lookup_address(&dest).await.unwrap(),
            "[2001:db8::1]:123".parse::<SocketAddr>().unwrap()
        );
    }
}
