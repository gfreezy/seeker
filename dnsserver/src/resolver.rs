use async_trait::async_trait;
use config::rule::{Action, ProxyRules};
use hermesdns::{DnsPacket, DnsRecord, DnsResolver, Hosts, QueryType, TransientTtl};
use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::rdata::{A, AAAA};
use hickory_resolver::proto::rr::{RData, RecordType};
use std::any::Any;
use std::io::{self, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use store::Store;
use tracing::debug;

/// A Forwarding DNS Resolver
///
/// This resolver uses an external DNS server to service a query
#[derive(Clone)]
pub struct RuleBasedDnsResolver {
    inner: Arc<Inner>,
}

struct Inner {
    hosts: Hosts,
    tun_ipv6: Option<Ipv6Addr>,
    rules: ProxyRules,
    bypass_direct: bool,
    resolver: TokioResolver,
}

impl RuleBasedDnsResolver {
    pub async fn new(bypass_direct: bool, rules: ProxyRules, resolver: TokioResolver) -> Self {
        Self::new_with_ipv6(bypass_direct, rules, resolver, None).await
    }

    pub async fn new_with_ipv6(
        bypass_direct: bool,
        rules: ProxyRules,
        resolver: TokioResolver,
        tun_ipv6: Option<Ipv6Addr>,
    ) -> Self {
        RuleBasedDnsResolver {
            inner: Arc::new(Inner {
                hosts: Hosts::load().expect("load /etc/hosts"),
                rules,
                tun_ipv6,
                bypass_direct,
                resolver,
            }),
        }
    }

    pub fn lookup_host(&self, addr: &str) -> Option<String> {
        self.lookup_ip(addr.parse().ok()?)
    }

    pub fn lookup_ip(&self, addr: IpAddr) -> Option<String> {
        let ip = match addr {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(ip) => {
                let base = self.inner.tun_ipv6?;
                if ip.octets()[..12] != base.octets()[..12] || ip == base {
                    return None;
                }
                Ipv4Addr::from(ip.to_bits() as u32)
            }
        };
        let host = Store::global().get_host_by_ipv4(ip).ok()??;
        debug!("lookup host: {:?}, addr: {:?}", host, addr);
        Some(host)
    }

    async fn resolve_real(&self, domain: &str, qtype: QueryType) -> Result<DnsPacket> {
        let mut packet = DnsPacket::new();
        let lookup = self
            .inner
            .resolver
            .lookup(domain, RecordType::from(qtype.to_num()))
            .await;
        let lookup = match lookup {
            Ok(v) => v,
            Err(_e) => {
                // error!(
                //     "resolve error, domain: {}, type: {:?}, {:?}",
                //     domain, qtype, e
                // );
                return Ok(packet);
            }
        };

        for record in lookup.record_iter() {
            let rdata = match record.data() {
                RData::A(A(ip)) => DnsRecord::A {
                    domain: domain.to_string(),
                    addr: *ip,
                    ttl: TransientTtl(record.ttl()),
                },
                RData::AAAA(AAAA(ip)) => DnsRecord::AAAA {
                    domain: domain.to_string(),
                    addr: *ip,
                    ttl: TransientTtl(record.ttl()),
                },
                RData::CNAME(cname) => DnsRecord::CNAME {
                    domain: domain.to_string(),
                    host: cname.to_string(),
                    ttl: TransientTtl(record.ttl()),
                },
                RData::MX(mx) => DnsRecord::MX {
                    domain: domain.to_string(),
                    host: mx.exchange().to_string(),
                    priority: mx.preference(),
                    ttl: TransientTtl(record.ttl()),
                },
                RData::NS(ns) => DnsRecord::NS {
                    domain: domain.to_string(),
                    host: ns.to_string(),
                    ttl: TransientTtl(record.ttl()),
                },
                RData::SOA(soa) => DnsRecord::SOA {
                    domain: domain.to_string(),
                    m_name: soa.mname().to_string(),
                    r_name: soa.rname().to_string(),
                    serial: soa.serial(),
                    refresh: soa.refresh() as u32,
                    retry: soa.retry() as u32,
                    expire: soa.expire() as u32,
                    minimum: soa.minimum(),
                    ttl: TransientTtl(record.ttl()),
                },
                RData::TXT(txt) => DnsRecord::TXT {
                    domain: domain.to_string(),
                    data: txt.to_string(),
                    ttl: TransientTtl(record.ttl()),
                },
                RData::SRV(srv) => DnsRecord::SRV {
                    domain: domain.to_string(),
                    priority: srv.priority(),
                    weight: srv.weight(),
                    port: srv.port(),
                    host: srv.target().to_string(),
                    ttl: TransientTtl(record.ttl()),
                },
                other => {
                    tracing::info!("unsupported record type: {:?}", other);
                    continue;
                }
            };
            let record_type_num: u16 = record.record_type().into();
            if record_type_num == qtype.to_num() {
                packet.answers.push(rdata)
            }
        }

        Ok(packet)
    }

    async fn resolve(&self, domain: &str, qtype: QueryType) -> Result<DnsPacket> {
        let mut packet = DnsPacket::new();
        let local = match qtype {
            QueryType::A => self.inner.hosts.get(domain).map(IpAddr::V4),
            QueryType::AAAA if self.inner.tun_ipv6.is_none() => return Ok(packet),
            QueryType::AAAA => self.inner.hosts.get_ipv6(domain).map(IpAddr::V6),
            _ => return self.resolve_real(domain, qtype).await,
        };
        if let Some(ip) = local {
            packet.answers.push(address_record(domain, ip));
            return Ok(packet);
        }
        // A hosts entry is authoritative even if the other family is missing.
        if self.inner.hosts.get(domain).is_some() || self.inner.hosts.get_ipv6(domain).is_some() {
            return Ok(packet);
        }

        let real = if self.inner.bypass_direct {
            self.resolve_real(domain, qtype).await?
        } else {
            DnsPacket::new()
        };
        let ip = real.answers.iter().find_map(|record| match record {
            DnsRecord::A { addr, .. } => Some(IpAddr::V4(*addr)),
            DnsRecord::AAAA { addr, .. } => Some(IpAddr::V6(*addr)),
            _ => None,
        });
        match self.inner.rules.action_for_domain(Some(domain), ip) {
            Some(Action::Direct) if self.inner.bypass_direct => return Ok(real),
            Some(Action::Reject) => return Ok(packet),
            _ => {}
        }

        // The low 32 bits reuse the persistent A mapping, so A/AAAA
        // queries in either order share one allocation and reverse lookup.
        let v4 = Store::global()
            .get_ipv4_by_host(domain)
            .map_err(io::Error::other)?;
        let ip = match (qtype, self.inner.tun_ipv6) {
            (QueryType::AAAA, Some(base)) => {
                let prefix = base.to_bits() & !(u32::MAX as u128);
                let addr = Ipv6Addr::from(prefix | u128::from(v4.to_bits()));
                if addr == base {
                    return Err(io::Error::other("fake AAAA conflicts with TUN address"));
                }
                IpAddr::V6(addr)
            }
            _ => IpAddr::V4(v4),
        };
        packet.answers.push(address_record(domain, ip));
        Ok(packet)
    }
}

fn address_record(domain: &str, ip: IpAddr) -> DnsRecord {
    let domain = domain.to_owned();
    let ttl = TransientTtl(3);
    match ip {
        IpAddr::V4(addr) => DnsRecord::A { domain, addr, ttl },
        IpAddr::V6(addr) => DnsRecord::AAAA { domain, addr, ttl },
    }
}

#[async_trait]
impl DnsResolver for RuleBasedDnsResolver {
    async fn resolve(&self, domain: &str, qtype: QueryType, _recursive: bool) -> Result<DnsPacket> {
        self.resolve(domain, qtype).await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::new_resolver;
    use config::rule::Rule;

    #[test]
    fn ipv6_upstream_and_direct_cidr() {
        use hickory_proto::op::{Message, MessageType};
        use hickory_proto::rr::Record;
        tokio_test::block_on(async {
            let socket = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let upstream = new_resolver(addr.ip().to_string(), addr.port()).await;
            let expected: Ipv6Addr = "2001:db8::123".parse().unwrap();
            let server = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let mut message = Message::from_vec(&buf[..n]).unwrap();
                let query = message.queries()[0].clone();
                assert_eq!(query.query_type(), RecordType::AAAA);
                message
                    .set_message_type(MessageType::Response)
                    .set_recursion_available(true)
                    .add_answer(Record::from_rdata(
                        query.name().clone(),
                        60,
                        RData::AAAA(AAAA(expected)),
                    ));
                socket
                    .send_to(&message.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            });
            let rules = ProxyRules::new(
                vec![
                    "IP-CIDR6,2001:db8::/32,DIRECT".parse().unwrap(),
                    "MATCH,REJECT".parse().unwrap(),
                ],
                None,
            );
            let resolver = RuleBasedDnsResolver::new_with_ipv6(
                true,
                rules,
                upstream,
                Some("fd12:3456::1".parse().unwrap()),
            )
            .await;
            let packet = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                resolver.resolve("v6.test.", QueryType::AAAA),
            )
            .await
            .unwrap()
            .unwrap();
            server.await.unwrap();
            assert!(
                matches!(packet.answers.as_slice(), [DnsRecord::AAAA {addr, ..}] if *addr == expected)
            );
        });
    }

    #[test]
    fn dual_stack_mapping_and_rejection() {
        Store::setup_global_for_test();
        tokio_test::block_on(async {
            let upstream = new_resolver("127.0.0.1".into(), 53).await;
            let rules = ProxyRules::new(vec!["DOMAIN,blocked.test,REJECT".parse().unwrap()], None);
            let legacy = RuleBasedDnsResolver::new(false, rules.clone(), upstream.clone()).await;
            assert!(
                legacy
                    .resolve("dual.test", QueryType::AAAA)
                    .await
                    .unwrap()
                    .answers
                    .is_empty()
            );
            let resolver = RuleBasedDnsResolver::new_with_ipv6(
                false,
                rules,
                upstream,
                Some("fd12:3456::1".parse().unwrap()),
            )
            .await;
            let v6 = resolver
                .resolve("dual.test", QueryType::AAAA)
                .await
                .unwrap();
            let v4 = resolver.resolve("dual.test", QueryType::A).await.unwrap();
            let DnsRecord::AAAA { addr: ip6, .. } = v6.answers[0] else {
                panic!()
            };
            let DnsRecord::A { addr: ip4, .. } = v4.answers[0] else {
                panic!()
            };
            assert_eq!(ip6.to_bits() as u32, ip4.to_bits());
            assert_eq!(resolver.lookup_ip(ip6.into()).as_deref(), Some("dual.test"));
            assert_eq!(
                resolver.lookup_ip(ip4.into()),
                resolver.lookup_ip(ip6.into())
            );
            assert_eq!(
                resolver.lookup_ip(IpAddr::V6(Ipv6Addr::from(ip6.to_bits() ^ (1 << 100)))),
                None
            );
            assert_eq!(resolver.lookup_host("not an address"), None);
            assert!(
                resolver
                    .resolve("blocked.test", QueryType::AAAA)
                    .await
                    .unwrap()
                    .answers
                    .is_empty()
            );
        });
    }

    #[test]
    fn test_inner_resolve_ip_and_lookup_host() {
        store::Store::setup_global_for_test();
        tracing_subscriber::fmt()
            // .with_max_level(tracing::Level::DEBUG)
            .init();
        let dns = std::env::var("DNS").unwrap_or_else(|_| "223.5.5.5".to_string());
        tokio_test::block_on(async {
            let resolver = RuleBasedDnsResolver::new(
                false,
                ProxyRules::new(
                    vec![Rule::Domain(
                        "baidu.com".to_string(),
                        Action::Proxy("".to_string()),
                    )],
                    None,
                ),
                new_resolver(dns, 53).await,
            )
            .await;
            let baidu_ip = resolver
                .resolve("baidu.com", QueryType::A)
                .await
                .unwrap()
                .get_random_a();
            assert_eq!(
                resolver.lookup_host(&baidu_ip.unwrap()),
                Some("baidu.com".to_string())
            );
            assert!(
                resolver
                    .resolve("allsunday.io", QueryType::TXT)
                    .await
                    .unwrap()
                    .get_txt()
                    .is_some()
            );
            assert_eq!(resolver.lookup_host("10.1.0.1"), None);
        });
    }
}
