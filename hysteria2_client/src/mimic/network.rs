//! Dedicated L3 interface: the host routes these packets, it does not own the
//! userspace stack's address or create a TCP socket for it.
use config::MimicConfig;
use std::collections::HashSet;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use tun_rs::{AsyncDevice, DeviceBuilder};

static NEXT_NETWORK: AtomicU32 = AtomicU32::new(0);
static NETWORKS: LazyLock<Mutex<HashSet<u16>>> = LazyLock::new(|| Mutex::new(HashSet::new()));
type ForwardState = Mutex<(usize, Option<String>)>;
static FORWARD_V4: ForwardState = Mutex::new((0, None));
static FORWARD_V6: ForwardState = Mutex::new((0, None));

struct Subnet(u16);
impl Subnet {
    fn acquire() -> io::Result<Self> {
        let mut networks = NETWORKS.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..16384 {
            let id = (std::process::id().wrapping_add(NEXT_NETWORK.fetch_add(1, Ordering::Relaxed))
                % 16384) as u16;
            if networks.insert(id) {
                return Ok(Self(id));
            }
        }
        Err(io::Error::other("mimic exhausted its virtual subnet pool"))
    }
}
impl Drop for Subnet {
    fn drop(&mut self) {
        NETWORKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

#[cfg(target_os = "linux")]
const IPV4_FORWARD_KEY: &str = "net.ipv4.ip_forward";
#[cfg(target_os = "macos")]
const IPV4_FORWARD_KEY: &str = "net.inet.ip.forwarding";

#[cfg(target_os = "linux")]
const IPV6_FORWARD_KEY: &str = "net.ipv6.conf.all.forwarding";
#[cfg(target_os = "macos")]
const IPV6_FORWARD_KEY: &str = "net.inet6.ip6.forwarding";

fn command(program: &str, args: &[String], input: Option<&str>) -> io::Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("mimic: cannot run {program}: {e}")))?;
    if let Some(input) = input {
        child.stdin.take().unwrap().write_all(input.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "mimic: {program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    // pfctl prints its enable token to stderr on some macOS versions.
    Ok(format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    ))
}

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| (*s).into()).collect()
}

struct Forwarding {
    key: &'static str,
    state: &'static ForwardState,
}
impl Forwarding {
    fn acquire(remote: IpAddr) -> io::Result<Self> {
        let (key, shared) = match remote {
            IpAddr::V4(_) => (IPV4_FORWARD_KEY, &FORWARD_V4),
            IpAddr::V6(_) => (IPV6_FORWARD_KEY, &FORWARD_V6),
        };
        let mut state = shared.lock().unwrap_or_else(|e| e.into_inner());
        if state.0 == 0 {
            let original = command("sysctl", &args(&["-n", key]), None)?
                .trim()
                .to_string();
            if original != "1" {
                command("sysctl", &args(&["-w", &format!("{key}=1")]), None)?;
            }
            state.1 = Some(original);
        }
        state.0 += 1;
        Ok(Self { key, state: shared })
    }
}
impl Drop for Forwarding {
    fn drop(&mut self) {
        let key = self.key;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.0 -= 1;
        if state.0 == 0
            && let Some(original) = state.1.take()
            && original != "1"
            && let Err(e) = command("sysctl", &args(&["-w", &format!("{key}={original}")]), None)
        {
            tracing::warn!("{e}");
        }
    }
}

pub struct Network {
    pub device: Arc<AsyncDevice>,
    pub local: IpAddr,
    cleanup: Vec<(&'static str, Vec<String>)>,
    _forwarding: Forwarding,
    _subnet: Subnet,
}

// The host owns the gateway, while packets returned for the peer must
// follow the connected route back through the dedicated TUN.
fn subnet_addresses(id: u16, ipv6: bool) -> (IpAddr, IpAddr) {
    if ipv6 {
        let base = Ipv6Addr::new(0xfd73, 0x6565, 0x6b65, 0x7200, id, 0, 0, 0).to_bits();
        (
            Ipv6Addr::from(base + 1).into(),
            Ipv6Addr::from(base + 2).into(),
        )
    } else {
        let subnet = u32::from(id) * 4;
        let base = Ipv4Addr::new(198, 19, 0, 0).to_bits() + subnet;
        (
            Ipv4Addr::from(base + 1).into(),
            Ipv4Addr::from(base + 2).into(),
        )
    }
}

impl Network {
    pub fn open(config: &MimicConfig, remote: SocketAddr) -> io::Result<Self> {
        config
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if let SocketAddr::V6(v6) = remote
            && v6.scope_id() != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mimic requires a server address without a zone identifier",
            ));
        }
        let interface = match &config.interface {
            Some(name) => name.clone(),
            None => outbound_interface(remote.ip())?,
        };
        let allocation = Subnet::acquire()?;
        let (gateway, local) = subnet_addresses(allocation.0, remote.is_ipv6());
        let builder = DeviceBuilder::new().mtu(config.mtu);
        let mut builder = match (gateway, local) {
            (IpAddr::V4(gateway), IpAddr::V4(local)) => builder.ipv4(gateway, 30, Some(local)),
            (IpAddr::V6(gateway), IpAddr::V6(_)) => builder.ipv6(gateway, 112),
            _ => unreachable!(),
        };
        if let Some(name) = &config.tun_name {
            builder = builder.name(name);
        }
        let device = Arc::new(builder.build_async()?);
        let tun = device.name()?;
        if tun == interface {
            return Err(io::Error::other(
                "mimic outbound interface must differ from its TUN",
            ));
        }
        let mut network = Self {
            device,
            local,
            cleanup: Vec::new(),
            _forwarding: Forwarding::acquire(remote.ip())?,
            _subnet: allocation,
        };
        network.configure(&tun, &interface, remote)?;
        tracing::info!(%tun, %interface, %local, %remote, "Mimic userspace transport ready");
        Ok(network)
    }

    #[cfg(target_os = "linux")]
    fn configure(&mut self, tun: &str, interface: &str, remote: SocketAddr) -> io::Result<()> {
        let (program, prefix) = if remote.is_ipv6() {
            ("ip6tables", 128)
        } else {
            ("iptables", 32)
        };
        let local = format!("{}/{prefix}", self.local);
        let remote_ip = format!("{}/{prefix}", remote.ip());
        let port = remote.port().to_string();
        for rule in [
            args(&[
                "-t",
                "nat",
                "-I",
                "POSTROUTING",
                "-s",
                &local,
                "-d",
                &remote_ip,
                "-p",
                "tcp",
                "--dport",
                &port,
                "-o",
                interface,
                "-j",
                "MASQUERADE",
            ]),
            args(&[
                "-I", "FORWARD", "-i", tun, "-s", &local, "-d", &remote_ip, "-p", "tcp", "--dport",
                &port, "-j", "ACCEPT",
            ]),
            args(&[
                "-I", "FORWARD", "-o", tun, "-d", &local, "-s", &remote_ip, "-p", "tcp", "--sport",
                &port, "-j", "ACCEPT",
            ]),
        ] {
            command(program, &rule, None)?;
            let undo = rule
                .into_iter()
                .map(|s| if s == "-I" { "-D".into() } else { s })
                .collect();
            self.cleanup.push((program, undo));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn configure(&mut self, tun: &str, interface: &str, remote: SocketAddr) -> io::Result<()> {
        // Use the system's existing wildcard attachment points. Never replace
        // the main PF ruleset, which may belong to Internet Sharing or a VPN.
        let filters = command("pfctl", &args(&["-sr"]), None)?;
        let nat = command("pfctl", &args(&["-sn"]), None)?;
        if !filters.contains("anchor \"com.apple/*\"")
            || !nat.contains("nat-anchor \"com.apple/*\"")
        {
            return Err(io::Error::other(
                "mimic needs the standard com.apple/* PF filter and NAT anchors; restore those attachment points in pf.conf",
            ));
        }
        // PF retains empty anchor names. Reuse the OS-unique interface name so
        // repeated daemon starts do not accumulate an anchor per process ID.
        let anchor = format!("com.apple/seeker-mimic-{tun}");
        let family = if remote.is_ipv6() { "inet6" } else { "inet" };
        let rules = format!(
            "nat on {interface} {family} proto tcp from {local} to {ip} port {port} -> ({interface})\n\
             pass quick on {tun} {family} proto tcp from {local} to {ip} port {port} flags any keep state\n\
             pass quick on {tun} {family} proto tcp from {ip} port {port} to {local} flags any keep state\n\
             pass out quick on {interface} {family} proto tcp to {ip} port {port} flags any keep state\n",
            local = self.local,
            ip = remote.ip(),
            port = remote.port(),
        );
        command("pfctl", &args(&["-a", &anchor, "-f", "-"]), Some(&rules))?;
        self.cleanup
            .push(("pfctl", args(&["-a", &anchor, "-F", "nat"])));
        self.cleanup
            .push(("pfctl", args(&["-a", &anchor, "-F", "rules"])));
        self.cleanup.push((
            "pfctl",
            args(&[
                "-k",
                &self.local.to_string(),
                "-k",
                &remote.ip().to_string(),
            ]),
        ));
        let output = command("pfctl", &args(&["-E"]), None)?;
        let token = output
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("Token :")
                    .or_else(|| line.trim().strip_prefix("Token:"))
            })
            .map(str::trim)
            .ok_or_else(|| {
                io::Error::other(format!(
                    "mimic could not read PF enable reference: {output}"
                ))
            })?;
        self.cleanup.insert(0, ("pfctl", args(&["-X", token])));
        Ok(())
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        for (program, args) in self.cleanup.iter().rev() {
            if let Err(e) = command(program, args, None) {
                tracing::warn!("{e}");
            }
        }
    }
}

fn outbound_interface(remote: IpAddr) -> io::Result<String> {
    #[cfg(target_os = "linux")]
    let output = command(
        "ip",
        &args(&[
            if remote.is_ipv6() { "-6" } else { "-4" },
            "route",
            "get",
            &remote.to_string(),
        ]),
        None,
    )?;
    #[cfg(target_os = "linux")]
    let interface = output
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .find(|w| w[0] == "dev")
        .map(|w| w[1].to_string());
    #[cfg(target_os = "macos")]
    let output = command(
        "route",
        &args(&[
            "-n",
            "get",
            if remote.is_ipv6() { "-inet6" } else { "-inet" },
            &remote.to_string(),
        ]),
        None,
    )?;
    #[cfg(target_os = "macos")]
    let interface = output.lines().find_map(|line| {
        line.trim()
            .strip_prefix("interface:")
            .map(|s| s.trim().to_string())
    });
    interface.ok_or_else(|| {
        io::Error::other("mimic cannot determine outbound interface; set mimic.interface")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ipv6_subnets_are_distinct_and_keep_the_gateway_on_link() {
        for id in [0, 1, 16383] {
            let (IpAddr::V6(gateway), IpAddr::V6(local)) = subnet_addresses(id, true) else {
                panic!()
            };
            assert!(gateway.is_unique_local());
            assert_eq!(gateway.to_bits() >> 16, local.to_bits() >> 16);
            assert_ne!(local, gateway);
            assert_ne!(IpAddr::V6(local), subnet_addresses(id + 1, true).1);
        }
        assert_eq!(
            subnet_addresses(16383, false).1,
            "198.19.255.254".parse::<IpAddr>().unwrap()
        );
    }
}
