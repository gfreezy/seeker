use std::io;
use std::process::Command;

#[derive(Debug)]
struct Redirect {
    program: &'static str,
    cidr: String,
    port: u16,
}

impl Redirect {
    fn args(&self, op: &str) -> Vec<String> {
        [
            "-w",
            "5",
            "-t",
            "nat",
            op,
            "PREROUTING",
            "-d",
            &self.cidr,
            "-p",
            "tcp",
            "-j",
            "REDIRECT",
            "--to-ports",
            &self.port.to_string(),
        ]
        .into_iter()
        .map(String::from)
        .collect()
    }

    fn apply(&self, op: &str) -> io::Result<()> {
        let output = Command::new(self.program)
            .args(self.args(op))
            .output()
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", self.program)))?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "{} redirect for {}: {}",
                self.program,
                self.cidr,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }
}

pub struct IptablesSetup {
    rules: Vec<Redirect>,
    installed: usize,
}

impl IptablesSetup {
    pub fn new(port: u16, cidr: String) -> Self {
        Self {
            rules: vec![Redirect {
                program: "iptables",
                cidr,
                port,
            }],
            installed: 0,
        }
    }

    pub fn with_ipv6(mut self, base: std::net::Ipv6Addr) -> Self {
        // Fake AAAA records only use the /96 containing the configured address.
        let network = std::net::Ipv6Addr::from(base.to_bits() & !(u32::MAX as u128));
        self.rules.push(Redirect {
            program: "ip6tables",
            cidr: format!("{network}/96"),
            port: self.rules[0].port,
        });
        self
    }

    pub fn start(&mut self) -> io::Result<()> {
        self.install_with(|rule, op| rule.apply(op))
    }

    fn install_with(
        &mut self,
        mut apply: impl FnMut(&Redirect, &str) -> io::Result<()>,
    ) -> io::Result<()> {
        while self.installed < self.rules.len() {
            if let Err(error) = apply(&self.rules[self.installed], "-A") {
                self.remove_with(apply);
                return Err(error);
            }
            self.installed += 1;
        }
        Ok(())
    }

    fn remove_with(&mut self, mut apply: impl FnMut(&Redirect, &str) -> io::Result<()>) {
        while self.installed > 0 {
            self.installed -= 1;
            if let Err(e) = apply(&self.rules[self.installed], "-D") {
                tracing::warn!("failed to remove redirect: {e}");
            }
        }
    }
}

impl Drop for IptablesSetup {
    fn drop(&mut self) {
        self.remove_with(|rule, op| rule.apply(op));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_redirect_uses_only_fake_prefix_and_rolls_back_partial_setup() {
        let mut setup = IptablesSetup::new(1300, "11.0.0.0/16".into())
            .with_ipv6("fd12:3456::1".parse().unwrap());
        let mut calls = vec![];
        let result = setup.install_with(|rule, op| {
            calls.push((rule.program, rule.args(op).join(" ")));
            if rule.program == "ip6tables" {
                Err(io::Error::other("unavailable"))
            } else {
                Ok(())
            }
        });
        assert!(result.is_err());
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].0, "iptables");
        assert_eq!(
            calls[1],
            (
                "ip6tables",
                "-w 5 -t nat -A PREROUTING -d fd12:3456::/96 -p tcp -j REDIRECT --to-ports 1300"
                    .to_string()
            )
        );
        assert_eq!(calls[2].1, calls[0].1.replace("-A", "-D"));
        assert_eq!(setup.installed, 0);
    }
}
