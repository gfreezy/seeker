use std::collections::BTreeMap;
use std::str::FromStr;
use std::{error, fmt};
use std::{fmt::Debug, net::SocketAddr};

use crate::Address;
use base64::Engine;
use bytes::Bytes;
use crypto::CipherType;
use serde::Deserialize;
use tcp_connection::ObfsMode;
use tracing::error;
use url::Url;

/// Server address
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum DnsServerAddr {
    /// IP Address
    UdpSocketAddr(SocketAddr),
    /// eg. tcp://114.114.114.114:53
    TcpSocketAddr(#[serde(deserialize_with = "deserialize_dns_url")] Url),
}

fn deserialize_dns_url<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Url, D::Error> {
    use serde::de::Error;
    let url = Url::deserialize(d)?;
    if !["tcp", "tls"].contains(&url.scheme())
        || url.port().is_none()
        || url
            .host_str()
            .and_then(|host| {
                host.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .ok()
            })
            .is_none()
    {
        return Err(Error::custom(
            "expected a DNS server such as tcp://[::1]:53",
        ));
    }
    Ok(url)
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq, Hash, Copy)]
pub enum ServerProtocol {
    #[serde(alias = "http")]
    Http,
    #[serde(alias = "https")]
    Https,
    #[serde(alias = "socks5")]
    Socks5,
    #[serde(alias = "ss")]
    Shadowsocks,
    #[serde(alias = "hy2")]
    Hysteria2,
    #[serde(alias = "trojan")]
    Trojan,
    #[serde(alias = "vmess")]
    Vmess,
    #[serde(alias = "vless")]
    Vless,
}

/// VMess encryption method
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
pub enum VMessSecurity {
    #[serde(alias = "auto")]
    Auto,
    #[serde(alias = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(alias = "chacha20-poly1305", alias = "chacha20-ietf-poly1305")]
    ChaCha20Poly1305,
    #[serde(alias = "aes-128-cfb", alias = "legacy")]
    Aes128Cfb,
    #[serde(alias = "none", alias = "zero")]
    None,
}

impl VMessSecurity {
    pub fn as_str(&self) -> &'static str {
        match self {
            VMessSecurity::Auto => "auto",
            VMessSecurity::Aes128Gcm => "aes-128-gcm",
            VMessSecurity::ChaCha20Poly1305 => "chacha20-poly1305",
            VMessSecurity::Aes128Cfb => "aes-128-cfb",
            VMessSecurity::None => "none",
        }
    }
}

impl std::fmt::Display for VMessSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// VLESS flow control
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
pub enum VlessFlow {
    #[serde(alias = "xtls-rprx-vision")]
    XtlsRprxVision,
    #[serde(alias = "xtls-rprx-vision-udp443")]
    XtlsRprxVisionUdp443,
}

impl VlessFlow {
    pub fn as_str(&self) -> &'static str {
        match self {
            VlessFlow::XtlsRprxVision => "xtls-rprx-vision",
            VlessFlow::XtlsRprxVisionUdp443 => "xtls-rprx-vision-udp443",
        }
    }
}

impl std::fmt::Display for VlessFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Display for ServerProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerProtocol::Http => write!(f, "http"),
            ServerProtocol::Https => write!(f, "https"),
            ServerProtocol::Socks5 => write!(f, "socks5"),
            ServerProtocol::Shadowsocks => write!(f, "ss"),
            ServerProtocol::Hysteria2 => write!(f, "hy2"),
            ServerProtocol::Trojan => write!(f, "trojan"),
            ServerProtocol::Vmess => write!(f, "vmess"),
            ServerProtocol::Vless => write!(f, "vless"),
        }
    }
}

/// WebSocket request path and additional HTTP headers.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Hash)]
pub struct WebSocketOptions {
    #[serde(default = "default_websocket_path")]
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

fn default_websocket_path() -> String {
    "/".to_string()
}

impl Default for WebSocketOptions {
    fn default() -> Self {
        Self {
            path: default_websocket_path(),
            headers: BTreeMap::new(),
        }
    }
}

/// REALITY authentication and hybrid key exchange options.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Hash)]
pub struct RealityOptions {
    #[serde(rename = "public-key", alias = "public_key")]
    pub public_key: String,
    #[serde(default, rename = "short-id", alias = "short_id")]
    pub short_id: String,
    #[serde(
        default,
        rename = "support-x25519mlkem768",
        alias = "support_x25519mlkem768"
    )]
    pub support_x25519mlkem768: bool,
}

/// Configuration for a server
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ServerConfig {
    /// Server address
    name: String,
    addr: Address,
    protocol: ServerProtocol,
    username: Option<String>,
    password: Option<String>,
    method: Option<CipherType>,
    obfs: Option<Obfs>,
    /// TLS SNI for Hysteria2 (defaults to addr hostname)
    sni: Option<String>,
    /// Salamander obfuscation password for Hysteria2
    obfs_password: Option<String>,
    /// Skip TLS certificate verification for Hysteria2
    insecure: Option<bool>,
    /// Receive window bandwidth hint for Hysteria2 (Hysteria-CC-RX)
    recv_window: Option<u64>,
    mimic: Option<crate::MimicConfig>,
    /// VMess encryption method
    vmess_security: Option<VMessSecurity>,
    /// VLESS flow control
    flow: Option<VlessFlow>,
    network: Option<String>,
    tls: Option<bool>,
    udp: Option<bool>,
    ws_opts: Option<WebSocketOptions>,
    reality_opts: Option<RealityOptions>,
    client_fingerprint: Option<String>,
}

// Internal struct for deserializing both Seeker and Clash formats
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ServerConfigHelper {
    // Clash format with separate server and port (must come first to avoid conflicts)
    Clash {
        name: String,
        #[serde(alias = "type")]
        protocol: ClashProtocol,
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        #[serde(default)]
        #[serde(alias = "cipher")]
        #[serde(with = "cipher_type")]
        method: Option<CipherType>,
        #[serde(default)]
        obfs: Option<Obfs>,
        #[serde(default)]
        udp: Option<bool>,
        #[serde(default)]
        tls: Option<bool>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default, rename = "ws-opts", alias = "ws_opts")]
        ws_opts: Option<WebSocketOptions>,
        #[serde(default, rename = "reality-opts", alias = "reality_opts")]
        reality_opts: Option<RealityOptions>,
        #[serde(default, rename = "client-fingerprint", alias = "client_fingerprint")]
        client_fingerprint: Option<String>,
        // Hysteria2 / TLS fields
        #[serde(default)]
        #[serde(alias = "servername")]
        sni: Option<String>,
        #[serde(default)]
        obfs_password: Option<String>,
        #[serde(default)]
        #[serde(alias = "skip-cert-verify")]
        insecure: Option<bool>,
        #[serde(default)]
        recv_window: Option<u64>,
        #[serde(default)]
        mimic: Option<crate::MimicConfig>,
        // VMess fields
        #[serde(default)]
        vmess_security: Option<VMessSecurity>,
        // VLESS fields
        #[serde(default)]
        uuid: Option<String>,
        #[serde(default)]
        flow: Option<VlessFlow>,
    },
    // Seeker format
    Seeker {
        name: String,
        #[serde(alias = "server")]
        #[serde(with = "server_addr")]
        addr: Address,
        #[serde(alias = "type")]
        protocol: ServerProtocol,
        username: Option<String>,
        password: Option<String>,
        #[serde(default)]
        #[serde(alias = "cipher")]
        #[serde(with = "cipher_type")]
        method: Option<CipherType>,
        #[serde(default)]
        obfs: Option<Obfs>,
        #[serde(default)]
        udp: Option<bool>,
        #[serde(default)]
        tls: Option<bool>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default, rename = "ws-opts", alias = "ws_opts")]
        ws_opts: Option<WebSocketOptions>,
        #[serde(default, rename = "reality-opts", alias = "reality_opts")]
        reality_opts: Option<RealityOptions>,
        #[serde(default, rename = "client-fingerprint", alias = "client_fingerprint")]
        client_fingerprint: Option<String>,
        // Hysteria2 / TLS fields
        #[serde(default)]
        #[serde(alias = "servername")]
        sni: Option<String>,
        #[serde(default)]
        obfs_password: Option<String>,
        #[serde(default)]
        #[serde(alias = "skip-cert-verify")]
        insecure: Option<bool>,
        #[serde(default)]
        recv_window: Option<u64>,
        #[serde(default)]
        mimic: Option<crate::MimicConfig>,
        // VMess fields
        #[serde(default)]
        vmess_security: Option<VMessSecurity>,
        // VLESS fields
        #[serde(default)]
        uuid: Option<String>,
        #[serde(default)]
        flow: Option<VlessFlow>,
    },
}

// Clash protocol types map to our ServerProtocol
#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ClashProtocol {
    Ss,
    Socks5,
    Http,
    Https,
    Hy2,
    Hysteria2,
    Trojan,
    Vmess,
    Vless,
}

impl From<ClashProtocol> for ServerProtocol {
    fn from(clash: ClashProtocol) -> Self {
        match clash {
            ClashProtocol::Ss => ServerProtocol::Shadowsocks,
            ClashProtocol::Socks5 => ServerProtocol::Socks5,
            ClashProtocol::Http => ServerProtocol::Http,
            ClashProtocol::Https => ServerProtocol::Https,
            ClashProtocol::Hy2 | ClashProtocol::Hysteria2 => ServerProtocol::Hysteria2,
            ClashProtocol::Trojan => ServerProtocol::Trojan,
            ClashProtocol::Vmess => ServerProtocol::Vmess,
            ClashProtocol::Vless => ServerProtocol::Vless,
        }
    }
}

impl<'de> Deserialize<'de> for ServerConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        let config = match ServerConfigHelper::deserialize(deserializer)? {
            ServerConfigHelper::Clash {
                name,
                protocol,
                server,
                port,
                username,
                password,
                method,
                obfs,
                udp,
                tls,
                network,
                ws_opts,
                reality_opts,
                client_fingerprint,
                sni,
                obfs_password,
                insecure,
                recv_window,
                mimic,
                vmess_security,
                uuid,
                flow,
            } => {
                let addr = Address::from((server, port));
                Ok(ServerConfig {
                    name,
                    addr,
                    protocol: protocol.into(),
                    username: username.or(uuid),
                    password,
                    method,
                    obfs,
                    sni,
                    obfs_password,
                    insecure,
                    recv_window,
                    mimic,
                    vmess_security,
                    flow,
                    network,
                    tls,
                    udp,
                    ws_opts,
                    reality_opts,
                    client_fingerprint,
                })
            }
            ServerConfigHelper::Seeker {
                name,
                addr,
                protocol,
                username,
                password,
                method,
                obfs,
                udp,
                tls,
                network,
                ws_opts,
                reality_opts,
                client_fingerprint,
                sni,
                obfs_password,
                insecure,
                recv_window,
                mimic,
                vmess_security,
                uuid,
                flow,
            } => Ok(ServerConfig {
                name,
                addr,
                protocol,
                username: username.or(uuid),
                password,
                method,
                obfs,
                sni,
                obfs_password,
                insecure,
                recv_window,
                mimic,
                vmess_security,
                flow,
                network,
                tls,
                udp,
                ws_opts,
                reality_opts,
                client_fingerprint,
            }),
        }?;
        if let Some(mimic) = config.mimic() {
            mimic.validate().map_err(Error::custom)?;
            if mimic.enabled && config.protocol() != ServerProtocol::Hysteria2 {
                return Err(Error::custom(
                    "mimic is only supported for Hysteria2 servers",
                ));
            }
        }
        Ok(config)
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Hash)]
pub struct Obfs {
    pub mode: ObfsMode,
    pub host: String,
}

impl Obfs {
    fn new(mode: ObfsMode, to_string: String) -> Self {
        Obfs {
            mode,
            host: to_string,
        }
    }
}

mod cipher_type {
    use crypto::CipherType;
    use serde::de::Error;
    use serde::{Deserialize, Deserializer};
    use std::str::FromStr;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<CipherType>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s: Option<String> = Option::deserialize(deserializer)?;
        match s {
            None => Ok(None),
            Some(s) => Ok(Some(CipherType::from_str(&s).map_err(Error::custom)?)),
        }
    }
}

mod server_addr {
    use crate::Address;
    use serde::de::Error;
    use serde::{Deserialize, Deserializer};
    use std::str::FromStr;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Address, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Address::from_str(&s)
            .map_err(|_| Error::custom(format!("invalid value: {s}, ip:port or domain:port")))
    }
}

impl ServerConfig {
    pub fn new(
        name: String,
        addr: Address,
        protocol: ServerProtocol,
        username: Option<String>,
        password: Option<String>,
        method: Option<CipherType>,
        obfs: Option<Obfs>,
    ) -> Self {
        Self {
            name,
            addr,
            protocol,
            username,
            password,
            method,
            obfs,
            sni: None,
            obfs_password: None,
            insecure: None,
            recv_window: None,
            mimic: None,
            vmess_security: None,
            flow: None,
            network: None,
            tls: None,
            udp: None,
            ws_opts: None,
            reality_opts: None,
            client_fingerprint: None,
        }
    }

    /// Get server name
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Get server address
    pub fn addr(&self) -> &Address {
        &self.addr
    }

    /// Get server protocol
    pub fn protocol(&self) -> ServerProtocol {
        self.protocol
    }

    /// Get encryption key
    pub fn key(&self) -> Option<Bytes> {
        Some(self.method()?.bytes_to_key(self.password()?.as_bytes()))
    }

    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    /// Get password
    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }
    /// Get method
    pub fn method(&self) -> Option<CipherType> {
        self.method
    }

    pub fn obfs(&self) -> Option<&Obfs> {
        self.obfs.as_ref()
    }

    /// Get TLS SNI for Hysteria2
    pub fn sni(&self) -> Option<&str> {
        self.sni.as_deref()
    }

    /// Get Salamander obfuscation password for Hysteria2
    pub fn obfs_password(&self) -> Option<&str> {
        self.obfs_password.as_deref()
    }

    /// Get insecure flag for Hysteria2
    pub fn insecure(&self) -> bool {
        self.insecure.unwrap_or(false)
    }

    /// Get receive window for Hysteria2
    pub fn recv_window(&self) -> Option<u64> {
        self.recv_window
    }

    pub fn mimic(&self) -> Option<&crate::MimicConfig> {
        self.mimic.as_ref()
    }

    /// Get VMess encryption method
    pub fn vmess_security(&self) -> Option<VMessSecurity> {
        self.vmess_security
    }

    /// Get VLESS flow control
    pub fn flow(&self) -> Option<VlessFlow> {
        self.flow
    }

    pub fn network(&self) -> &str {
        self.network.as_deref().unwrap_or("tcp")
    }

    /// Existing VLESS configurations use TLS when the field is omitted.
    pub fn tls_enabled(&self) -> bool {
        self.tls.unwrap_or(true)
    }

    pub fn udp_enabled(&self) -> bool {
        self.udp.unwrap_or(true)
    }

    pub fn reality_opts(&self) -> Option<&RealityOptions> {
        self.reality_opts.as_ref()
    }
    pub fn client_fingerprint(&self) -> Option<&str> {
        self.client_fingerprint.as_deref()
    }

    pub fn ws_opts(&self) -> Option<&WebSocketOptions> {
        self.ws_opts.as_ref()
    }

    pub fn from_url(encoded: &str) -> Result<ServerConfig, UrlParseError> {
        let parsed = Url::parse(encoded).map_err(UrlParseError::from)?;

        match parsed.scheme() {
            "ss" => {}
            "trojan" => return Self::from_trojan_url(&parsed),
            "vmess" => return Self::from_vmess_url(&parsed),
            "vless" => return Self::from_vless_url(&parsed),
            _ => return Err(UrlParseError::InvalidScheme),
        }

        let user_info = parsed.username();
        if user_info.is_empty() {
            // This maybe a QRCode URL, which is ss://BASE64-URL-ENCODE(pass:encrypt@hostname:port)

            let encoded = match parsed.host_str() {
                Some(e) => e,
                None => return Err(UrlParseError::MissingHost),
            };

            let mut decoded_body = match crate::URL_SAFE_ENGINE.decode(encoded) {
                Ok(b) => match String::from_utf8(b) {
                    Ok(b) => b,
                    Err(..) => return Err(UrlParseError::InvalidServerAddr),
                },
                Err(err) => {
                    error!(
                        "failed to parse legacy ss://ENCODED with Base64, err: {}",
                        err
                    );
                    return Err(UrlParseError::InvalidServerAddr);
                }
            };

            decoded_body.insert_str(0, "ss://");
            if let Some(fragment) = parsed.fragment() {
                decoded_body.push_str(&format!("#{}", fragment));
            }
            // Parse it like ss://method:password@host:port
            return ServerConfig::from_url(&decoded_body);
        }

        let (method, pwd) = match parsed.password() {
            Some(password) => {
                // Plain method:password without base64 encoded

                let m = match percent_encoding::percent_decode_str(user_info).decode_utf8() {
                    Ok(m) => m,
                    Err(err) => {
                        error!(
                            "failed to parse percent-encoded method in userinfo, err: {}",
                            err
                        );
                        return Err(UrlParseError::InvalidAuthInfo);
                    }
                };

                let p = match percent_encoding::percent_decode_str(password).decode_utf8() {
                    Ok(m) => m,
                    Err(err) => {
                        error!(
                            "failed to parse percent-encoded password in userinfo, err: {}",
                            err
                        );
                        return Err(UrlParseError::InvalidAuthInfo);
                    }
                };

                (m, p)
            }
            None => {
                let account = match crate::URL_SAFE_ENGINE.decode(user_info) {
                    Ok(account) => match String::from_utf8(account) {
                        Ok(ac) => ac,
                        Err(..) => return Err(UrlParseError::InvalidAuthInfo),
                    },
                    Err(err) => {
                        error!("failed to parse UserInfo with Base64, err: {}", err);
                        return Err(UrlParseError::InvalidUserInfo);
                    }
                };

                let mut sp2 = account.splitn(2, ':');
                let (m, p) = match (sp2.next(), sp2.next()) {
                    (Some(m), Some(p)) => (m, p),
                    _ => return Err(UrlParseError::InvalidUserInfo),
                };

                (m.to_owned().into(), p.to_owned().into())
            }
        };

        let host = match parsed.host_str() {
            Some(host) => host,
            None => return Err(UrlParseError::MissingHost),
        };

        let port = parsed.port().unwrap_or(8388);

        let name_percent_encoding = parsed.fragment().unwrap_or(host);
        let name = percent_encoding::percent_decode_str(name_percent_encoding)
            .decode_utf8_lossy()
            .to_string();
        let method: CipherType =
            CipherType::from_str(&method).map_err(|_| UrlParseError::InvalidProtocol)?;

        let mut obfs_mode = None;
        let mut obfs_host = None;
        for (key, value) in parsed.query_pairs() {
            if key != "plugin" {
                continue;
            }

            let mut vsp = value.split(';');
            // only obfs-local plugin is supported
            if vsp.next() != Some("obfs-local") {
                break;
            }

            for arg in vsp {
                match arg.split_once('=') {
                    Some(("obfs", "http")) => obfs_mode = Some(ObfsMode::Http),
                    Some(("obfs-host", s)) => obfs_host = Some(s.to_string()),
                    Some(other) => error!("Unsupported plugin argument: {:?}", other),
                    None => {}
                }
            }
        }

        let obfs = match (obfs_mode, obfs_host) {
            (Some(mode), Some(host)) => Some(Obfs::new(mode, host)),
            (Some(mode), None) => Some(Obfs::new(mode, host.to_string())),
            (None, Some(_)) => {
                error!("obfs-host is set but obfs is not");
                None
            }
            (None, None) => None,
        };

        let svrconfig = ServerConfig::new(
            name,
            Address::from((host.to_string(), port)),
            ServerProtocol::Shadowsocks,
            None,
            Some(pwd.to_string()),
            Some(method),
            obfs,
        );

        Ok(svrconfig)
    }

    /// Parse trojan:// URL
    ///
    /// Format: trojan://password@host:port?peer=sni&allowInsecure=1#name
    fn from_trojan_url(parsed: &Url) -> Result<ServerConfig, UrlParseError> {
        let host = match parsed.host_str() {
            Some(host) => host,
            None => return Err(UrlParseError::MissingHost),
        };

        let port = parsed.port().unwrap_or(443);

        // Password is the userinfo (username part)
        let password = parsed.username();
        if password.is_empty() {
            return Err(UrlParseError::InvalidAuthInfo);
        }
        let password = percent_encoding::percent_decode_str(password)
            .decode_utf8_lossy()
            .to_string();

        // Name from fragment, fallback to host
        let name_percent_encoding = parsed.fragment().unwrap_or(host);
        let name = percent_encoding::percent_decode_str(name_percent_encoding)
            .decode_utf8_lossy()
            .to_string();

        // Parse query parameters
        let mut sni = None;
        let mut insecure = None;
        for (key, value) in parsed.query_pairs() {
            match key.as_ref() {
                "peer" | "sni" => sni = Some(value.to_string()),
                "allowInsecure" => insecure = Some(value == "1" || value == "true"),
                _ => {}
            }
        }

        Ok(ServerConfig {
            name,
            addr: Address::from((host.to_string(), port)),
            protocol: ServerProtocol::Trojan,
            username: None,
            password: Some(password),
            method: None,
            obfs: None,
            sni,
            obfs_password: None,
            insecure,
            recv_window: None,
            mimic: None,
            vmess_security: None,
            flow: None,
            network: None,
            tls: None,
            udp: None,
            ws_opts: None,
            reality_opts: None,
            client_fingerprint: None,
        })
    }
    /// Parse vmess:// URL
    ///
    /// Format: vmess://base64({json})
    /// JSON: {"v":"2","ps":"name","add":"host","port":"443","id":"uuid","aid":"0","scy":"auto","net":"tcp","tls":"","sni":""}
    fn from_vmess_url(parsed: &Url) -> Result<ServerConfig, UrlParseError> {
        // vmess:// URLs have the JSON base64-encoded as the host part
        let encoded = match parsed.host_str() {
            Some(e) => e,
            None => return Err(UrlParseError::MissingHost),
        };

        let decoded = crate::URL_SAFE_ENGINE
            .decode(encoded)
            .or_else(|_| {
                // Try standard base64 (with padding) as well
                use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
                let standard =
                    GeneralPurpose::new(&base64::alphabet::STANDARD, GeneralPurposeConfig::new());
                standard.decode(encoded)
            })
            .map_err(|_| UrlParseError::InvalidServerAddr)?;

        let json_str = String::from_utf8(decoded).map_err(|_| UrlParseError::InvalidServerAddr)?;

        let json: serde_json::Value =
            serde_json::from_str(&json_str).map_err(|_| UrlParseError::InvalidServerAddr)?;

        let add = json["add"].as_str().ok_or(UrlParseError::MissingHost)?;
        let port = json["port"]
            .as_str()
            .and_then(|s| s.parse::<u16>().ok())
            .or_else(|| json["port"].as_u64().map(|p| p as u16))
            .unwrap_or(443);
        let uuid = json["id"].as_str().ok_or(UrlParseError::InvalidAuthInfo)?;
        let name = json["ps"].as_str().unwrap_or(add).to_string();
        let security_str = json["scy"].as_str().unwrap_or("auto");
        let security: VMessSecurity =
            serde_json::from_value(serde_json::Value::String(security_str.to_string()))
                .unwrap_or(VMessSecurity::Auto);
        let sni = json["sni"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        Ok(ServerConfig {
            name,
            addr: Address::from((add.to_string(), port)),
            protocol: ServerProtocol::Vmess,
            username: Some(uuid.to_string()),
            password: None,
            method: None,
            obfs: None,
            sni,
            obfs_password: None,
            insecure: None,
            recv_window: None,
            mimic: None,
            vmess_security: Some(security),
            flow: None,
            network: None,
            tls: None,
            udp: None,
            ws_opts: None,
            reality_opts: None,
            client_fingerprint: None,
        })
    }

    /// Parse vless:// URL
    ///
    /// Format: vless://uuid@host:port?security=tls&sni=xxx&allowInsecure=1#name
    fn from_vless_url(parsed: &Url) -> Result<ServerConfig, UrlParseError> {
        let host = match parsed.host_str() {
            Some(host) => host,
            None => return Err(UrlParseError::MissingHost),
        };

        let port = parsed.port().unwrap_or(443);

        // UUID is the userinfo (username part)
        let uuid = parsed.username();
        if uuid.is_empty() {
            return Err(UrlParseError::InvalidAuthInfo);
        }
        let uuid = percent_encoding::percent_decode_str(uuid)
            .decode_utf8_lossy()
            .to_string();

        // Name from fragment, fallback to host
        let name_percent_encoding = parsed.fragment().unwrap_or(host);
        let name = percent_encoding::percent_decode_str(name_percent_encoding)
            .decode_utf8_lossy()
            .to_string();

        // Parse query parameters
        let mut sni = None;
        let mut insecure = None;
        let mut flow = None;
        let mut network = None;
        let mut tls = None;
        let mut security = None;
        let mut public_key = None;
        let mut short_id = String::new();
        let mut client_fingerprint = None;
        let mut hybrid = true;
        for (key, value) in parsed.query_pairs() {
            match key.as_ref() {
                "security" => {
                    tls = Some(value != "none");
                    security = Some(value.to_string());
                }
                "type" => network = Some(value.to_string()),
                "pbk" => public_key = Some(value.to_string()),
                "sid" => short_id = value.to_string(),
                "fp" => client_fingerprint = Some(value.to_string()),
                "support-x25519mlkem768" => hybrid = value == "true" || value == "1",
                "sni" => sni = Some(value.to_string()),
                "allowInsecure" => insecure = Some(value == "1" || value == "true"),
                "flow" => {
                    flow =
                        serde_json::from_value(serde_json::Value::String(value.to_string())).ok();
                }
                _ => {}
            }
        }

        let reality_opts = if security.as_deref() == Some("reality") {
            Some(RealityOptions {
                public_key: public_key.ok_or(UrlParseError::InvalidAuthInfo)?,
                short_id,
                support_x25519mlkem768: hybrid,
            })
        } else {
            None
        };

        Ok(ServerConfig {
            name,
            addr: Address::from((host.to_string(), port)),
            protocol: ServerProtocol::Vless,
            username: Some(uuid),
            password: None,
            method: None,
            obfs: None,
            sni,
            obfs_password: None,
            insecure,
            recv_window: None,
            mimic: None,
            vmess_security: None,
            flow,
            network,
            tls,
            udp: None,
            ws_opts: None,
            reality_opts,
            client_fingerprint,
        })
    }
}

/// Shadowsocks URL parsing Error
#[derive(Debug, Clone)]
pub enum UrlParseError {
    ParseError(url::ParseError),
    InvalidScheme,
    InvalidUserInfo,
    InvalidProtocol,
    MissingHost,
    InvalidAuthInfo,
    InvalidServerAddr,
    InvalidQueryString,
}

impl From<url::ParseError> for UrlParseError {
    fn from(err: url::ParseError) -> UrlParseError {
        UrlParseError::ParseError(err)
    }
}

impl fmt::Display for UrlParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            UrlParseError::ParseError(ref err) => fmt::Display::fmt(err, f),
            UrlParseError::InvalidScheme => write!(f, "URL must have \"ss://\" scheme"),
            UrlParseError::InvalidUserInfo => write!(f, "invalid user info"),
            UrlParseError::MissingHost => write!(f, "missing host"),
            UrlParseError::InvalidAuthInfo => write!(f, "invalid authentication info"),
            UrlParseError::InvalidServerAddr => write!(f, "invalid server address"),
            UrlParseError::InvalidQueryString => write!(f, "invalid query string"),
            UrlParseError::InvalidProtocol => write!(f, "invalid protocol"),
        }
    }
}

impl error::Error for UrlParseError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match *self {
            UrlParseError::ParseError(ref err) => Some(err as &dyn error::Error),
            UrlParseError::InvalidScheme => None,
            UrlParseError::InvalidUserInfo => None,
            UrlParseError::InvalidProtocol => None,
            UrlParseError::MissingHost => None,
            UrlParseError::InvalidAuthInfo => None,
            UrlParseError::InvalidServerAddr => None,
            UrlParseError::InvalidQueryString => None,
        }
    }
}

impl FromStr for ServerConfig {
    type Err = UrlParseError;

    fn from_str(s: &str) -> Result<ServerConfig, Self::Err> {
        ServerConfig::from_url(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reality_yaml_fields_in_both_formats() {
        for address in [
            "server: proxy.example.com\nport: 443",
            "addr: proxy.example.com:443",
        ] {
            let yaml = format!(
                "name: reality\ntype: vless\n{address}\nuuid: 00000000-0000-0000-0000-000000000000\nnetwork: tcp\ntls: true\nudp: false\nflow: xtls-rprx-vision\nservername: example.com\nclient-fingerprint: chrome\nreality-opts:\n  public-key: CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk\n  short-id: aabb\n  support-x25519mlkem768: true\n"
            );
            let config: ServerConfig = serde_yaml::from_str(&yaml).unwrap();
            assert_eq!(config.client_fingerprint(), Some("chrome"));
            let reality = config.reality_opts().unwrap();
            assert_eq!(reality.short_id, "aabb");
            assert!(reality.support_x25519mlkem768);
            assert_eq!(config.sni(), Some("example.com"));
            assert!(!config.udp_enabled());
        }
    }

    #[test]
    fn reality_url_preserves_authentication() {
        let config = ServerConfig::from_str("vless://00000000-0000-0000-0000-000000000000@proxy.example.com:443?security=reality&type=tcp&flow=xtls-rprx-vision&sni=example.com&fp=chrome&pbk=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk&sid=aabb#reality").unwrap();
        assert!(config.tls_enabled());
        assert_eq!(config.network(), "tcp");
        assert_eq!(config.client_fingerprint(), Some("chrome"));
        assert_eq!(config.reality_opts().unwrap().short_id, "aabb");
        assert!(config.reality_opts().unwrap().support_x25519mlkem768);
        assert!(
            ServerConfig::from_str("vless://uuid@proxy.example.com:443?security=reality").is_err()
        );
    }

    #[test]
    fn test_parse_ss_url() -> Result<(), UrlParseError> {
        let url = "ss://YWVzLTI1Ni1nY206MTE0NTE0@1eae257e44aa9d5b.jijifun.com:30002/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dc61be5399e.microsoft.com#%E9%A6%99%E6%B8%AF-ByWave+01";
        let server_config = ServerConfig::from_str(url)?;
        assert_eq!(server_config.name, "香港-ByWave+01");
        assert_eq!(server_config.protocol(), ServerProtocol::Shadowsocks);
        assert_eq!(
            server_config.obfs(),
            Some(&Obfs {
                mode: ObfsMode::Http,
                host: "c61be5399e.microsoft.com".to_string()
            })
        );
        assert_eq!(server_config.method(), Some(CipherType::Aes256Gcm));
        Ok(())
    }

    #[test]
    fn test_parse_trojan_url() -> Result<(), UrlParseError> {
        let url = "trojan://00000000-0000-0000-0000-000000000000@proxy.example.org:56201?peer=sni.example.net#Hong%20Kong-01";
        let server_config = ServerConfig::from_str(url)?;
        assert_eq!(server_config.name(), "Hong Kong-01");
        assert_eq!(server_config.protocol(), ServerProtocol::Trojan);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("proxy.example.org:56201").unwrap()
        );
        assert_eq!(
            server_config.password(),
            Some("00000000-0000-0000-0000-000000000000")
        );
        assert_eq!(server_config.sni(), Some("sni.example.net"));
        assert!(!server_config.insecure());
        Ok(())
    }

    #[test]
    fn test_parse_trojan_url_with_insecure() -> Result<(), UrlParseError> {
        let url = "trojan://mypassword@example.com:443?allowInsecure=1#MyServer";
        let server_config = ServerConfig::from_str(url)?;
        assert_eq!(server_config.name(), "MyServer");
        assert_eq!(server_config.protocol(), ServerProtocol::Trojan);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:443").unwrap()
        );
        assert_eq!(server_config.password(), Some("mypassword"));
        assert_eq!(server_config.sni(), None);
        assert!(server_config.insecure());
        Ok(())
    }

    #[test]
    fn test_parse_trojan_url_minimal() -> Result<(), UrlParseError> {
        let url = "trojan://pass@host.com:443";
        let server_config = ServerConfig::from_str(url)?;
        assert_eq!(server_config.name(), "host.com");
        assert_eq!(server_config.protocol(), ServerProtocol::Trojan);
        assert_eq!(server_config.password(), Some("pass"));
        assert_eq!(server_config.sni(), None);
        assert!(!server_config.insecure());
        Ok(())
    }

    #[test]
    fn test_parse_ss_url_with_base64() -> Result<(), UrlParseError> {
        let url = "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTozMnNzZGZAZmJub2RlLWFsbC42cHpmd2YuY29tOjU2MDAz#%5BSS%5D%20Hong%20Kong-02";
        let server_config = ServerConfig::from_str(url)?;
        assert_eq!(server_config.name, "[SS] Hong Kong-02");
        assert_eq!(server_config.protocol(), ServerProtocol::Shadowsocks);
        Ok(())
    }

    #[test]
    fn test_parse_clash_format() {
        let yaml = r#"
name: "[SS] Hong Kong-20"
type: ss
server: example.com
port: 56020
cipher: chacha20-ietf-poly1305
password: password
udp: true
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "[SS] Hong Kong-20");
        assert_eq!(server_config.protocol(), ServerProtocol::Shadowsocks);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:56020").unwrap()
        );
        assert_eq!(
            server_config.method(),
            Some(CipherType::ChaCha20IetfPoly1305)
        );
        assert_eq!(server_config.password(), Some("password"));
    }

    #[test]
    fn test_parse_seeker_format() {
        let yaml = r#"
name: server-ss1
addr: domain-to-ss-server.com:8388
protocol: Shadowsocks
method: chacha20-ietf
password: password
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-ss1");
        assert_eq!(server_config.protocol(), ServerProtocol::Shadowsocks);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("domain-to-ss-server.com:8388").unwrap()
        );
        assert_eq!(server_config.method(), Some(CipherType::ChaCha20Ietf));
        assert_eq!(server_config.password(), Some("password"));
    }

    #[test]
    fn test_parse_clash_socks5_format() {
        let yaml = r#"
name: "My SOCKS5"
type: socks5
server: 127.0.0.1
port: 1080
username: myuser
password: mypass
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "My SOCKS5");
        assert_eq!(server_config.protocol(), ServerProtocol::Socks5);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("127.0.0.1:1080").unwrap()
        );
        assert_eq!(server_config.username(), Some("myuser"));
        assert_eq!(server_config.password(), Some("mypass"));
    }

    #[test]
    fn test_parse_seeker_format_with_server_alias() {
        // Test using 'server' alias instead of 'addr'
        let yaml = r#"
name: server-ss-alias
server: example.com:8388
protocol: Shadowsocks
method: aes-256-gcm
password: mypassword
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-ss-alias");
        assert_eq!(server_config.protocol(), ServerProtocol::Shadowsocks);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:8388").unwrap()
        );
        assert_eq!(server_config.method(), Some(CipherType::Aes256Gcm));
        assert_eq!(server_config.password(), Some("mypassword"));
    }

    #[test]
    fn test_parse_seeker_format_with_type_alias() {
        // Test using 'type' alias instead of 'protocol'
        let yaml = r#"
name: server-http
addr: 127.0.0.1:1087
type: Http
username: user
password: pass
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-http");
        assert_eq!(server_config.protocol(), ServerProtocol::Http);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("127.0.0.1:1087").unwrap()
        );
        assert_eq!(server_config.username(), Some("user"));
        assert_eq!(server_config.password(), Some("pass"));
    }

    #[test]
    fn test_parse_seeker_format_with_cipher_alias() {
        // Test using 'cipher' alias instead of 'method'
        let yaml = r#"
name: server-ss-cipher
addr: server.example.com:8388
protocol: Shadowsocks
cipher: chacha20-ietf-poly1305
password: secret
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-ss-cipher");
        assert_eq!(server_config.protocol(), ServerProtocol::Shadowsocks);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("server.example.com:8388").unwrap()
        );
        assert_eq!(
            server_config.method(),
            Some(CipherType::ChaCha20IetfPoly1305)
        );
        assert_eq!(server_config.password(), Some("secret"));
    }

    #[test]
    fn test_parse_seeker_format_with_all_aliases() {
        // Test using all aliases together
        let yaml = r#"
name: server-all-alias
server: test.com:9999
type: Shadowsocks
cipher: aes-128-gcm
password: test123
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-all-alias");
        assert_eq!(server_config.protocol(), ServerProtocol::Shadowsocks);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("test.com:9999").unwrap()
        );
        assert_eq!(server_config.method(), Some(CipherType::Aes128Gcm));
        assert_eq!(server_config.password(), Some("test123"));
    }

    #[test]
    fn test_parse_mixed_aliases_and_original() {
        // Test mixing aliases and original field names
        let yaml = r#"
name: server-mixed
server: mixed.com:7777
protocol: Shadowsocks
cipher: aes-256-gcm
password: mixed123
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-mixed");
        assert_eq!(server_config.protocol(), ServerProtocol::Shadowsocks);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("mixed.com:7777").unwrap()
        );
        assert_eq!(server_config.method(), Some(CipherType::Aes256Gcm));
        assert_eq!(server_config.password(), Some("mixed123"));
    }

    #[test]
    fn test_parse_protocol_aliases() {
        // Test protocol alias variations
        let test_cases = vec![
            ("http", ServerProtocol::Http),
            ("https", ServerProtocol::Https),
            ("socks5", ServerProtocol::Socks5),
            ("ss", ServerProtocol::Shadowsocks),
            ("hy2", ServerProtocol::Hysteria2),
            ("trojan", ServerProtocol::Trojan),
            ("vmess", ServerProtocol::Vmess),
            ("vless", ServerProtocol::Vless),
        ];

        for (alias, expected) in test_cases {
            let yaml = format!(
                r#"
name: test-{alias}
addr: 127.0.0.1:8080
protocol: {alias}
"#
            );
            let server_config: ServerConfig = serde_yaml::from_str(&yaml).unwrap();
            assert_eq!(
                server_config.protocol(),
                expected,
                "Failed for alias: {alias}"
            );
        }
    }

    #[test]
    fn test_parse_seeker_hysteria2_basic() {
        let yaml = r#"
name: server-hy2
addr: example.com:443
protocol: Hysteria2
password: my-auth-password
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-hy2");
        assert_eq!(server_config.protocol(), ServerProtocol::Hysteria2);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:443").unwrap()
        );
        assert_eq!(server_config.password(), Some("my-auth-password"));
        assert_eq!(server_config.sni(), None);
        assert_eq!(server_config.obfs_password(), None);
        assert!(!server_config.insecure());
        assert_eq!(server_config.recv_window(), None);
    }

    #[test]
    fn test_parse_seeker_hysteria2_full() {
        let yaml = r#"
name: server-hy2-full
addr: example.com:443
protocol: Hysteria2
password: my-auth-password
sni: custom.example.com
obfs_password: my-obfs-key
insecure: true
recv_window: 26214400
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-hy2-full");
        assert_eq!(server_config.protocol(), ServerProtocol::Hysteria2);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:443").unwrap()
        );
        assert_eq!(server_config.password(), Some("my-auth-password"));
        assert_eq!(server_config.sni(), Some("custom.example.com"));
        assert_eq!(server_config.obfs_password(), Some("my-obfs-key"));
        assert!(server_config.insecure());
        assert_eq!(server_config.recv_window(), Some(26214400));
    }

    #[test]
    fn test_parse_seeker_hysteria2_hy2_alias() {
        let yaml = r#"
name: server-hy2-alias
addr: example.com:443
protocol: hy2
password: test-password
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-hy2-alias");
        assert_eq!(server_config.protocol(), ServerProtocol::Hysteria2);
    }

    #[test]
    fn test_parse_clash_hysteria2_format() {
        let yaml = r#"
name: "HY2 Server"
type: hy2
server: example.com
port: 443
password: my-auth-password
sni: custom.example.com
obfs_password: my-obfs-key
insecure: true
recv_window: 26214400
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "HY2 Server");
        assert_eq!(server_config.protocol(), ServerProtocol::Hysteria2);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:443").unwrap()
        );
        assert_eq!(server_config.password(), Some("my-auth-password"));
        assert_eq!(server_config.sni(), Some("custom.example.com"));
        assert_eq!(server_config.obfs_password(), Some("my-obfs-key"));
        assert!(server_config.insecure());
        assert_eq!(server_config.recv_window(), Some(26214400));
    }

    #[test]
    fn test_parse_clash_hysteria2_full_name() {
        let yaml = r#"
name: "HY2 Full"
type: hysteria2
server: example.com
port: 443
password: password
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "HY2 Full");
        assert_eq!(server_config.protocol(), ServerProtocol::Hysteria2);
    }

    #[test]
    fn test_parse_seeker_trojan_basic() {
        let yaml = r#"
name: server-trojan
addr: example.com:443
protocol: Trojan
password: my-trojan-password
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-trojan");
        assert_eq!(server_config.protocol(), ServerProtocol::Trojan);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:443").unwrap()
        );
        assert_eq!(server_config.password(), Some("my-trojan-password"));
        assert_eq!(server_config.sni(), None);
        assert!(!server_config.insecure());
    }

    #[test]
    fn test_parse_seeker_trojan_with_sni() {
        let yaml = r#"
name: server-trojan-sni
addr: example.com:443
protocol: trojan
password: my-trojan-password
sni: custom.example.com
insecure: true
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-trojan-sni");
        assert_eq!(server_config.protocol(), ServerProtocol::Trojan);
        assert_eq!(server_config.password(), Some("my-trojan-password"));
        assert_eq!(server_config.sni(), Some("custom.example.com"));
        assert!(server_config.insecure());
    }

    #[test]
    fn test_parse_clash_trojan_format() {
        let yaml = r#"
name: "Trojan Server"
type: trojan
server: example.com
port: 443
password: my-trojan-password
sni: custom.example.com
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "Trojan Server");
        assert_eq!(server_config.protocol(), ServerProtocol::Trojan);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:443").unwrap()
        );
        assert_eq!(server_config.password(), Some("my-trojan-password"));
        assert_eq!(server_config.sni(), Some("custom.example.com"));
    }

    #[test]
    fn test_parse_seeker_vmess_basic() {
        let yaml = r#"
name: server-vmess
addr: example.com:443
protocol: vmess
username: b831381d-6324-4d53-ad4f-8cda48b30811
vmess_security: aes-128-gcm
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-vmess");
        assert_eq!(server_config.protocol(), ServerProtocol::Vmess);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:443").unwrap()
        );
        assert_eq!(
            server_config.username(),
            Some("b831381d-6324-4d53-ad4f-8cda48b30811")
        );
        assert_eq!(
            server_config.vmess_security(),
            Some(VMessSecurity::Aes128Gcm)
        );
    }

    #[test]
    fn test_parse_clash_vmess_format() {
        let yaml = r#"
name: "VMess Server"
type: vmess
server: example.com
port: 443
username: b831381d-6324-4d53-ad4f-8cda48b30811
vmess_security: auto
sni: custom.example.com
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "VMess Server");
        assert_eq!(server_config.protocol(), ServerProtocol::Vmess);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:443").unwrap()
        );
        assert_eq!(
            server_config.username(),
            Some("b831381d-6324-4d53-ad4f-8cda48b30811")
        );
        assert_eq!(server_config.vmess_security(), Some(VMessSecurity::Auto));
        assert_eq!(server_config.sni(), Some("custom.example.com"));
    }

    #[test]
    fn test_parse_vmess_url() -> Result<(), UrlParseError> {
        // vmess://base64(json)
        let json = r#"{"v":"2","ps":"Tokyo-01","add":"server.example.com","port":"443","id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","scy":"auto","net":"tcp","type":"none","host":"","path":"","tls":"tls","sni":"sni.example.com"}"#;
        let encoded = crate::URL_SAFE_ENGINE.encode(json.as_bytes());
        let url = format!("vmess://{encoded}");
        let server_config = ServerConfig::from_str(&url)?;
        assert_eq!(server_config.name(), "Tokyo-01");
        assert_eq!(server_config.protocol(), ServerProtocol::Vmess);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("server.example.com:443").unwrap()
        );
        assert_eq!(
            server_config.username(),
            Some("b831381d-6324-4d53-ad4f-8cda48b30811")
        );
        assert_eq!(server_config.vmess_security(), Some(VMessSecurity::Auto));
        assert_eq!(server_config.sni(), Some("sni.example.com"));
        Ok(())
    }

    #[test]
    fn test_parse_seeker_vless_basic() {
        let yaml = r#"
name: server-vless
addr: example.com:443
protocol: vless
username: b831381d-6324-4d53-ad4f-8cda48b30811
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-vless");
        assert_eq!(server_config.protocol(), ServerProtocol::Vless);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:443").unwrap()
        );
        assert_eq!(
            server_config.username(),
            Some("b831381d-6324-4d53-ad4f-8cda48b30811")
        );
        assert_eq!(server_config.sni(), None);
        assert!(!server_config.insecure());
    }

    #[test]
    fn test_parse_seeker_vless_with_sni() {
        let yaml = r#"
name: server-vless-sni
addr: example.com:443
protocol: vless
username: b831381d-6324-4d53-ad4f-8cda48b30811
sni: custom.example.com
insecure: true
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "server-vless-sni");
        assert_eq!(server_config.protocol(), ServerProtocol::Vless);
        assert_eq!(
            server_config.username(),
            Some("b831381d-6324-4d53-ad4f-8cda48b30811")
        );
        assert_eq!(server_config.sni(), Some("custom.example.com"));
        assert!(server_config.insecure());
    }

    #[test]
    fn test_parse_clash_vless_format() {
        let yaml = r#"
name: "VLESS Server"
type: vless
server: example.com
port: 443
username: b831381d-6324-4d53-ad4f-8cda48b30811
sni: custom.example.com
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "VLESS Server");
        assert_eq!(server_config.protocol(), ServerProtocol::Vless);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:443").unwrap()
        );
        assert_eq!(
            server_config.username(),
            Some("b831381d-6324-4d53-ad4f-8cda48b30811")
        );
        assert_eq!(server_config.sni(), Some("custom.example.com"));
    }

    #[test]
    fn test_parse_clash_vless_full_format() {
        let yaml = r#"
name: "Hong Kong-01"
type: vless
server: b.example.com
port: 11111
uuid: a-b-c-d-e
udp: true
tls: true
flow: xtls-rprx-vision
skip-cert-verify: true
servername: example.dev
network: tcp
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.name(), "Hong Kong-01");
        assert_eq!(server_config.protocol(), ServerProtocol::Vless);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("b.example.com:11111").unwrap()
        );
        assert_eq!(server_config.username(), Some("a-b-c-d-e"));
        assert_eq!(server_config.flow(), Some(VlessFlow::XtlsRprxVision));
        assert!(server_config.insecure());
        assert_eq!(server_config.sni(), Some("example.dev"));
    }

    #[test]
    fn test_vless_websocket_options_in_both_config_formats() {
        for address in [
            "server: proxy.example.com\nport: 443",
            "addr: proxy.example.com:443",
        ] {
            let yaml = format!(
                r#"
name: websocket-node
type: vless
{address}
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: ws
tls: true
udp: false
servername: tls.example.com
skip-cert-verify: false
ws-opts:
  path: /relay?token=test
  headers:
    Host: http.example.com
    X-Test: value
"#
            );
            let config: ServerConfig = serde_yaml::from_str(&yaml).unwrap();
            assert_eq!(config.network(), "ws");
            assert!(config.tls_enabled());
            assert!(!config.udp_enabled());
            assert_eq!(config.sni(), Some("tls.example.com"));
            assert!(!config.insecure());
            let options = config.ws_opts().unwrap();
            assert_eq!(options.path, "/relay?token=test");
            assert_eq!(options.headers["Host"], "http.example.com");
            assert_eq!(options.headers["X-Test"], "value");
        }
    }

    #[test]
    fn test_vless_transport_defaults_and_explicit_no_tls() {
        let yaml = "name: node\ntype: vless\nserver: example.com\nport: 443\n";
        let config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.network(), "tcp");
        assert!(config.tls_enabled());
        assert!(config.udp_enabled());
        assert!(config.ws_opts().is_none());
        let config: ServerConfig =
            serde_yaml::from_str(&format!("{yaml}tls: false\nws-opts: {{}}\n")).unwrap();
        assert!(!config.tls_enabled());
        assert_eq!(config.ws_opts().unwrap().path, "/");
    }

    #[test]
    fn test_parse_vless_url() -> Result<(), UrlParseError> {
        let url = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?sni=custom.example.com#MyVLESS";
        let server_config = ServerConfig::from_str(url)?;
        assert_eq!(server_config.name(), "MyVLESS");
        assert_eq!(server_config.protocol(), ServerProtocol::Vless);
        assert_eq!(
            server_config.addr(),
            &Address::from_str("example.com:443").unwrap()
        );
        assert_eq!(
            server_config.username(),
            Some("b831381d-6324-4d53-ad4f-8cda48b30811")
        );
        assert_eq!(server_config.sni(), Some("custom.example.com"));
        assert!(!server_config.insecure());
        Ok(())
    }

    #[test]
    fn test_parse_vless_url_with_insecure() -> Result<(), UrlParseError> {
        let url =
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?allowInsecure=1#Test";
        let server_config = ServerConfig::from_str(url)?;
        assert_eq!(server_config.name(), "Test");
        assert_eq!(server_config.protocol(), ServerProtocol::Vless);
        assert!(server_config.insecure());
        Ok(())
    }

    #[test]
    fn test_parse_vless_url_minimal() -> Result<(), UrlParseError> {
        let url = "vless://some-uuid@host.com:443";
        let server_config = ServerConfig::from_str(url)?;
        assert_eq!(server_config.name(), "host.com");
        assert_eq!(server_config.protocol(), ServerProtocol::Vless);
        assert_eq!(server_config.username(), Some("some-uuid"));
        assert_eq!(server_config.sni(), None);
        assert!(!server_config.insecure());
        Ok(())
    }

    #[test]
    fn test_hysteria2_fields_default_none_for_other_protocols() {
        let yaml = r#"
name: server-ss
addr: example.com:8388
protocol: Shadowsocks
method: chacha20-ietf
password: password
"#;
        let server_config: ServerConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(server_config.protocol(), ServerProtocol::Shadowsocks);
        assert_eq!(server_config.sni(), None);
        assert_eq!(server_config.obfs_password(), None);
        assert!(!server_config.insecure());
        assert_eq!(server_config.recv_window(), None);
    }
}
