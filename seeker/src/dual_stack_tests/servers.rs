//! All listeners share the Linux test runner's network namespace. Bind
//! explicitly to loopback so a broken IPv6 listener cannot fall back to v4.
use config::ServerConfig;
use serde_json::json;
use std::net::SocketAddr;
use testcontainers::{
    ContainerAsync, ContainerRequest, GenericImage, ImageExt, runners::AsyncRunner,
};
use tokio::{
    net::TcpStream,
    time::{Duration, sleep, timeout},
};

const ID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const PASSWORD: &str = "local-integration-test";
const METHOD: &str = "aes-256-gcm";
const CERT: &str = "/usr/local/etc/xray/server.crt";
const KEY: &str = "/usr/local/etc/xray/server.key";

fn xray(protocol: &str, endpoint: SocketAddr) -> Vec<u8> {
    let mut inbound = json!({"listen":endpoint.ip().to_string(),"port":endpoint.port()});
    let mut stream = json!({"network":"tcp"});
    match protocol {
        "socks5" => {
            inbound["protocol"] = json!("socks");
            inbound["settings"] =
                json!({"auth":"noauth","udp":true,"ip":endpoint.ip().to_string()});
        }
        "vmess" | "vmess-none" => {
            inbound["protocol"] = json!("vmess");
            inbound["settings"] = json!({"clients":[{"id":ID,"alterId":0}]});
        }
        "trojan" => {
            inbound["protocol"] = json!("trojan");
            inbound["settings"] = json!({"clients":[{"password":PASSWORD}]});
        }
        "vless" | "vision" | "ws" => {
            let mut client = json!({"id":ID});
            if protocol == "vision" {
                client["flow"] = json!("xtls-rprx-vision");
            }
            if protocol == "ws" {
                stream = json!({"network":"ws","wsSettings":{"path":"/relay"}});
            }
            inbound["protocol"] = json!("vless");
            inbound["settings"] = json!({"clients":[client],"decryption":"none"});
        }
        _ => unreachable!(),
    }
    if matches!(protocol, "trojan" | "vless" | "vision" | "ws") {
        stream["security"] = json!("tls");
        stream["tlsSettings"] = json!({"certificates":[{"certificateFile":CERT,"keyFile":KEY}]});
    }
    inbound["streamSettings"] = stream;
    json!({
        "log": {"loglevel":"debug"},
        "inbounds":[inbound],
        "outbounds":[{"protocol":"freedom"}]
    })
    .to_string()
    .into_bytes()
}

pub fn client(protocol: &str, server: SocketAddr) -> ServerConfig {
    let kind = match protocol {
        "vision" | "ws" => "vless",
        "vmess-none" => "vmess",
        "salamander" => "hy2",
        p => p,
    };
    let mut value = json!({
        "name": format!("e2e-{protocol}-{server}"),
        "type": kind,
        "server": server.ip().to_string(),
        "port": server.port(),
        "sni": "localhost",
        "insecure": true,
        "tls": matches!(kind,"vless"|"trojan"|"https"),
        "udp": true,
    });
    match protocol {
        "ss" => {
            value["cipher"] = json!(METHOD);
            value["password"] = json!(PASSWORD);
        }
        "hy2" | "salamander" | "trojan" => value["password"] = json!(PASSWORD),
        "vless" | "vmess" | "vmess-none" | "vision" | "ws" => value["uuid"] = json!(ID),
        _ => {}
    }
    match protocol {
        "vision" => value["flow"] = json!("xtls-rprx-vision"),
        "ws" => {
            value["network"] = json!("ws");
            value["ws-opts"] = json!({"path":"/relay"});
        }
        "vmess-none" => value["vmess_security"] = json!("none"),
        "vmess" => value["vmess_security"] = json!("aes-128-gcm"),
        "salamander" => value["obfs_password"] = json!(PASSWORD),
        _ => {}
    }
    serde_json::from_value(value).expect("invalid test server configuration")
}

fn hy2_image(server: SocketAddr, salamander: bool) -> ContainerRequest<GenericImage> {
    let mut config = json!({
        "listen":server.to_string(),
        "tls":{"cert":"/etc/hysteria/server.crt","key":"/etc/hysteria/server.key"},
        "auth":{"type":"password","password":PASSWORD}
    });
    if salamander {
        config["obfs"] = json!({"type":"salamander","salamander":{"password":PASSWORD}});
    }
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    GenericImage::new("tobyxdd/hysteria", "v2")
        .with_wait_for(testcontainers::core::WaitFor::message_on_stderr(
            "server up and running",
        ))
        .with_network("host")
        .with_copy_to("/etc/hysteria/server.crt", cert.cert.pem().into_bytes())
        .with_copy_to(
            "/etc/hysteria/server.key",
            cert.key_pair.serialize_pem().into_bytes(),
        )
        .with_copy_to("/etc/hysteria/config.yaml", config.to_string().into_bytes())
        .with_cmd(["server", "-c", "/etc/hysteria/config.yaml"])
}

pub async fn start(protocol: &str, server: SocketAddr) -> ContainerAsync<GenericImage> {
    let image = match protocol {
        "http" | "https" => {
            let mut url = format!("{protocol}://{server}");
            if protocol == "https" {
                url.push_str("?cert=/etc/gost/cert.pem&key=/etc/gost/key.pem");
            }
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            GenericImage::new("ginuerzh/gost", "latest")
                .with_network("host")
                .with_copy_to("/etc/gost/cert.pem", cert.cert.pem().into_bytes())
                .with_copy_to(
                    "/etc/gost/key.pem",
                    cert.key_pair.serialize_pem().into_bytes(),
                )
                .with_cmd(["-L".to_string(), url])
        }
        "ss" => GenericImage::new("shadowsocks/shadowsocks-libev", "latest")
            .with_network("host")
            .with_cmd([
                "ss-server",
                "-s",
                &server.ip().to_string(),
                "-p",
                &server.port().to_string(),
                "-k",
                PASSWORD,
                "-m",
                METHOD,
                "-u",
            ]),
        "hy2" | "salamander" => hy2_image(server, protocol == "salamander"),
        _ => {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            GenericImage::new("ghcr.io/xtls/xray-core", "26.3.27")
                .with_network("host")
                .with_copy_to(CERT, cert.cert.pem().into_bytes())
                .with_copy_to(KEY, cert.key_pair.serialize_pem().into_bytes())
                .with_copy_to("/usr/local/etc/xray/config.json", xray(protocol, server))
                .with_cmd(["run", "-c", "/usr/local/etc/xray/config.json"])
        }
    };
    let container = image
        .with_startup_timeout(Duration::from_secs(90))
        .start()
        .await
        .expect("start proxy container");
    if !matches!(protocol, "hy2" | "salamander") {
        timeout(Duration::from_secs(10), async {
            while TcpStream::connect(server).await.is_err() {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{protocol} did not listen on {server}"));
    }
    container
}
