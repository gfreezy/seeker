# Changelog

## Unreleased

### Added

- Support IPv6 proxy endpoints and destinations, including dual-stack DNS, TUN, Linux TCP REDIRECT and Hysteria2 Mimic. Set `tun_ipv6` to enable the IPv6 virtual address pool.
- Exercise all eight proxy protocols over IPv4 and IPv6 with local TCP targets and UDP round trips on supported protocols. Add separate Linux REDIRECT and Mimic interoperability tests.
- Add VLESS WebSocket transport with configurable path and headers, TLS and UDP options, and Clash-compatible configuration parsing.
- Add native VLESS REALITY with X25519 / X25519MLKEM768 key exchange, authenticated certificate verification, and Vision support. Use a revision-pinned rustls fork instead of vendoring TLS sources.
- Add an optional userspace Mimic transport for Hysteria2 on Linux and macOS, including configurable padding, MTU, interface selection, and automatic network cleanup. See [the Mimic guide](docs/mimic.md) for setup, system requirements, interoperability probes, and the upstream passive-handshake limitation.
- Add proxy-group selection strategies modeled after Clash: `type: select` pins a configured `default_selected` proxy (falling back to the first group member), while `type: url_test` keeps automatic performance-based selection. Omitted `type` remains `url_test` for backward compatibility.

### Improved

- Enable SQLite incremental auto-vacuum and run a daily database vacuum to bound storage growth.
- Unify all workspace members on Rust edition 2024 with resolver 3, centralize the `tun-rs` dependency, and apply workspace formatting and Clippy fixes.
- Allow `tun_name` to be omitted or left empty so macOS and Linux can automatically allocate an available TUN device name, while preserving explicitly configured names.
- Improve server performance `success_rate` calculation: use per-URL success ratio instead of binary per-round success. Previously, if any single ping URL succeeded, the entire round was marked as 100% success. Now `success_rate` accurately reflects the proportion of successful URL pings (e.g., 2/3 URLs success = 66.67%). The `success`/`failure` counters now track individual URL results.
- Allow the anonymous default proxy group used by bare `PROXY`/`PROBE` rules to be persisted as `name: ""`; persisted default groups keep tracking all current servers and can use `type: select` with `default_selected`.

### Fixed

- Size Hysteria2 UDP fragments against the QUIC datagram limit, reassemble fragmented replies and wake the QUIC driver when Salamander packets arrive.
- Keep probe results and automatic selection independent for nodes sharing an address, and discard histories and in-flight results for removed or changed node configurations.
- Keep Hysteria2 HTTP/3 critical streams alive after authentication and correct the UDP datagram header encoding.
- Ignore Linux virtual TUN link/address events when monitoring network changes so that creating a Mimic interface does not reset existing proxy connections.
- Handle partial HTTP request header reads in proxy integration tests and preserve lock lifetimes during the Rust 2024 migration.
- Bound `connections` table growth by marking normally dropped TCP streams as closed and periodically deleting closed connection history after 30 minutes.
- Parse proxy-group `ping_timeout` values with the documented duration syntax such as `2s`.
- Make HTTP and HTTPS proxy integration tests use a local target server instead of a public website, avoiding CI failures caused by external DNS or network availability.
- Prevent Hysteria 2 reconnects from panicking after macOS wakes from sleep when Keychain trust settings temporarily return an I/O error.

### Refactor

- Replace `vmess_security` and `flow` fields from `Option<String>` to enum types (`VMessSecurity`, `VlessFlow`) for type-safe configuration parsing.
- Remove OpenSSL dependency. All symmetric crypto (AES-CFB/CTR, Camellia-CFB, AES-128-GCM, ChaCha20-Poly1305, AES-128-ECB) is now provided by pure-Rust RustCrypto crates. `OPENSSL_STATIC=yes` is no longer needed when building.
- Replace `native-tls` / `tokio-native-tls` with `rustls` / `tokio-rustls` across `http_proxy_client`, `trojan_client`, `vmess_client`, `vless_client`, `hysteria2_client`, and the seeker probe paths. A shared `tcp_connection::tls` helper (`get_tls_connector(insecure)`) builds a webpki-roots-backed `ClientConfig` with ALPN h2/http1.1.
- Upgrade `base64` from 0.20 to 0.22 (new `Engine` trait API; `FastPortable` → `GeneralPurpose`).
- Upgrade `ureq` from 2.5 to 3 (new `Agent` timeout configuration; `.set()` → `.header()`; response body accessed via `.into_body().into_reader()`).
- Prune unused workspace dependencies: drop `webpki-roots` from `vless_client`, `hickory-resolver` + `tempfile` from `hysteria2_client`, `tokio-rustls` from the top-level `seeker` crate.

### Removed

- CFB-1 (1-bit feedback) cipher variants (`Aes*Cfb1`, `Camellia*Cfb1`) no longer function — RustCrypto has no pure-Rust CFB-1 implementation, and these modes are deprecated legacy Shadowsocks stream ciphers. Existing configs using them will panic at connection time; switch to CFB-128 or, preferably, an AEAD cipher (`aes-128-gcm`, `chacha20-ietf-poly1305`).
