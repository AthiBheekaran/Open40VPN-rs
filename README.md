# Open40VPN

Native Rust implementation work based on the protocol and compatibility brief in `../openfortivpn/Open40VPN.md` and `../openfortivpn/IMPLEMENTATION_PLAN.md`.

## Build and run

Install Rust/Cargo, then run:

```sh
cargo build --release
./target/release/open40vpn vpn.example.org -u vpnuser -p 'secret'
```

The application also reads the basic `openfortivpn` key/value config format. Supported settings are `host`, `port`, `username`, `password`, `cookie`, `realm`, `ca-file`, `sni`, and `persistent`. CLI values override config values. Use `--cookie-on-stdin` to supply a cookie through standard input.

## Current implementation boundary

Implemented: CLI/config loading, direct TCP plus TLS with system roots or an additional PEM CA, password/cookie authentication, VPN allocation and XML retrieval, bounded HTTP response handling, incremental gateway-frame codec, and PPP HDLC/FCS codec.

Not implemented yet: OTP/FTM/SAML challenges, proxy and interface binding, certificate pin fallback, client certificates/PKCS#11, tunnel data relay, PPP PTY/process lifecycle, logout on every failure path, route/DNS changes, BSD support, and signal-aware reconnect cancellation. The executable explicitly stops after fetching VPN XML because it cannot safely start a tunnel without the missing PPP relay and network lifecycle. Unsupported configuration keys and certificate-pin flags are rejected instead of ignored.

No gateway credentials or real session fixtures are included.
