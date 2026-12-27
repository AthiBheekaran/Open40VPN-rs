# Open40VPN

Native Rust implementation work based on the protocol and compatibility brief in [Open40VPN.md](Open40VPN.md) and [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).

## Build and run

Install Rust/Cargo, then run:

```sh
cargo build --release
./target/release/open40vpn vpn.example.org -u vpnuser -p 'secret'
```

The application also reads the basic `openfortivpn` key/value config format. Supported settings are `host`, `port`, `username`, `password`, `cookie`, `realm`, `ca-file`, `sni`, and `persistent`. CLI values override config values. Use `--cookie-on-stdin` to supply a cookie through standard input.

## Current implementation boundary

**Status (2026-12-27):** Early synchronous prototype scaffold (pre-Stage 1 completion). No `Cargo.lock` or automated tests exist yet, and compilation has not been verified in this environment (Rust/Cargo is not installed). See [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) for the full stage-by-stage status and known issues.

Implemented (untested): CLI/config loading, direct TCP plus TLS with system roots or an additional single-PEM CA, password/cookie authentication, VPN allocation requests, XML retrieval and syntax validation (values are not extracted yet), basic bounded HTTP response handling (no chunked transfer encoding), incremental gateway-frame codec (unused), and single-frame PPP HDLC/FCS codec (unused).

Not implemented yet: XML field extraction, streaming HDLC decoding, OTP/FTM/SAML challenges, proxy and interface binding, certificate pin fallback, client certificates/PKCS#11, tunnel data relay, PPP PTY/process lifecycle, logout on every failure path, route/DNS changes, BSD support, automated tests, and signal-aware reconnect cancellation. The executable explicitly stops after validating VPN XML syntax because it cannot safely start a tunnel without the missing PPP relay and network lifecycle. Unsupported configuration keys and certificate-pin flags are rejected instead of ignored.

No gateway credentials or real session fixtures are included.
