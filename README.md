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

**Status (2026-12-27): ~38% complete** (`18.0 / 48` stage checklist items; Stage 0 **100%** complete; `2 / 18` verification checks). See [COMPAT_CHECKLIST.md](COMPAT_CHECKLIST.md), [tests/fixtures/](tests/fixtures/), and [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) for the compatibility contract, fixtures, stage percentages, and next steps. Builds cleanly with zero warnings, passes `clippy --all-targets -D warnings`, and passes 14 unit tests (`rustc 1.101.0`, OpenSSL `3.0.13`, `ppp 2.4.9`).

Implemented: CLI/config loading (with quoted `#` preservation, CRLF checks, and strict `persistent` validation), direct TCP plus TLS with system roots or multi-cert PEM CA bundles, password/cookie authentication, VPN allocation status verification, XML retrieval and syntax validation (values are not extracted yet), buffered bounded HTTP response handling (`Content-Length` and `Connection: close`; no chunked transfer encoding), best-effort logout on both success and XML failure, incremental gateway-frame codec, and single-frame + streaming PPP HDLC/FCS codec (codecs are unit-tested, not yet wired to a tunnel).

Not implemented yet: XML field extraction, OTP/FTM/SAML challenges, proxy and interface binding, certificate pin fallback, client certificates/PKCS#11, tunnel data relay, PPP PTY/process lifecycle, route/DNS changes, BSD support, mock-server integration tests, and signal-aware reconnect cancellation. The executable explicitly stops after validating VPN XML syntax because it cannot safely start a tunnel without the missing PPP relay and network lifecycle. Unsupported configuration keys and certificate-pin flags are rejected instead of ignored.

No gateway credentials or real session fixtures are included.
