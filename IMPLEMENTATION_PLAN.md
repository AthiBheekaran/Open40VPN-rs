# OpenFortiVPN — Rust Rewrite: Implementation Plan

> [!IMPORTANT]
> This is a **native Rust rewrite** of the existing C-based openfortivpn client. It is not a wrapper. The goal is full protocol and behavioral parity with the existing C implementation.

## Current Status (2026-12-27)

**Overall:** Early synchronous prototype scaffold (pre-Stage 1 completion). It authenticates and checks VPN XML syntax on paper, then exits before tunnel activation. **Not yet compiled or tested in this environment** (`cargo`/`rustc` are not installed on this machine, and there is no `Cargo.lock`).

### Repository & Git State
- **Branch:** `main` at `348f6df` (`Add Rust OpenFortiVPN client scaffold`).
- **Remote (`origin`):** `https://github.com/AthiBheekaran/Open40VPN-rs.git` — **diverged / unrelated history** (`1` ahead, `2` behind `origin/main` at `cce36c5`; `origin/main` contains a placeholder README referencing an uncreated Flutter UI).
- **Uncommitted staged files:** `IMPLEMENTATION_PLAN.md` and `Open40VPN.md` are staged in the git index (`new file`), not yet committed.

### Stage Progress Summary

| Stage | Status | Notes |
|---|---|---|
| Stage 0 — Compatibility Inventory | Not started | No `COMPAT_CHECKLIST.md` or sanitized fixtures yet. |
| Stage 1 — Crate & Pure Protocol | Partial | `Cargo.toml` and basic `src/{main,config,gateway,ppp}.rs` exist (flat layout, synchronous `std` + `native-tls` rather than the planned `tokio` + `rustls` layout). No `tests/` directory, no `#[cfg(test)]` tests, no `Cargo.lock`, and `thiserror` is unused. |
| Stage 2 — TLS & Control Plane | Partial | Direct TCP+TLS, custom single-PEM CA, password/cookie `/remote/logincheck`, `/remote/index`, `/remote/fortisslvpn`, `/remote/fortisslvpn_xml` (syntax validation only — fields are not extracted), and `/remote/logout` exist. Missing OTP/FTM/SAML, proxy, interface binding, cert pins, client certs/PKCS#11, and chunked HTTP support. |
| Stage 3 — PPP & Data Plane | Minimal codec only | `gateway::frame` (incremental 6-byte codec) and `ppp::hdlc` (single-frame HDLC/FCS codec) exist but are unused (no PTY, `pppd` spawn, relay, IPCP observer, or `/remote/sslvpn-tunnel` switch). |
| Stage 4 — Network Configuration | Not started | No route or DNS snapshot/apply/restore code. |
| Stage 5 — Hardening & Parity | Not started | No signal handling, syslog/journald, fuzzing, or end-to-end tests. |

### Known Issues & Tech Debt Found in Review
- **Build/verification gap:** Cannot verify compilation or warnings (`cargo`/`rustc` missing). Likely warnings: `unused_mut` on `cfg` in `src/main.rs`, unused `mod ppp` / `gateway::frame` / `gateway::header` / `cli.verbose`, and unused `thiserror` dependency.
- **HTTP parser (`src/gateway.rs`):** Reads 1 byte at a time; re-scans headers on every byte of the body; drops response bodies when `Content-Length` is absent; does not validate `Set-Cookie` header name in `get_cookie()`; uses loose `status.contains("200")` checks and ignores status codes for `/remote/index`, `/remote/fortisslvpn`, and `/remote/logout`; always sends `Cookie:` / `Content-Type:` / `Content-Length:` even on `GET` or unauthenticated `POST`.
- **XML & CA (`src/gateway.rs`):** `fetch_vpn_config()` only validates XML syntax (does not extract IP, DNS, search suffix, or routes). `Certificate::from_pem()` loads only the first cert if given a multi-cert PEM bundle.
- **Config & security (`src/config.rs`, `src/main.rs`):** Inline `#` splitting truncates values containing `#` (e.g., passwords); invalid `persistent` values in config silently default to `0`; `host` and `cookie` are not checked for CRLF injection; `Cli`/intermediate `String` copies of secrets are not zeroized and `run_control()` returns a plain `String` cookie; `main.rs` skips `logout()` when `fetch_vpn_config()` fails.
- **HDLC (`src/ppp.rs`):** `hdlc::decode()` strips all `0x7e` bytes instead of framing streams, so it cannot handle split or concatenated frames.
- **Docs:** `README.md` previously referenced `../openfortivpn/` for `Open40VPN.md` and `IMPLEMENTATION_PLAN.md` (fixed to point to the repo root).

---

## Source Mapping (C → Rust)

| Existing C Source | Rust Target Module |
|---|---|
| `src/main.c` | `src/main.rs`, `src/app.rs`, `src/cli.rs` |
| `src/config.c` / `src/config.h` | `src/config/mod.rs`, `src/config/file.rs` |
| `src/tunnel.c` / `src/tunnel.h` | `src/app.rs`, `src/gateway/tls.rs`, `src/gateway/protocol.rs` |
| `src/http.c` / `src/http.h` | `src/gateway/http.rs`, `src/auth/mod.rs` |
| `src/xml.c` / `src/xml.h` | `src/gateway/xml_config.rs` |
| `src/io.c` / `src/io.h` | `src/ppp/relay.rs` |
| `src/hdlc.c` / `src/hdlc.h` | `src/ppp/hdlc.rs` |
| `src/ipv4.c` / `src/ipv4.h` | `src/net/routes.rs`, `src/net/dns.rs` |
| `src/http_server.c` | `src/auth/saml.rs` |
| `src/userinput.c` / `src/userinput.h` | `src/auth/otp.rs` |
| `src/log.c` / `src/log.h` | `tracing` crate + `src/main.rs` subscriber setup |

---

## Target Crate Structure

```
openfortivpn/          ← project root (existing repo)
├── Cargo.toml
├── Cargo.lock
├── src/
│   ├── main.rs                        # CLI entry, logging, exit codes
│   ├── app.rs                         # Session lifecycle, persistent reconnect loop
│   ├── cli.rs                         # Argument parsing and precedence
│   ├── error.rs                       # Structured errors, user-facing mapping
│   ├── config/
│   │   ├── mod.rs                     # Typed settings, defaults, validation
│   │   └── file.rs                    # Config file parser
│   ├── auth/
│   │   ├── mod.rs                     # Auth state machine
│   │   ├── otp.rs                     # OTP/FTM push, interactive prompts
│   │   └── saml.rs                    # Local SAML callback HTTP server
│   ├── gateway/
│   │   ├── mod.rs
│   │   ├── tls.rs                     # TCP connect, proxy, TLS verify, client certs
│   │   ├── http.rs                    # Bounded HTTP over TLS, cookies
│   │   ├── protocol.rs                # Fortinet endpoints, request/response logic
│   │   ├── xml_config.rs              # XML VPN config extraction
│   │   └── frame.rs                   # 6-byte gateway frame encoder/decoder
│   ├── ppp/
│   │   ├── mod.rs
│   │   ├── daemon.rs                  # PTY, pppd arguments, supervision, reap
│   │   ├── hdlc.rs                    # HDLC encode/decode, FCS
│   │   └── relay.rs                   # Bidirectional relay, backpressure, readiness
│   ├── net/
│   │   ├── mod.rs                     # Abstraction layer
│   │   ├── routes.rs                  # Route snapshot, apply, restore
│   │   └── dns.rs                     # DNS/resolvconf snapshot, apply, restore
│   └── platform/
│       ├── mod.rs
│       └── unix.rs                    # PTY, signals, process, socket helpers
└── tests/
    ├── unit/                          # Per-module unit tests
    ├── fixtures/                      # Protocol fixtures (no real credentials)
    └── integration/                   # Mock-server integration tests
```

---

## Dependency Selection

| Purpose | Candidate Crate(s) |
|---|---|
| Async runtime | `tokio` (full features) |
| TLS | `tokio-rustls` + `rustls` (default); `openssl` bindings if PKCS#11 required |
| CLI parsing | `clap` (derive) |
| Config file / serde | `serde`, `toml` or custom parser matching existing format |
| XML parsing | `quick-xml` |
| IP/CIDR types | `ipnet` |
| Error handling | `thiserror` |
| Secret zeroization | `zeroize` |
| Logging/tracing | `tracing`, `tracing-subscriber` |
| Property/fuzz | `proptest`, `cargo-fuzz` |
| PTY (Unix) | `nix` crate or `rustix` |

> [!NOTE]
> Favor `rustls` for most cases. Switch to `openssl` bindings only if PKCS#11 or specific cipher-suite control is required after prototyping Stage 2.

---

## Connection & Protocol Lifecycle

```
Disconnected → TcpConnected → TlsControl → Authenticated
 → VpnAllocated → VpnConfigLoaded → PppStarted
 → TunnelNegotiating → TunnelUp → Stopping → Disconnected
```

### Gateway Frame Wire Format

```
 0       1       2       3       4       5
┌───────────────┬───────────────┬───────────────┐
│  total_len    │  magic 0x5050 │  ppp_len      │
│   (u16 BE)    │   (u16 BE)    │   (u16 BE)    │
└───────────────┴───────────────┴───────────────┘
│       PPP payload (ppp_len bytes)             │
└───────────────────────────────────────────────┘
```

- Validate `magic == 0x5050`, `total_len == 6 + ppp_len`, enforce max frame size.
- Decoder must be **incremental** (TCP may split or batch frames).

---

## Staged Implementation Plan

### Stage 0 — Compatibility Inventory *(~1 week)*

**Goal:** No code written yet. Build the full ground truth from the existing C sources.

- [ ] Read `src/main.c` and `src/config.c` — enumerate every CLI flag, config key, default value, and precedence rule.
- [ ] Read `src/http.c` — record exact endpoint paths, request headers, form fields, cookie names, response cases (OTP challenge, realm, SAML redirect, success, error codes).
- [ ] Read `src/tunnel.c` — record TLS reconnect sequence, PPP spawn args, state transitions.
- [ ] Read `src/hdlc.c` and `src/io.c` — verify HDLC constants, FCS polynomial, relay logic.
- [ ] Read `src/ipv4.c` — record route/DNS modes and system calls.
- [ ] Read `doc/openfortivpn.1.in` and `etc/openfortivpn/config.template` — user-visible compatibility contract.
- [ ] Decide target OS matrix (Linux mandatory; macOS, BSD optional/best-effort).
- [ ] Decide TLS stack choice: `rustls` vs `openssl` (PKCS#11 requirement?).
- [ ] Collect sanitized protocol fixtures: HTTP responses, XML samples, HDLC byte sequences, gateway frames.
- [ ] Produce a **Compatibility Checklist** document.

**Deliverable:** `COMPAT_CHECKLIST.md` — exhaustive list of features with "must/nice/out-of-scope" tags.

---

### Stage 1 — Crate Skeleton & Pure Protocol Components *(~1–2 weeks)*

**Goal:** Compilable crate. All pure (no I/O) protocol logic unit-tested.

- [ ] Initialize `Cargo.toml` with binary crate; add all selected dependencies.
- [ ] `src/error.rs` — define `Error` enum with `thiserror`; cover all major failure categories.
- [ ] `src/config/` — typed `Config` struct with all fields and defaults; config file parser; validation.
- [ ] `src/cli.rs` — full `clap` CLI matching existing flags; merge order: defaults < config file < CLI.
- [ ] `src/gateway/frame.rs` — incremental 6-byte frame encoder/decoder; unit tests including:
  - Fragmented reads, back-to-back frames, bad magic, length mismatch, oversized frames.
- [ ] `src/ppp/hdlc.rs` — HDLC encode/decode, 16-bit FCS (RFC 1662); unit tests including:
  - Escaping, flag bytes, bad FCS, truncated frames, concatenated frames.
- [ ] `src/gateway/xml_config.rs` — `quick-xml` based extraction of IPv4, DNS, search suffix, split routes; unit tests with:
  - Minimal valid XML, missing fields, malformed values, oversized inputs.
- [ ] `src/gateway/http.rs` — bounded HTTP/1.1 request builder and response parser (status, headers, body); no general-purpose client — must stop consuming bytes exactly at end of response.
- [ ] Domain types: `GatewayAddress`, `SessionCookie`, `VpnConfig`, `PppPacket`, `TunnelState` — with redacting `Debug` and `zeroize` on secrets.

**Tests:** `tests/unit/` per module. Property tests for frame and HDLC decoders with `proptest`.

---

### Stage 2 — TLS & Control Plane *(~2 weeks)*

**Goal:** Full connect-authenticate-allocate-configure sequence against a mock gateway.

- [ ] `src/platform/unix.rs` — socket creation, optional interface bind (`SO_BINDTODEVICE`).
- [ ] `src/gateway/tls.rs`:
  - TCP connect with configurable timeout.
  - HTTPS proxy `CONNECT` support.
  - TLS setup: CA bundle, hostname verification, SHA-256 cert pins, SNI override, cipher/TLS-version controls.
  - Client certificate + private key; PKCS#11 token support (if in scope).
- [ ] `src/gateway/protocol.rs` — Fortinet endpoint methods:
  - `POST /remote/logincheck` with username/password/realm/cookie.
  - `GET /remote/index`, `GET /remote/fortisslvpn`, `GET /remote/fortisslvpn_xml`.
  - `GET /remote/sslvpn-tunnel` (tunnel activation — does NOT consume response body in HTTP layer).
  - `GET /remote/logout` (best-effort on fresh connection).
- [ ] `src/auth/mod.rs` — auth state machine:
  - Username/password flow.
  - Supplied `SVPNCOOKIE` bypass.
  - OTP challenge loop (`src/auth/otp.rs` — interactive prompt, configurable delay).
  - FTM push flow.
  - Realm selection.
  - Certificate-only auth.
- [ ] `src/auth/saml.rs` — local HTTP callback server for SAML redirect flow; use `tokio` listener.
- [ ] Secret handling: passwords, OTP, cookie, key passphrase — `zeroize` on drop, redacted from all logs/errors.
- [ ] `src/app.rs` — session orchestration: connect → TLS → auth → allocate → load XML config.

**Tests:** Mock HTTPS gateway in `tests/integration/`; cover:
- Fragmented HTTP responses, login success/failure, OTP challenge, realm prompt, allocation, XML fetch, logout.

---

### Stage 3 — PPP & Data Plane *(~2 weeks)*

**Goal:** Full tunnel relay working end-to-end with a fake PPP daemon.

- [ ] `src/ppp/daemon.rs`:
  - Build `pppd` arguments matching current behavior (pty, unit, nodetach, etc.).
  - Allocate PTY via `src/platform/unix.rs` (using `nix`/`rustix`).
  - Spawn, supervise (watch exit), terminate (SIGTERM → SIGKILL), and reap child.
  - BSD `ppp` variant if in scope.
- [ ] `src/ppp/relay.rs`:
  - **TLS → pppd direction:** Read gateway frames, strip 6-byte header, HDLC-encode payload, write to PTY.
  - **pppd → TLS direction:** Read from PTY, HDLC-decode, add gateway header, write to TLS stream.
  - Bounded async channels for backpressure.
  - Observe PPP LCP/IPCP negotiation packets: extract assigned IP, DNS, detect interface readiness.
  - Signal `TunnelUp` when IPCP is complete.
  - Cancel both directions on any failure; propagate primary error.
- [ ] Tunnel activation: send `GET /remote/sslvpn-tunnel`; transition TLS stream from HTTP control mode to binary relay mode without buffering loss.

**Tests:**
- Codec round-trips; relay with mock peer + fake PPP process (echo or scripted).
- IPCP observation with captured negotiation fixtures.
- Cancellation and cleanup paths.

---

### Stage 4 — Network Configuration *(~1–2 weeks)*

**Goal:** Routes and DNS applied and reliably restored on all exit paths.

- [ ] `src/net/mod.rs` — abstract `NetConfig` trait: snapshot, apply, restore.
- [ ] `src/net/routes.rs` (Linux first):
  - Snapshot existing routes.
  - Full-tunnel mode: add default route via VPN interface.
  - Split-tunnel mode: add only VPN split routes.
  - Half-internet mode.
  - `no-route` mode: skip entirely.
  - Restore **only** routes added by this session, even after partial failure.
- [ ] `src/net/dns.rs` (Linux first):
  - Snapshot `/etc/resolv.conf` or resolvconf state.
  - Apply VPN DNS servers and search suffix.
  - `resolvconf` integration where available.
  - `no-dns` mode: skip entirely.
  - Restore on all exit paths.
- [ ] macOS/BSD backends (if in target OS matrix) — keep platform-specific code in `src/platform/`.
- [ ] Integrate snapshot/restore into the `app.rs` cleanup path: always restore, even if tunnel fails mid-way.

**Tests:** Isolated/opt-in tests requiring elevated privileges; mock `resolvconf`; partial-failure rollback scenarios.

---

### Stage 5 — Hardening & Parity *(~2 weeks)*

**Goal:** Full compatibility checklist coverage, security audit, end-to-end testing.

- [ ] Persistent reconnect loop in `src/app.rs` — configurable delay, reconnect count, signal cancellation.
- [ ] Signal handling (`SIGTERM`, `SIGINT`, `SIGHUP`) via `tokio::signal`.
- [ ] Syslog / systemd journal integration (`tracing` backend).
- [ ] Interface binding for TLS socket (`SO_BINDTODEVICE` / `IP_BOUND_IF`).
- [ ] TLS tuning: min/max TLS version, cipher suite allow-list/deny-list (where TLS stack supports).
- [ ] PKCS#11 token support (if chosen TLS stack supports it).
- [ ] BSD `ppp` daemon variant (if in scope).
- [ ] Verify **no** shell command construction from gateway-provided values.
- [ ] Audit log redaction: HTTP request/response logs, error messages, `Debug` impls — no credentials, cookies, OTP, or key passphrases.
- [ ] Enforce input limits: max frame size, max XML size, max header lengths, max route count.
- [ ] Verify process cleanup on all abnormal exit paths (panics, signals during relay).
- [ ] CLI `--help`, `--version`, verbosity levels (`-v`, `-vv`) matching current behavior.
- [ ] Run against real Fortinet gateway (realm, OTP, SAML if available, client certs, split routes, reconnect).
- [ ] Compare `openfortivpn --help` output and config file parsing character-for-character.

**Tests:** Fuzz testing (`cargo fuzz`) for frame, HDLC, HTTP, and XML parsers. Full integration suite.

---

## Key Risks & Mitigations

| Risk | Mitigation |
|---|---|
| HTTP↔binary tunnel transition — buffer loss | Do not use a general HTTP client; own the byte stream; test with fragmented responses |
| Gateway auth variations (OTP, SAML, realm) | Collect sanitized fixtures from all variants before coding; fixture-driven tests |
| PTY behavior differences across OS | Abstract via `src/platform/`; test on each target OS early in Stage 3 |
| Partial network setup failure | Snapshot-before-apply; restore in cleanup; test partial failures explicitly |
| TLS stack: pins, PKCS#11, cipher control | Decide TLS stack in Stage 0; prototype client-cert + pin behavior before committing |
| Secret leakage in logs/errors | `zeroize` + redacting `Debug` from day one (Stage 1); audit in Stage 5 |

---

## Verification Checklist

- [ ] Config precedence: defaults < config file < CLI flags
- [ ] All CLI flags and config keys present and behaving correctly
- [ ] `--help` / `--version` output matches existing behavior
- [ ] URL/form encoding correctness
- [ ] HTTP response parsing (partial reads, chunked, edge cases)
- [ ] XML config extraction (all fields, malformed input)
- [ ] Gateway frame codec (fragmented, concatenated, bad magic/length)
- [ ] HDLC encode/decode + FCS validation (escaping, bad FCS, truncated)
- [ ] PPP IPCP observation and tunnel-ready detection
- [ ] Auth flows: password, cookie, OTP, FTM, SAML, realm, cert-only
- [ ] TLS: CA verify, pins, SNI, client cert, PKCS#11, cipher control
- [ ] Route modes: full, split, half-internet, no-route
- [ ] DNS modes: apply, resolvconf, no-dns
- [ ] Persistent reconnect and signal handling
- [ ] Secret redaction across all log levels and error types
- [ ] Process cleanup and route/DNS restore on abnormal exit
- [ ] End-to-end: real Fortinet gateway, all supported auth modes
- [ ] Fuzz: frame, HDLC, HTTP, XML parsers pass without panics or leaks

---

## Completion Criteria

The rewrite is **production-ready** when:

1. All items in the Compatibility Checklist are either implemented or explicitly documented as out-of-scope.
2. Automated tests pass for all protocol primitives and mock control-plane flows.
3. Manual end-to-end tests pass against supported Fortinet gateways (including realm, OTP/SAML where available, split routes, reconnect).
4. PPP relay is verified correct on the declared OS matrix.
5. Networking is fully restored on normal and abnormal shutdown.
6. No credentials, cookies, OTP values, or key passphrases appear in any log output at any verbosity level.
