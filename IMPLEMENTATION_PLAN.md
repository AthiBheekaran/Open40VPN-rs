# OpenFortiVPN — Rust Rewrite: Implementation Plan

> [!IMPORTANT]
> This is a **native Rust rewrite** of the existing C-based openfortivpn client. It is not a wrapper. The goal is full protocol and behavioral parity with the existing C implementation.

## Current Status (2026-12-27)

**Overall Progress: ~38% (`18.0 / 48` stage plan items — `12` done, `12` partial, `24` not started; `2 / 18` verification checks complete).**
*(Scoring: done = `1.0`, partial = `0.5`, not started = `0.0` across all top-level checklist items in Stages 0–5.)*

**Build & Verification:** Stage 0 complete ([COMPAT_CHECKLIST.md](COMPAT_CHECKLIST.md) + sanitized [tests/fixtures/](tests/fixtures/)). Early synchronous prototype (`std` + `native-tls`, ~907 lines of Rust across 4 files) **builds cleanly with zero warnings, passes `clippy --all-targets -D warnings`, and passes 14 unit tests** on Pop!_OS 24.04 LTS (`rustc 1.101.0`, OpenSSL `3.0.13`, `ppp 2.4.9`). The binary authenticates, validates VPN XML syntax, logs out, and exits before tunnel activation.

### Repository & Git State
- **Branch:** `main` tracking `origin/main` (`https://github.com/AthiBheekaran/Open40VPN-rs.git`), last pushed commit `23aecde` (Stage 0 deliverables and status updates pending commit).
- **Toolchain & system:** `rustc`/`cargo` `1.101.0` (`clippy`, `rustfmt`), `libssl-dev` (`openssl 3.0.13`), and `ppp` (`/usr/sbin/pppd 2.4.9`) installed; `Cargo.lock` committed.
- **Project layout:** `Cargo.toml`, `Cargo.lock`, `COMPAT_CHECKLIST.md`, `src/main.rs` (52 lines), `src/config.rs` (277 lines), `src/gateway.rs` (430 lines), `src/ppp.rs` (148 lines), `tests/fixtures/` (8 sanitized protocol fixtures + `README.md`).

### Step-by-Step Completed Work
1. **System & toolchain ready** — Verified Pop!_OS 24.04 build tools (`gcc`, `pkg-config`, `ppp 2.4.9`), installed `rustc`/`cargo` `1.101.0` + `libssl-dev` (`openssl 3.0.13`).
2. **Git history reconciled & pushed** — Committed architecture docs (`f3ce2d6`), merged unrelated `origin/main` history preserving local `README.md` (`603a5f6`), committed hardened scaffold + unit tests + `Cargo.lock` (`23aecde`), and synced to `origin/main`.
3. **Stage 0 Compatibility Inventory complete** — Audited all C reference sources and docs in `../openfortivpn` (`main.c`, `config.{c,h}`, `http.c`, `http_server.c`, `tunnel.c`, `hdlc.c`, `io.c`, `ipv4.c`, `xml.c`, `userinput.c`, `openfortivpn.1.in`, `config.template`), locked OS matrix (**Linux mandatory**, macOS/BSD deferred) and TLS stack (**OpenSSL bindings**, not `rustls`), produced [COMPAT_CHECKLIST.md](COMPAT_CHECKLIST.md), and added sanitized fixtures + verified RFC 1662/IPCP hex vectors in [tests/fixtures/](tests/fixtures/).
4. **Config & CLI hardened (`src/config.rs`, 4 unit tests)** — Supports 9 config keys (`host`, `port`, `username`, `password`, `cookie`, `realm`, `ca-file`, `sni`, `persistent`), CLI override precedence, quoted `#` preservation, strict `persistent` validation, CRLF/control-char rejection on `host`/`sni`/`cookie`, IPv6 bracket trimming, and `Zeroizing<String>` on intermediate secrets.
5. **TLS & HTTP control plane hardened (`src/gateway.rs`, 7 unit tests)** — Direct TCP+TLS with multi-cert PEM CA loading, IPv6 `Host` bracketing, buffered bounded HTTP reads (`Content-Length`, `Connection: close`, no-body statuses; 64 KiB header / 8 MiB body limits), exact status-code checks, `Set-Cookie`-scoped cookie extraction, clean request headers, `Zeroizing<String>` cookie return, `/remote/logincheck`, `/remote/index`, `/remote/fortisslvpn`, `/remote/fortisslvpn_xml` (syntax check only), and best-effort `/remote/logout` including on XML failure (`src/main.rs`).
6. **Protocol codecs complete & unit-tested** — Incremental 6-byte gateway frame codec (`gateway::frame`, using `thiserror::Error`) and single-frame + streaming HDLC/FCS codec (`ppp::hdlc`, bounded at 65,535 bytes) with 5 codec unit tests (14 total passing).
7. **Documentation fixed** — Corrected stale doc links in `README.md` and kept status synchronized.

### Stage Progress Breakdown

| Stage | Items | Done | Partial | Not Started | Progress | Notes |
|---|---:|---:|---:|---:|---:|---|
| Stage 0 — Compatibility Inventory | 10 | 10 | 0 | 0 | **100%** (`10.0/10`) | Complete: [COMPAT_CHECKLIST.md](COMPAT_CHECKLIST.md), OS/TLS decisions locked, 8 sanitized fixtures + verified hex vectors in [tests/fixtures/](tests/fixtures/). |
| Stage 1 — Crate & Pure Protocol | 9 | 2 | 5 | 2 | **50%** (`4.5/9`) | Frame & HDLC codecs complete & tested (minor parity tweaks flagged in Stage 0: ACFC without `0xff 0x03`, `total >= 7`). Cargo/config/CLI/HTTP/XML are partial; `src/error.rs` and typed domain structs not yet created. |
| Stage 2 — TLS & Control Plane | 7 | 0 | 5 | 2 | **36%** (`2.5/7`) | Basic TLS, password/cookie auth, allocation, XML syntax, logout work. Missing `sslvpn-tunnel`, OTP/FTM/SAML, proxy, cert pins, client certs/PKCS#11, interface bind, mock-server tests. |
| Stage 3 — PPP & Data Plane | 3 | 0 | 0 | 3 | **0%** (`0.0/3`) | No PTY/`pppd` supervision, bidirectional relay, IPCP observer, or HTTP→binary tunnel switch yet (codecs counted in Stage 1). |
| Stage 4 — Network Configuration | 5 | 0 | 0 | 5 | **0%** (`0.0/5`) | No route/DNS snapshot, apply, or restore backend yet. |
| Stage 5 — Hardening & Parity | 14 | 0 | 2 | 12 | **7%** (`1.0/14`) | Basic persistent loop and frame/HDLC/HTTP limits exist. Missing signal handling, tracing/syslog, interface bind, TLS tuning, PKCS#11, audits, fuzzing, and real gateway testing. |
| **Total** | **48** | **12** | **12** | **24** | **~38%** (`18.0/48`) | Verification checklist: **2 / 18 complete (11%)**. |

### Prioritized Next Steps
1. **Stage 1 — Finish pure protocol components:** Implement `VpnConfig` XML extraction (IPv4, DNS, search suffix, split routes) tested against `tests/fixtures/fortisslvpn_xml_*.xml`; tighten `gateway::frame` (`total >= 7`) and `ppp::hdlc` (optional `0xff 0x03` ACFC); switch default `User-Agent` to `"Mozilla/5.0 SV1"`; add `src/error.rs`, domain types (`GatewayAddress`, `SessionCookie`, `VpnConfig`, `TunnelState`) with redacting `Debug`, chunked HTTP decoding, and `tests/unit/` + `proptest` coverage.
2. **Stage 2 — Complete control plane & auth:** Add OTP/FTM push (matching `tests/fixtures/logincheck_*.http`) and realm prompts, SAML callback server (`127.0.0.1:8020`), cert-only `/remote/login`, SHA-256 `--trusted-cert` pin fallback, HTTPS proxy `CONNECT`, client certs (and PKCS#11 `OSSL_STORE`), `SO_BINDTODEVICE`, auto-prefix `SVPNCOOKIE=`, zeroized CLI secret handling, and mock HTTPS gateway integration tests.
3. **Stage 3 — Build PPP & data plane:** Implement PTY allocation + `pppd` spawn/supervise/SIGTERM→SIGKILL/reap (accounting for `pppd 2.4.9` `ipcp-accept-remote` compatibility), `GET /remote/sslvpn-tunnel` HTTP→binary handoff detecting `"HTTP/1"` denials, bidirectional TLS↔PTY relay wired to `gateway::frame` + `ppp::hdlc::Decoder`, and IPCP readiness observation.
4. **Stage 4 — Implement Linux network config:** Add `NetConfig` snapshot/apply/restore for wrong-route cleanup, tunnel-route protection, full/split/half-internet/`no-route` modes, and DNS/`resolvconf`/`no-dns` without shell execution, wired into idempotent rollback on all exit paths.
5. **Stage 5 — Harden & verify parity:** Add signal-aware reconnect (`SIGINT`/`SIGTERM`/`SIGHUP`), `tracing` + syslog/journald, secret-redaction and shell-injection audits, fuzz targets (`cargo-fuzz`), `--help`/config parity checks, and end-to-end tests against a real Fortinet gateway.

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

- [x] Read `src/main.c` and `src/config.c` — enumerate every CLI flag, config key, default value, and precedence rule.
- [x] Read `src/http.c` — record exact endpoint paths, request headers, form fields, cookie names, response cases (OTP challenge, realm, SAML redirect, success, error codes).
- [x] Read `src/tunnel.c` — record TLS reconnect sequence, PPP spawn args, state transitions.
- [x] Read `src/hdlc.c` and `src/io.c` — verify HDLC constants, FCS polynomial, relay logic.
- [x] Read `src/ipv4.c` — record route/DNS modes and system calls.
- [x] Read `doc/openfortivpn.1.in` and `etc/openfortivpn/config.template` — user-visible compatibility contract.
- [x] Decide target OS matrix (Linux mandatory; macOS, BSD optional/best-effort).
- [x] Decide TLS stack choice: `rustls` vs `openssl` (PKCS#11 requirement?).
- [x] Collect sanitized protocol fixtures: HTTP responses, XML samples, HDLC byte sequences, gateway frames.
- [x] Produce a **Compatibility Checklist** document.

**Deliverable:** `COMPAT_CHECKLIST.md` — exhaustive list of features with "must/nice/out-of-scope" tags.

---

### Stage 1 — Crate Skeleton & Pure Protocol Components *(~1–2 weeks)*

**Goal:** Compilable crate. All pure (no I/O) protocol logic unit-tested.

- [ ] Initialize `Cargo.toml` with binary crate; add all selected dependencies.
- [ ] `src/error.rs` — define `Error` enum with `thiserror`; cover all major failure categories.
- [ ] `src/config/` — typed `Config` struct with all fields and defaults; config file parser; validation.
- [ ] `src/cli.rs` — full `clap` CLI matching existing flags; merge order: defaults < config file < CLI.
- [x] `src/gateway/frame.rs` *(currently `gateway::frame` in `src/gateway.rs`)* — incremental 6-byte frame encoder/decoder; unit tests including:
  - Fragmented reads, back-to-back frames, bad magic, length mismatch, oversized frames.
- [x] `src/ppp/hdlc.rs` *(currently `ppp::hdlc` in `src/ppp.rs`)* — HDLC encode/decode, 16-bit FCS (RFC 1662); unit tests including:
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
- [x] Gateway frame codec (fragmented, concatenated, bad magic/length)
- [x] HDLC encode/decode + FCS validation (escaping, bad FCS, truncated)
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
