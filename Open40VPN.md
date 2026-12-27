# OpenFortiVPN Rust Rewrite: Architecture and Plan

## Purpose

This document is an implementation brief for a full Rust rewrite of this repository's openfortivpn client. The goal is to preserve its Fortinet-compatible PPP-over-TLS behavior and documented command-line/configuration features. The rewrite should be a native Rust application, not a wrapper around the C executable.

The current client resolves a VPN gateway, establishes TLS, authenticates through HTTP, obtains VPN settings, starts a local PPP daemon, and switches the TLS connection into a framed PPP data stream. It optionally configures and restores routes and DNS. The main lifecycle is in src/tunnel.c; HTTP/authentication is in src/http.c; packet relay and gateway framing are in src/io.c; local HDLC framing is in src/hdlc.c.

## Existing protocol and runtime behavior

1. Resolve gateway host and connect to its TCP port (443 by default). Current behavior includes optional interface binding and HTTPS proxy CONNECT.
2. Establish TLS. Verify CA chain and hostname by default; support custom CA files, SHA-256 certificate pins, SNI override, TLS/cipher controls, and optional user certificate/key or PKCS#11.
3. Authenticate over HTTP inside TLS. Inputs can be username/password, supplied SVPNCOOKIE, certificate-only, OTP/FTM push, or SAML. Login uses /remote/logincheck (or /remote/login for some cookie-only flows), captures SVPNCOOKIE, and handles OTP challenges.
4. Request VPN allocation with GET /remote/index and GET /remote/fortisslvpn.
5. Reconnect TLS in the current lifecycle and fetch GET /remote/fortisslvpn_xml. Extract assigned IPv4, DNS, search suffix, gateway information and split routes.
6. Spawn pppd (or the supported BSD ppp variant) with a PTY and compatible options.
7. Send GET /remote/sslvpn-tunnel with Host: sslvpn and the session cookie. The TLS stream changes from HTTP control traffic to binary tunnel traffic.
8. Relay PPP frames bidirectionally. Observe negotiation packets to learn address/DNS and detect interface readiness. Apply routes/DNS when enabled.
9. On shutdown, restore routes/DNS, stop and reap PPP, attempt GET /remote/logout on a fresh TLS connection, and close resources. Persistent mode retries after its configured delay until signaled to stop.

### Data wire formats

Gateway data frames have a six-byte big-endian header followed by a PPP packet:

* bytes 0-1: total frame length, including the six-byte header (u16);
* bytes 2-3: magic 0x5050 (u16);
* bytes 4-5: PPP payload length (u16);
* remaining bytes: PPP payload.

Validate magic and length consistency and enforce a maximum frame size. TCP/TLS can split a frame across reads or deliver several frames together, so decoding must be incremental.

The local PPP PTY uses HDLC-like framing (RFC 1662): 0x7e flags, address/control fields, escaping of control bytes and 0x7d/0x7e, and a 16-bit FCS. Decode HDLC from pppd into a PPP payload before adding the gateway header. Remove the gateway header and HDLC-encode before writing inbound payloads to pppd. These are separate codecs.

## Rust architecture

Start with one Cargo binary crate organized into cohesive modules. Keep protocol logic separate from OS-specific side effects.

```
src/
  main.rs                 CLI entry, logging and exit codes
  app.rs                  config merge, session lifecycle, persistent loop
  cli.rs                  argument parsing and precedence
  config/{mod.rs,file.rs} typed settings, defaults, validation and file parser
  error.rs                structured errors and user-facing mapping
  auth/{mod.rs,otp.rs,saml.rs} auth state, OTP/push, local SAML callback
  gateway/{mod.rs,tls.rs,http.rs,protocol.rs,xml_config.rs,frame.rs}
                          transport, TLS, HTTP, Fortinet endpoints, XML and frames
  ppp/{mod.rs,daemon.rs,hdlc.rs,relay.rs}
                          PPP process/PTY, HDLC, bidirectional relay
  net/{mod.rs,routes.rs,dns.rs}
                          network configuration abstraction and backends
  platform/{mod.rs,unix.rs}
                          OS-specific process, PTY, signal and socket support
tests/
  unit, fixture-driven protocol and mock-server integration tests
```

Module responsibilities:

* **app / config / cli:** Preserve the current options from src/main.c, src/config.c, etc/openfortivpn/config.template and doc/openfortivpn.1.in. Merge defaults < config file < CLI. Keep persistent reconnect and signal cancellation in app.
* **gateway/tls:** TCP connection, optional proxy and interface binding, TLS verification, hostname check, CA bundle, pins, SNI, TLS settings, and client certificate/key support.
* **gateway/http / protocol:** Bounded HTTP request/response handling over the same TLS session, endpoint details, cookies and response interpretation. Correctly handle partial reads/writes and response framing. Do not let a general-purpose HTTP client consume bytes beyond the response at the control-to-tunnel transition.
* **auth:** Username/password, cookie input, OTP, FTM push, realm, SAML, challenge errors and secret prompts. Redact secrets from logs.
* **xml_config:** Use a real XML parser. Extract only expected fields and validate all IPs, masks, route counts and string sizes.
* **gateway/frame:** Incremental six-byte gateway frame encoder/decoder with strict validation and bounded allocation.
* **ppp/daemon:** Build daemon arguments, allocate PTY, spawn, supervise, terminate and reap process. Preserve pppd options and BSD variant if included in the supported matrix.
* **ppp/hdlc:** Streaming HDLC encode/decode with FCS validation.
* **ppp/relay:** Two-way relay with bounded queues/backpressure, cancellation on either side failure, PPP negotiation observations, and tunnel readiness signaling.
* **net:** Abstract route/DNS snapshot, application and restoration. Keep Linux/macOS/BSD implementations separate. Restore only changes made by this session, including after partial failures.

### Types and lifecycle

Represent validated values as domain types: GatewayAddress, SessionCookie, VpnConfig (IPv4, DNS servers/suffix and split routes), PppPacket, and TunnelState. Secrets should have redacting Debug implementations and be zeroized where practical.

Use an explicit lifecycle:

```
Disconnected -> TcpConnected -> TlsControl -> Authenticated
 -> VpnAllocated -> VpnConfigLoaded -> PppStarted
 -> TunnelNegotiating -> TunnelUp -> Stopping -> Disconnected
```

Every failure or cancellation goes through idempotent cleanup: stop relay, close TLS, stop/reap PPP, restore networking if changed, and attempt best-effort logout when authenticated. Preserve the primary error while recording cleanup failures.

### Async model

Tokio is a reasonable starting point for TCP/TLS, timers, SAML callback, cancellation and bounded channels. PTYs may require AsyncFd, blocking worker tasks, or a dedicated platform thread; verify behavior on each target OS. Keep one owner for the TLS stream across control and data phases. Complete the HTTP tunnel-start request before splitting the stream for relay. Never have concurrent independent readers on the same TLS stream.

## Compatibility requirements

Preserve or explicitly document omissions for:

* CLI flags, config file keys, repeated trusted-cert entries, defaults, config precedence, help/version, verbosity and exit behavior.
* Password prompt, pinentry, cookie-on-stdin, SAML callback, realm, OTP prompt/delay and FTM push.
* TLS verification defaults, custom CA, trusted certificate digest behavior, SNI, client certificate and key, PKCS#11, TLS/cipher tuning.
* Interface binding, HTTPS proxy, PPP daemon options, route modes (full, split and half-internet), DNS/resolvconf, no-route/no-DNS, syslog/systemd integration and reconnect loop, according to declared platform support.

Do not silently ignore unsupported options. Avoid shell command construction from gateway-provided values; validate values and pass arguments directly to platform APIs/processes. Ensure credential, OTP, cookie and key passphrase values never appear in logs.

## Dependency selection

Choose maintained crate versions during implementation and commit Cargo.lock. Candidate crates include tokio, tokio-rustls or openssl bindings, clap, serde plus a config parser, quick-xml, ipnet, thiserror, zeroize and tracing. TLS client authentication, PKCS#11 and cipher controls may favor OpenSSL bindings; verify requirements before choosing. Crate selection must account for proxying, pin semantics, SNI, platform PTY support and network configuration.

## Staged implementation plan

### Stage 0: Compatibility inventory

* Build a checklist from src/main.c, src/config.c, etc/openfortivpn/config.template, README.md and doc/openfortivpn.1.in.
* Record exact request paths, headers, form fields, cookie rules, response cases and TLS reconnection behavior from src/http.c and src/tunnel.c.
* Decide target OS matrix and TLS/client certificate feature scope. Gather sanitized HTTP/XML/HDLC/gateway-frame fixtures; do not include real credentials or cookies.

### Stage 1: Crate and pure protocol components

* Establish crate structure, typed config, CLI/file parsing and errors.
* Implement and test URL/form encoding, HTTP response framing, XML config parsing, gateway frame codec, HDLC/FCS, and PPP config observations.
* Include fragmented input, concatenated frames, malformed lengths, bad magic/FCS and malformed XML cases.

### Stage 2: TLS and control plane

* Implement TCP/proxy, TLS verification and options, then HTTP control requests and cookie handling.
* Add username/password and supplied-cookie flows, then OTP/FTM, then SAML.
* Verify using a mock gateway for fragmented responses, auth success/failure/challenges, allocation, XML and logout.

### Stage 3: PPP and data plane

* Implement PTY, process arguments, child supervision and cleanup.
* Implement tunnel activation and framed bidirectional relay with backpressure and cancellation.
* Verify codecs and relay with a mock peer and fake PPP process; test PPP negotiation address/config extraction.

### Stage 4: Network configuration

* Implement the first target OS route/DNS backend with snapshots, rollback, partial failure handling and no-route/no-DNS behavior.
* Add full/split/half route modes and resolvconf where supported. Add other OS backends only with platform verification.

### Stage 5: Hardening and parity

* Implement remaining compatibility checklist items: persistent reconnect, signals, syslog/systemd, interface binding, TLS tuning, PKCS#11 and BSD PPP where in scope.
* Audit redaction, limits, malformed server data, process cleanup, privilege errors and route/DNS restoration.
* Compare CLI/config behavior and run end-to-end tests against available Fortinet gateways.

## Verification plan

The Rust implementation should include automated tests for config precedence/defaults; URL encoding; HTTP parsing; XML; gateway framing; HDLC/FCS; and PPP config extraction. Add property/fuzz testing for streaming parsers and malformed input. Mock-server integration tests should cover login, cookie capture, OTP, allocation, config, tunnel start, disconnect and logout. Process/PTY tests should use a fake PPP daemon. Route/DNS tests should be isolated and opt-in when they require elevated privileges. Finish with manual tests against supported Fortinet gateway setups, including realm, OTP, SAML if supported, client certificates, split routes and reconnect.

## Key risks

* HTTP control and binary tunnel data share one TLS stream; buffering at transition must be exact.
* Gateway authentication variations require fixture-driven compatibility testing.
* PTYs, PPP daemon options, route APIs and resolver behavior differ across operating systems.
* Network setup can fail partially; snapshots and reliable rollback are mandatory.
* TLS stacks may differ in pin fallback, PKCS#11 and cipher behavior.
* Secret redaction must cover HTTP logs, errors and debug formatting.

## Existing source map

| Source | Current responsibility |
| --- | --- |
| src/main.c | CLI, defaults, config merge, persistent loop |
| src/config.c and src/config.h | Config parsing, merge and settings |
| src/tunnel.c and src/tunnel.h | TLS lifecycle, orchestration, PPP process and state |
| src/http.c and src/http.h | HTTP, authentication, allocation, logout and XML fetch |
| src/xml.c and src/xml.h | Current limited XML extraction |
| src/io.c and src/io.h | PPP/TLS relay and IPCP observations |
| src/hdlc.c and src/hdlc.h | HDLC encoding, decoding and FCS |
| src/ipv4.c and src/ipv4.h | Route and resolver changes/restoration |
| src/http_server.c | SAML callback server |
| src/userinput.c and src/userinput.h | Interactive secrets and pinentry |
| src/log.c and src/log.h | Logging and packet diagnostics |
| README.md, doc/openfortivpn.1.in, etc/openfortivpn/config.template | User-visible compatibility contract |

## Completion criteria

The rewrite is ready for broad use when it preserves documented auth/config behavior on its declared OS matrix, connects to real Fortinet gateways, relays PPP correctly, restores networking on normal and abnormal shutdown, and has automated coverage for protocol primitives and mockable control-plane flows. Any unsupported platform or option must be explicitly documented.
