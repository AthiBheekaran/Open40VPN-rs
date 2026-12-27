# Open40VPN Compatibility Checklist

Ground-truth inventory derived from `../openfortivpn` C sources (`src/main.c`, `src/config.c`, `src/config.h`, `src/http.c`, `src/http_server.c`, `src/tunnel.c`, `src/hdlc.c`, `src/io.c`, `src/ipv4.c`, `src/xml.c`, `src/userinput.c`), `doc/openfortivpn.1.in`, and `etc/openfortivpn/config.template`.

Priority tags: **must** (v1 parity target), **nice** (secondary parity), **out-of-scope** (explicitly excluded/rejected unless reprioritized).

---

## 1. Architectural Decisions (Stage 0 Lock)

| Decision | Choice | Rationale |
|---|---|---|
| **Target OS matrix** | **Linux mandatory** (primary target, Pop!_OS/Ubuntu/Debian + systemd/resolvconf). **macOS & FreeBSD/BSD best-effort / out-of-scope for v1.** | Linux uses `/proc/net/route`, `SIOCADDRT`/`SIOCDELRT` (or netlink), `SO_BINDTODEVICE`, and `/usr/sbin/pppd`. BSD `/usr/sbin/ppp -direct` and `netstat -f inet -rn` are deferred until Linux reaches full parity. |
| **TLS stack** | **OpenSSL bindings (`native-tls` / `openssl` crate) — NOT `rustls`.** | Full compatibility with `openfortivpn` requires SHA-256 DER cert pin fallback, `--cipher-list`, `--min-tls` (1.0–1.3), `--seclevel-1`, `--insecure-ssl`, client certs/keys with passphrase callback, and PKCS#11 (`OSSL_STORE` on OpenSSL 3.x). `libssl-dev` (`openssl 3.0.13`) is already installed on the target system. |
| **Async / I/O model** | Move to `tokio` in Stage 2/3 **or** keep dedicated threads + bounded channels (`crossbeam`/std `mpsc`). | Current scaffold is synchronous `std` + `native-tls`. Before Stage 3, either keep 1-owner TLS stream + dedicated PTY/TLS threads (matching `io.c`'s simple model without async-PTY complexity) or adopt `tokio` + `tokio-native-tls` + `AsyncFd`. |
| **User-Agent default** | `"Mozilla/5.0 SV1"` (parity with `src/main.c:497`). | Current Rust scaffold sends `"Open40VPN/0.1"` — update to `"Mozilla/5.0 SV1"` (and add `user-agent` config key). |
| **Shell execution** | **Never** invoke `system()`/`popen()` with gateway-provided data. | `src/ipv4.c` uses `popen(resolvconf)` and `system(/sbin/route)` on non-Linux. Rust will use direct `std::process::Command` args (for `resolvconf` / `pppd` / `pinentry`) and direct kernel APIs (netlink or `ioctl`). |

---

## 2. CLI Flags & Config File Keys

### Precedence & Parsing Rules (`src/main.c`, `src/config.c`)
- **Merge order:** compiled defaults `<` config file (default `/etc/openfortivpn/config`, overridden by `-c/--config`) `<` CLI flags `<` positional `<host>[:<port>]`.
- **Config syntax:** `key = value` lines; `#` starts a comment on column 0 in C (Rust also supports inline `#` outside double quotes); keys trimmed; boolean parser `strtob` accepts `""` (`0`), `0`/`1`, `true`/`false` (case-insensitive).
- **Important C quirks to note:**
  - `cookie` and `cookie-on-stdin` are **ignored** with a warning in the C config file (Rust currently accepts `cookie` in config — document or align explicitly).
  - `trusted-cert` may be **repeated** (linked list in C; must preserve multi-entry support — Rust currently uses `value_delimiter=','` and rejects non-empty lists).
  - `-p <pass>` zeroes `argv` in C (`*optarg++ = '*'`) and warns against passing passwords on the command line.
  - `min-tls` accepts `1.0`, `1.1`, `1.2`, `1.3`; default is `1.2`.
  - `pppd-accept-remote` default depends on `LEGACY_PPPD` (`1` for `pppd >= 2.5.0`, `0` for `pppd < 2.5.0`). **Note:** This machine has `pppd 2.4.9`, so default detection or explicit flag handling matters!
  - C `load_config` enforces buffer limits: `GATEWAY_HOST_SIZE=253`, `USERNAME_SIZE=64`, `PASSWORD_SIZE=256`, `OTP_SIZE=64`, `REALM_SIZE=63`, `PEM_PASSPHRASE_SIZE=31`, `COOKIE_SIZE=4096`, `MAX_DOMAIN_LENGTH=256`, `MAX_SAML_SESSION_ID_LENGTH=1024`.

### Complete Option Matrix

| CLI Flag | Config Key | Default | Priority | Rust Status | Notes |
|---|---|---|---|---|---|
| `<host>[:<port>]` | `host`, `port` | `""`, `443` | **must** | Done | IPv6 bracket-trimmed in Rust. |
| `-h`, `--help` | — | — | **must** | Partial | `clap` auto-generated; needs parity comparison in Stage 5. |
| `--version` | — | — | **must** | Partial | `clap` prints `open40vpn 0.1.0`. |
| `-c`, `--config=<file>` | — | `/etc/openfortivpn/config` | **must** | Done | — |
| `-u`, `--username=<user>` | `username` | `""` | **must** | Done | — |
| `-p`, `--password=<pass>` | `password` | unset | **must** | Partial | Needs interactive prompt when unset + warn on CLI `-p`. |
| `--cookie=<cookie>` | `cookie` *(ignored in C)* | unset | **must** | Partial | C auto-prefixes `SVPNCOOKIE=` (`strdup_with_prefix`); Rust expects full `SVPNCOOKIE=...`. |
| `--cookie-on-stdin` | — *(ignored in C)* | false | **must** | Partial | Same prefix rule as `--cookie`. |
| `--saml-login[=port]` | `saml-login` | `0` (CLI default `8020`) | **must** | Missing | Local HTTP callback server on `127.0.0.1:<port>`. |
| `-o`, `--otp=<otp>` | `otp` | `""` | **must** | Missing | Cleared after submission. |
| `--otp-prompt=<prompt>` | `otp-prompt` | `"Please"` | **must** | Missing | Prefix search in 401 HTML challenge. |
| `--otp-delay=<delay>` | `otp-delay` | `0` (sec) | **must** | Missing | Sleep before submitting OTP/2FA. |
| `--no-ftm-push` | `no-ftm-push` | `0` | **must** | Missing | Skip `ftmpush=1`, prompt OTP instead. |
| `--pinentry=<program>` | `pinentry` | unset | **nice** | Missing | Assuan protocol (`SETTITLE`, `SETDESC`, `SETKEYINFO`, `SETPROMPT`, `GETPIN`). |
| `--realm=<realm>` | `realm` | `""` | **must** | Done | URL-encoded in `/remote/logincheck` and SAML URL. |
| `--ifname=<interface>` | `ifname` *(CLI-only in C)* | `""` | **must** | Missing | `SO_BINDTODEVICE` on Linux. |
| `--sni=<sni>` | `sni` | `""` (uses host) | **must** | Done | — |
| `--set-routes=<bool>` / `--no-routes` | `set-routes` | `1` | **must** | Missing | Stage 4. |
| `--half-internet-routes=<bool>` | `half-internet-routes` | `0` | **must** | Missing | Adds `0.0.0.0/1` and `128.0.0.0/1`. |
| `--set-dns=<bool>` / `--no-dns` | `set-dns` | `1` | **must** | Missing | Stage 4. |
| `--use-resolvconf=<bool>` | `use-resolvconf` | build default | **must** | Missing | Uses `resolvconf -a/-d "<iface>.openfortivpn"`. |
| `--ca-file=<file>` | `ca-file` | system store | **must** | Done | Note: C appends `ca-file` to default verify paths (not replace), matching Rust. |
| `--user-cert=<file>` | `user-cert` | unset | **must** | Missing | PEM client cert chain or `pkcs11:` URI. |
| `--user-cert=pkcs11:` | `user-cert = pkcs11:` | unset | **nice** | Missing | OpenSSL 3.x `OSSL_STORE` provider path. |
| `--user-key=<file>` | `user-key` | unset | **must** | Missing | PEM private key. |
| `--pem-passphrase=<pass>` | `pem-passphrase` | unset | **must** | Missing | Max 31 chars in C; interactive fallback via `pem_passphrase_cb`. |
| `--trusted-cert=<digest>` | `trusted-cert` (repeatable) | empty | **must** | Rejected | SHA-256 hex digest of DER leaf cert; fallback only after PKI/host check fails. |
| `--insecure-ssl` | `insecure-ssl` | `0` | **nice** | Missing | Skips default cipher restriction / allows legacy TLS. |
| `--cipher-list=<ciphers>` | `cipher-list` | `HIGH:!aNULL:!kRSA:!PSK:!SRP:!MD5:!RC4` | **nice** | Missing | Applies to TLS <= 1.2. |
| `--min-tls=<ver>` | `min-tls` | `1.2` | **must** | Missing | Valid: `1.0`, `1.1`, `1.2`, `1.3`. |
| `--seclevel-1` | `seclevel-1` | `0` | **nice** | Missing | Appends `@SECLEVEL=1` (TLS <= 1.2). |
| `--use-syslog` | `use-syslog` | `0` | **nice** | Missing | Stage 5 (`tracing` backend). |
| `--persistent=<interval>` | `persistent` | `0` | **must** | Partial | Basic loop exists; needs signal cancellation + retry after disconnect. |
| `--pppd-use-peerdns=<bool>` / `--pppd-no-peerdns` | `pppd-use-peerdns` | `0` | **must** | Missing | Passes `usepeerdns` to `pppd`. |
| `--pppd-log=<file>` | `pppd-log` | unset | **must** | Missing | Passes `debug logfile <file>` (else `logfd 2`). |
| `--pppd-plugin=<file>` | `pppd-plugin` | unset | **nice** | Missing | Passes `plugin <file>`. |
| `--pppd-ipparam=<str>` | `pppd-ipparam` | unset | **nice** | Missing | Passes `ipparam <str>`; prefix `"openfortivpn"` appends `,dest/mask/gw`. |
| `--pppd-ifname=<str>` | `pppd-ifname` | unset | **nice** | Missing | Passes `ifname <str>` (if supported by `pppd`). |
| `--pppd-call=<name>` | `pppd-call` | unset | **nice** | Missing | Uses `pppd call <name>` instead of default options. |
| `--pppd-accept-remote=<bool>` | `pppd-accept-remote` | `0` (<2.5) / `1` (≥2.5) | **must** | Missing | Critical for `pppd 2.4.9` vs `>=2.5.0`. |
| `--ppp-system=<name>` | `ppp-system` | unset | **out-of-scope** | Missing | FreeBSD `/usr/sbin/ppp -direct` only. |
| — *(config only)* | `user-agent` | `"Mozilla/5.0 SV1"` | **nice** | Missing | Override HTTP `User-Agent`. |
| — *(config only)* | `hostcheck` | unset | **nice** | Missing | Hostcheck POST body field. |
| — *(config only)* | `check-virtual-desktop` | unset | **nice** | Missing | Hostcheck POST body field. |
| `-v` / `-q` | — | `INFO` | **must** | Partial | `-v` parsed & basic msg printed; `-q` and log levels missing. |

---

## 3. HTTP Endpoints & Authentication Protocol (`src/http.c`, `src/http_server.c`, `src/tunnel.c`)

### Default Request Headers (`do_http_request`)
- `Host: <host>:<port>` *(except `/remote/sslvpn-tunnel` which uses `Host: sslvpn`)*
- `User-Agent: Mozilla/5.0 SV1` (configurable via `user-agent`)
- `Accept: */*`, `Accept-Encoding: identity`
- `Pragma: no-cache`, `Cache-Control: no-store, no-cache, must-revalidate`, `If-Modified-Since: Sat, 1 Jan 2000 00:00:00 GMT`
- `Content-Type: application/x-www-form-urlencoded` (on form POSTs)
- `Cookie: SVPNCOOKIE=<value>` (when authenticated)
- Response max size cap: **8 MiB** (`HTTP_MAX_RESPONSE_SIZE`).
- Permission-denied markers scanned in body/headers: `<!--sslvpnerrmsgkey=sslvpn_login_permission_denied-->`, `permission_denied denied`, `Permission denied`.

### Endpoints & Flows

| Step | Method & Path | Form / Query | Expected Response & Handling | Priority |
|---|---|---|---|---|
| SAML local callback | `GET /?id=<session-id>` on `127.0.0.1:<port>` | `id` (alnum + `-`, max 1024 chars) | Reply HTML `200 OK`; print `https://<host>:<port>/remote/saml/start?redirect=1[&realm=<enc>]`. Max 5 retries × 10s `select` timeout. | **must** |
| SAML auth | `GET /remote/saml/auth_id?id=<session-id>` | — | `200 OK` + `Set-Cookie: SVPNCOOKIE=...` | **must** |
| Cert-only auth | `GET /remote/login` | — | `200 OK` + `Set-Cookie: SVPNCOOKIE=...` | **must** |
| Password auth | `POST /remote/logincheck` | `username=<u\>&credential=<p\>&realm=<r\>&ajax=1` | `ret=1` + `Set-Cookie: SVPNCOOKIE=...`; `ret=0` denied; `ret=6` unsupported challenge. | **must** |
| Passwordless/empty-pw | `POST /remote/logincheck` | `username=<u\>&realm=<r\>&ajax=1&redir=%2Fremote%2Findex&just_logged_in=1` | Same as above. | **nice** |
| OTP (HTTP 401) | `POST <form action>` | Hidden `<INPUT>` fields + `<password>=<otp>[&realm=<r>]` | Sleep `otp-delay`; extract prompt starting at `otp-prompt` (default `"Please"`), strip non-printable bytes; clear OTP after send. | **must** |
| 2FA / FTM push (HTTP 200) | `POST /remote/logincheck` | `username&realm&reqid&polid&grp&portal&peer&ftmpush=1` or `&code=<otp>&code2=&magic=<magic>` | Triggered when `200 OK` lacks `SVPNCOOKIE` and contains `tokeninfo=`. Sleep `otp-delay`; clear OTP after send. | **must** |
| Hostcheck (optional) | `POST <action_url>` | `hostcheck=<v>&check_virtual_desktop=<v>` | Triggered if response contains `action=`. | **nice** |
| Allocation 1 | `GET /remote/index` | — | Allocate VPN session. | **must** |
| Allocation 2 | `GET /remote/fortisslvpn` | — | Finalize allocation; **C reconnects TLS after this step**. | **must** |
| XML config | `GET /remote/fortisslvpn_xml` | — | `200 OK`; parse `<assigned-addr ipv4=...>`, `<dns domain=...>`, `<dns ip=...>`, `<split-tunnel-info><addr ip=... mask=.../>`. Reject non-printable chars; max value length `256`. | **must** |
| Tunnel switch | `GET /remote/sslvpn-tunnel` | `Host: sslvpn`, `Cookie: SVPNCOOKIE=...` | **Raw write only** (do NOT call HTTP receive). Stream immediately carries 6-byte gateway frames; if first 6 bytes == `"HTTP/1"`, gateway denied tunnel mode (e.g. `403 Forbidden`). | **must** |
| Logout | `GET /remote/logout` | — | Best-effort on a **fresh** TLS connection during teardown. | **must** |

---

## 4. Connection Lifecycle, Proxy & PPP (`src/tunnel.c`, `src/io.c`, `src/hdlc.c`)

### Lifecycle Sequence (`run_tunnel`)
1. Resolve gateway IPv4 (`getaddrinfo`); export `VPN_GATEWAY=<ip>` env var.
2. TCP connect (optional `SO_BINDTODEVICE`; optional HTTP proxy from `https_proxy` → `HTTPS_PROXY` → `all_proxy` → `ALL_PROXY`, sending `CONNECT <ip>:<port> HTTP/1.1\r\nHost: <ip>:<port>\r\n\r\n`).
3. TLS handshake (SNI = `sni` or `gateway_host`; default verify + `X509_check_host`; fallback to `cert_whitelist` SHA-256 hex digest).
4. Authenticate (`cookie`, SAML, cert-only, or logincheck + OTP/2FA).
5. `GET /remote/index` → `GET /remote/fortisslvpn`.
6. **Reconnect TLS** → `GET /remote/fortisslvpn_xml` → parse `VpnConfig`.
7. Spawn `pppd` over PTY (`forkpty`, `B9600`, `VMIN=1`, `VTIME=0`, `O_NONBLOCK` master, child keeps original stderr).
8. Send `GET /remote/sslvpn-tunnel` (`Host: sslvpn`, `Cookie: ...`), set `TCP_NODELAY`.
9. Run bidirectional relay (wait until `pppd` speaks first before writing to PTY; queue cap 64 MiB with drop-until-half hysteresis).
10. On teardown: restore routes/DNS (if `STATE_UP`), terminate & `waitpid` `pppd` (exit code `16` treated as clean on `SIGINT`/`SIGTERM`), open fresh TLS connection for `GET /remote/logout`, disconnect.

### `pppd` Arguments (Linux, when `--pppd-call` is unset)
`230400`, `:169.254.2.1`, `noipdefault`, `ipcp-accept-local`, `noaccomp`, `noauth`, `default-asyncmap`, `nopcomp`, `receive-all`, `nodefaultroute`, `nodetach`, `lcp-max-configure`, `40`, `mru`, `1354`, plus optional `ipcp-accept-remote`, `usepeerdns`, `debug logfile <f>` (or `logfd 2`), `plugin <f>`, `ipparam <s>`, `ifname <s>`.

### Wire Format & Parity Findings
- **Gateway frame (`src/io.c`):** 6-byte big-endian header `[total: u16, magic: 0x5050, ppp_len: u16]`, checking `magic == 0x5050`, `total >= 7` *(note: Rust `frame::Decoder` currently allows `total == 6` empty payload — tighten in Stage 1/3)*, and `total - 6 == ppp_len`.
- **HDLC (`src/hdlc.c`):** RFC 1662 flags `0x7e`, escape `0x7d` (`^ 0x20`), send ACCM `b < 0x20 || (b & 0x7f) in {0x7d, 0x7e}`, receive ACCM drops unescaped `b < 0x20`, FCS init `0xffff`, reflected poly `0x8408`, check `0xf0b8`.
  - **Gap discovered:** `hdlc.c:250` accepts frames **with or without** Address/Control fields `[0xff, 0x03]` (ACFC). Current Rust `src/ppp.rs` rejects frames without `[0xff, 0x03]` — fix in Stage 1/3.
- **IPCP observation (`src/io.c`):**
  - Address + DNS: `len >= 12`, `pkt[0..3] == [0x80, 0x21, 0x02]`, `pkt[6] == 0x03` → IP at `[8..12]`; if `pppd_use_peerdns`: DNS1 (`0x81`) at `[14..18]` (`len >= 18`), DNS2 (`0x83`) at `[20..24]` (`len >= 24`).
  - End of negotiation: `len == 6 && pkt[0..3] == [0x80, 0x21, 0x01] && pkt[4..6] == [0x00, 0x04]` **or** `len >= 12 && pkt[0..3] == [0x80, 0x21, 0x02]`.
- **Interface readiness:** poll `getifaddrs` every 200ms up to 60s for `IFF_UP` `AF_INET` interface matching `pppd_ifname` (or containing `"ppp"`) with `ip_addr`.

---

## 5. Network Configuration & Environment Variables (`src/ipv4.c`)

| Mode / Feature | Linux Implementation in C | Priority | Notes |
|---|---|---|---|
| Wrong-route cleanup | Scan `/proc/net/route`, delete `gateway_ip/32` on `ppp_iface` if present | **must** | Workaround for `ipcp-accept-remote`. |
| Protect tunnel route | Snapshot default route (`!ppp_iface`) and gateway route (`!ppp_iface`); add host route `gateway_ip/32` | **must** | Tracks `route_to_vpn_is_added` so restore deletes only added route. |
| Full-tunnel mode | Delete original default route, add `0.0.0.0/0` via `ppp_iface`; restore original on teardown | **must** | — |
| Half-internet mode | Add `0.0.0.0/1` and `128.0.0.0/1` via `ppp_iface` (no default delete) | **must** | Note: C doesn't explicitly delete half routes on restore (relies on pppd down) — Rust should restore explicitly. |
| Split-tunnel mode | Add routes from XML `<split-tunnel-info>` skipping gateway host route | **must** | Env vars: `VPN_ROUTE_DEST_N`, `VPN_ROUTE_MASK_N`, `VPN_ROUTE_GATEWAY_N`. |
| `no-route` mode | `--set-routes=0` / `--no-routes` skips route changes | **must** | — |
| DNS via `resolvconf` | Calls `resolvconf -a/-d "<iface>.openfortivpn"` | **must** | Rust must invoke `Command::new(resolvconf).args(...)` (no shell). |
| DNS direct `/etc/resolv.conf` | Prepends `nameserver` and `search` (replacing `;` with space); tracks `*_was_there` flags to remove only added lines | **must** | Snapshot/restore safely even on partial failure. |
| `no-dns` mode | `--set-dns=0` / `--no-dns` skips DNS changes | **must** | — |
| systemd notify | `sd_notify(0, "READY=1")` / `"STOPPING=1"` | **nice** | Stage 5. |
| macOS / BSD routes | `netstat -f inet -rn` + `system("/sbin/route ...")` | **out-of-scope** | Deferred beyond v1 Linux parity. |

---

## 6. Sanitized Fixtures Inventory (`tests/fixtures/`)

- `logincheck_success.http` — `200 OK`, `Set-Cookie: SVPNCOOKIE=...`, `ret=1`
- `logincheck_denied.http` — `200 OK`, `ret=0`, permission-denied marker
- `logincheck_otp_401.http` — `401 Authorization Required` HTML OTP `<FORM>`
- `logincheck_2fa_ftm.http` — `200 OK`, `tokeninfo=ftm_push` challenge
- `fortisslvpn_xml_full.xml` — full XML with IP, domain suffix, 2 DNS, 2 split routes
- `fortisslvpn_xml_minimal.xml` — minimal XML with IP only
- `tunnel_forbidden.http` — `403 Forbidden` tunnel-mode denial
- `protocol_vectors.hex` — verified RFC 1662 HDLC (with and without `0xff 0x03`), 6-byte gateway frame, and LCP/IPCP vectors
