# Sanitized Protocol Fixtures

These fixtures contain **no real credentials, cookies, tokens, or private gateway data**. IP addresses use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

> **Note:** HTTP fixture files are stored with LF line endings for clean git diffs. Test loaders should normalize `\n` → `\r\n` (if not already CRLF) before feeding them to an HTTP/1.1 parser.

| File | Purpose |
|---|---|
| `logincheck_success.http` | `POST /remote/logincheck` `200 OK` with `Set-Cookie: SVPNCOOKIE=...` and `ret=1` |
| `logincheck_denied.http` | `POST /remote/logincheck` `200 OK` with `ret=0` and Fortinet permission-denied marker |
| `logincheck_otp_401.http` | `401 Authorization Required` HTML `<FORM>` OTP challenge with hidden + password fields |
| `logincheck_2fa_ftm.http` | `200 OK` two-factor `tokeninfo=ftm_push` challenge with `reqid`, `polid`, `grp`, `portal`, `magic`, `peer` |
| `fortisslvpn_xml_full.xml` | `GET /remote/fortisslvpn_xml` sample with assigned IP, DNS domain suffix, 2 DNS servers, and 2 split routes |
| `fortisslvpn_xml_minimal.xml` | Minimal XML sample with assigned IP only (no DNS suffix, DNS servers, or split routes) |
| `tunnel_forbidden.http` | `HTTP/1.1 403 Forbidden` sent at the start of `/remote/sslvpn-tunnel` when tunnel mode is disabled |
| `protocol_vectors.hex` | Verified hex vectors for 6-byte gateway frames, RFC 1662 HDLC (with and without `0xff 0x03` ACFC), and LCP/IPCP packets |
