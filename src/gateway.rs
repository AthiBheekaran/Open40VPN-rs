use crate::config::Config;
use native_tls::{Certificate, TlsConnector, TlsStream};
use std::{
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};
use zeroize::Zeroizing;

const MAX_HTTP: usize = 8 * 1024 * 1024;
const MAX_HEADERS: usize = 64 * 1024;
type Conn = TlsStream<TcpStream>;

fn load_pem_certs(bytes: &[u8]) -> Result<Vec<Certificate>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let text = std::str::from_utf8(bytes).map_err(|_| "CA file is not valid UTF-8 PEM")?;
    let mut certs = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after_start = &rest[start..];
        let end = after_start
            .find(END)
            .ok_or("unterminated certificate block in CA PEM")?;
        let block = &after_start[..end + END.len()];
        certs.push(Certificate::from_pem(block.as_bytes()).map_err(|e| format!("invalid CA PEM: {e}"))?);
        rest = &after_start[end + END.len()..];
    }
    if certs.is_empty() {
        return Err("CA file contains no PEM certificates".into());
    }
    Ok(certs)
}

fn format_host_header(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn connect(c: &Config) -> Result<Conn, String> {
    let addr = (c.host.as_str(), c.port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("DNS returned no addresses")?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(15))
        .map_err(|e| format!("TCP connect failed: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    let mut b = TlsConnector::builder();
    if let Some(file) = &c.ca_file {
        let bytes = std::fs::read(file).map_err(|e| format!("cannot read CA file: {e}"))?;
        for cert in load_pem_certs(&bytes)? {
            b.add_root_certificate(cert);
        }
    }
    let connector = b.build().map_err(|e| e.to_string())?;
    let name = c.sni.as_deref().unwrap_or(&c.host);
    connector
        .connect(name, tcp)
        .map_err(|e| format!("TLS handshake failed: {e}"))
}

fn build_request(host: &str, method: &str, path: &str, cookie: &str, body: &str) -> String {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Open40VPN/0.1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n"
    );
    if !cookie.is_empty() {
        req.push_str(&format!("Cookie: {cookie}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(body);
    req
}

fn request(
    s: &mut Conn,
    host: &str,
    method: &str,
    path: &str,
    cookie: &str,
    body: &str,
) -> Result<Vec<u8>, String> {
    let req = build_request(host, method, path, cookie, body);
    s.write_all(req.as_bytes())
        .map_err(|e| format!("TLS write failed: {e}"))?;
    read_response(s)
}

fn read_response<R: Read>(r: &mut R) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if data.len() >= MAX_HEADERS {
            return Err("HTTP response headers exceed size limit".into());
        }
        let n = r
            .read(&mut tmp)
            .map_err(|e| format!("TLS response read failed: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF while reading HTTP headers".into());
        }
        data.extend_from_slice(&tmp[..n]);
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    if head_end > MAX_HEADERS {
        return Err("HTTP response headers exceed size limit".into());
    }
    if header(&data, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        return Err("chunked HTTP responses are not supported yet".into());
    }

    let code = status_code(&data);
    let no_body = matches!(code, Some(100..=199 | 204 | 304));
    if let Some(raw_len) = header(&data, "content-length") {
        let len = raw_len
            .parse::<usize>()
            .map_err(|_| "invalid Content-Length".to_string())?;
        let total = head_end
            .checked_add(len)
            .filter(|&t| t <= MAX_HTTP)
            .ok_or("HTTP response exceeds size limit")?;
        while data.len() < total {
            let need = (total - data.len()).min(tmp.len());
            let n = r
                .read(&mut tmp[..need])
                .map_err(|e| format!("TLS response read failed: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF while reading HTTP body".into());
            }
            data.extend_from_slice(&tmp[..n]);
        }
        data.truncate(total);
        return Ok(data);
    }

    if no_body {
        data.truncate(head_end);
        return Ok(data);
    }

    if header(&data, "connection").is_some_and(|v| v.eq_ignore_ascii_case("close")) {
        loop {
            if data.len() >= MAX_HTTP {
                return Err("HTTP response exceeds size limit".into());
            }
            let max = (MAX_HTTP - data.len()).min(tmp.len());
            let n = r
                .read(&mut tmp[..max])
                .map_err(|e| format!("TLS response read failed: {e}"))?;
            if n == 0 {
                break;
            }
            data.extend_from_slice(&tmp[..n]);
        }
        return Ok(data);
    }

    Err("HTTP response missing Content-Length".into())
}

fn header<'a>(r: &'a [u8], name: &str) -> Option<&'a str> {
    let end = r.windows(4).position(|w| w == b"\r\n\r\n")?;
    std::str::from_utf8(&r[..end])
        .ok()?
        .lines()
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then_some(v.trim())
        })
}

fn status_line(r: &[u8]) -> &str {
    let end = r.windows(2).position(|w| w == b"\r\n").unwrap_or(r.len());
    std::str::from_utf8(&r[..end]).unwrap_or("")
}

fn status_code(r: &[u8]) -> Option<u16> {
    let line = status_line(r);
    let mut parts = line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn get_cookie(r: &[u8]) -> Option<Zeroizing<String>> {
    let end = r.windows(4).position(|w| w == b"\r\n\r\n")?;
    std::str::from_utf8(&r[..end])
        .ok()?
        .lines()
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if !k.trim().eq_ignore_ascii_case("set-cookie") {
                return None;
            }
            let p = v.trim().split(';').next()?.trim();
            if p.starts_with("SVPNCOOKIE=")
                && p.len() > "SVPNCOOKIE=".len()
                && !p.chars().any(|c| c.is_control())
            {
                Some(Zeroizing::new(p.to_owned()))
            } else {
                None
            }
        })
}

pub fn run_control(c: &Config) -> Result<Zeroizing<String>, String> {
    let mut s = connect(c)?;
    let host = format_host_header(&c.host, c.port);
    let cookie = if let Some(cookie) = &c.cookie {
        Zeroizing::new(cookie.to_string())
    } else {
        let form = Zeroizing::new(format!(
            "username={}&credential={}&realm={}&ajax=1",
            urlencoding::encode(&c.username),
            urlencoding::encode(&c.password),
            urlencoding::encode(&c.realm)
        ));
        let r = request(&mut s, &host, "POST", "/remote/logincheck", "", &form)?;
        let code = status_code(&r);
        let body = String::from_utf8_lossy(&r);
        let cookie = get_cookie(&r);
        if code != Some(200) || (!body.contains("ret=1") && cookie.is_none()) {
            return Err("gateway rejected login or requires an unsupported OTP/SAML flow".into());
        }
        cookie.ok_or("login response did not include SVPNCOOKIE")?
    };

    let idx = request(&mut s, &host, "GET", "/remote/index", &cookie, "")?;
    if !matches!(status_code(&idx), Some(200 | 302 | 303)) {
        return Err(format!("allocation /remote/index failed: {}", status_line(&idx)));
    }
    let ssl = request(&mut s, &host, "GET", "/remote/fortisslvpn", &cookie, "")?;
    if !matches!(status_code(&ssl), Some(200 | 302 | 303)) {
        return Err(format!(
            "allocation /remote/fortisslvpn failed: {}",
            status_line(&ssl)
        ));
    }
    Ok(cookie)
}

pub fn fetch_vpn_config(c: &Config, cookie: &str) -> Result<(), String> {
    let mut s = connect(c)?;
    let host = format_host_header(&c.host, c.port);
    let r = request(&mut s, &host, "GET", "/remote/fortisslvpn_xml", cookie, "")?;
    if status_code(&r) != Some(200) {
        return Err(format!("gateway returned {}", status_line(&r)));
    }
    let body = r
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| &r[i + 4..])
        .unwrap_or(&[]);
    let mut reader = quick_xml::Reader::from_reader(body);
    reader.config_mut().check_end_names = true;
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(format!("invalid VPN XML: {e}")),
        }
    }
    Ok(())
}

pub fn logout(c: &Config, cookie: &str) -> Result<(), String> {
    let mut s = connect(c)?;
    let host = format_host_header(&c.host, c.port);
    let r = request(&mut s, &host, "GET", "/remote/logout", cookie, "")?;
    if !matches!(status_code(&r), Some(200 | 302 | 303)) {
        return Err(format!("logout returned {}", status_line(&r)));
    }
    Ok(())
}

#[allow(dead_code)] // Pre-Stage 3 protocol codec; exercised by unit tests.
pub mod frame {
    pub const MAX_FRAME: usize = 65535;

    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
    #[error("{0}")]
    pub struct FrameError(pub &'static str);

    #[derive(Default)]
    pub struct Decoder {
        buf: Vec<u8>,
    }

    impl Decoder {
        pub fn feed(&mut self, input: &[u8]) -> Result<Vec<Vec<u8>>, FrameError> {
            self.buf.extend_from_slice(input);
            let mut out = Vec::new();
            loop {
                if self.buf.len() < 6 {
                    break;
                }
                let total = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
                let magic = u16::from_be_bytes([self.buf[2], self.buf[3]]);
                let plen = u16::from_be_bytes([self.buf[4], self.buf[5]]) as usize;
                if magic != 0x5050 {
                    return Err(FrameError("invalid gateway frame magic"));
                }
                if !(6..=MAX_FRAME).contains(&total) || total != 6 + plen {
                    return Err(FrameError("invalid gateway frame length"));
                }
                if self.buf.len() < total {
                    break;
                }
                out.push(self.buf[6..total].to_vec());
                self.buf.drain(..total);
            }
            Ok(out)
        }
    }

    pub fn encode(p: &[u8]) -> Result<Vec<u8>, FrameError> {
        if p.len() + 6 > MAX_FRAME {
            return Err(FrameError("PPP payload too large"));
        }
        let mut b = Vec::with_capacity(p.len() + 6);
        b.extend_from_slice(&((p.len() + 6) as u16).to_be_bytes());
        b.extend_from_slice(&0x5050u16.to_be_bytes());
        b.extend_from_slice(&(p.len() as u16).to_be_bytes());
        b.extend_from_slice(p);
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn http_reads_content_length_and_connection_close() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let resp = read_response(&mut Cursor::new(raw.as_slice())).unwrap();
        assert_eq!(status_code(&resp), Some(200));
        assert!(resp.ends_with(b"hello"));

        let close_raw = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nworld!";
        let close_resp = read_response(&mut Cursor::new(close_raw.as_slice())).unwrap();
        assert!(close_resp.ends_with(b"world!"));
    }

    #[test]
    fn http_rejects_chunked_and_missing_length() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(read_response(&mut Cursor::new(chunked.as_slice())).is_err());

        let missing = b"HTTP/1.1 200 OK\r\nX-Foo: bar\r\n\r\nbody";
        assert!(read_response(&mut Cursor::new(missing.as_slice())).is_err());
    }

    #[test]
    fn http_parses_exact_status_and_set_cookie_only() {
        let fake = b"HTTP/1.1 404 Not Found 200\r\nX-Note: SVPNCOOKIE=fake\r\n\r\n";
        assert_eq!(status_code(fake), Some(404));
        assert!(get_cookie(fake).is_none());

        let ok = b"HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=secret123; Path=/; HttpOnly\r\n\r\n";
        assert_eq!(status_code(ok), Some(200));
        assert_eq!(get_cookie(ok).unwrap().as_str(), "SVPNCOOKIE=secret123");
    }

    #[test]
    fn frame_codec_handles_split_and_concatenated_frames() {
        let f1 = frame::encode(b"\xc0\x21\x01").unwrap();
        let f2 = frame::encode(b"\x80\x21\x02\x03").unwrap();
        let mut combined = Vec::new();
        combined.extend_from_slice(&f1);
        combined.extend_from_slice(&f2);

        let mut dec = frame::Decoder::default();
        assert!(dec.feed(&combined[..4]).unwrap().is_empty());
        let out = dec.feed(&combined[4..]).unwrap();
        assert_eq!(out, vec![b"\xc0\x21\x01".to_vec(), b"\x80\x21\x02\x03".to_vec()]);
    }

    #[test]
    fn frame_codec_rejects_bad_magic_and_length() {
        let mut dec = frame::Decoder::default();
        assert!(dec.feed(&[0, 6, 0x12, 0x34, 0, 0]).is_err());

        let mut dec = frame::Decoder::default();
        assert!(dec.feed(&[0, 7, 0x50, 0x50, 0, 0]).is_err());

        assert!(frame::encode(&vec![0u8; frame::MAX_FRAME]).is_err());
    }

    #[test]
    fn build_request_omits_empty_cookie_and_body_headers() {
        let get = build_request("vpn.example.org:443", "GET", "/remote/index", "SVPNCOOKIE=x", "");
        assert!(get.contains("Cookie: SVPNCOOKIE=x\r\n"));
        assert!(!get.contains("Content-Length:"));
        assert!(!get.contains("Content-Type:"));

        let post = build_request("vpn.example.org:443", "POST", "/remote/logincheck", "", "a=1");
        assert!(!post.contains("Cookie:"));
        assert!(post.contains("Content-Length: 3\r\n"));
    }

    #[test]
    fn format_host_header_brackets_ipv6() {
        assert_eq!(format_host_header("::1", 443), "[::1]:443");
        assert_eq!(format_host_header("vpn.example.org", 443), "vpn.example.org:443");
    }
}
