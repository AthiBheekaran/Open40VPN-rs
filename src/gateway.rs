use crate::config::Config;
use native_tls::{Certificate, TlsConnector, TlsStream};
use std::{io::{Read,Write}, net::{TcpStream,ToSocketAddrs}, time::Duration};

const MAX_HTTP: usize = 8 * 1024 * 1024;
type Conn = TlsStream<TcpStream>;

fn connect(c:&Config)->Result<Conn,String> {
    let addr=(c.host.as_str(),c.port).to_socket_addrs().map_err(|e|e.to_string())?.next().ok_or("DNS returned no addresses")?;
    let tcp=TcpStream::connect_timeout(&addr,Duration::from_secs(15)).map_err(|e|format!("TCP connect failed: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e|e.to_string())?;
    tcp.set_write_timeout(Some(Duration::from_secs(30))).map_err(|e|e.to_string())?;
    let mut b=TlsConnector::builder();
    if let Some(file)=&c.ca_file {
        let bytes=std::fs::read(file).map_err(|e|format!("cannot read CA file: {e}"))?;
        let cert=Certificate::from_pem(&bytes).map_err(|e|format!("invalid CA PEM: {e}"))?;
        b.add_root_certificate(cert);
    }
    let connector=b.build().map_err(|e|e.to_string())?;
    let name=c.sni.as_deref().unwrap_or(&c.host);
    connector.connect(name,tcp).map_err(|e|format!("TLS handshake failed: {e}"))
}

fn request(s:&mut Conn, host:&str, method:&str, path:&str, cookie:&str, body:&str)->Result<Vec<u8>,String> {
    let req=format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Open40VPN/0.1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",body.len());
    s.write_all(req.as_bytes()).map_err(|e|format!("TLS write failed: {e}"))?;
    read_response(s)
}
fn read_response(s:&mut Conn)->Result<Vec<u8>,String> {
    let mut data=Vec::new(); let mut head_end=None;
    while data.len()<MAX_HTTP {
        let mut b=[0u8;1]; s.read_exact(&mut b).map_err(|e|format!("TLS response read failed: {e}"))?; data.push(b[0]);
        if head_end.is_none() && data.ends_with(b"\r\n\r\n") {
            head_end=Some(data.len());
            let h=String::from_utf8_lossy(&data);
            if h.to_ascii_lowercase().contains("transfer-encoding: chunked") { return Err("chunked HTTP responses are not supported yet".into()); }
            if !h.to_ascii_lowercase().contains("content-length:") { return Ok(data); }
        }
        if let Some(end)=head_end {
            let text=String::from_utf8_lossy(&data[..end]);
            if let Some(line)=text.lines().find(|l|l.to_ascii_lowercase().starts_with("content-length:")) {
                let len=line.split_once(':').and_then(|(_,v)|v.trim().parse::<usize>().ok()).ok_or("invalid Content-Length")?;
                if len>MAX_HTTP { return Err("HTTP response exceeds size limit".into()); }
                if data.len()>=end+len { return Ok(data); }
            }
        }
    }
    Err("HTTP response exceeds size limit".into())
}
fn header<'a>(r:&'a [u8], name:&str)->Option<&'a str> {
    let end=r.windows(4).position(|w|w==b"\r\n\r\n")?;
    std::str::from_utf8(&r[..end]).ok()?.lines().find_map(|l| {let (k,v)=l.split_once(':')?; k.eq_ignore_ascii_case(name).then_some(v.trim())})
}
fn get_cookie(r:&[u8])->Option<String> {
    let end=r.windows(4).position(|w|w==b"\r\n\r\n")?;
    std::str::from_utf8(&r[..end]).ok()?.lines().find_map(|l| {
        let (_,v)=l.split_once(':')?; let p=v.trim().split(';').next()?;
        p.starts_with("SVPNCOOKIE=").then(||p.to_owned())
    })
}
pub fn run_control(c:&Config)->Result<String,String> {
    let mut s=connect(c)?;
    let cookie=if let Some(cookie)=&c.cookie { cookie.to_string() } else {
        let form=format!("username={}&credential={}&realm={}&ajax=1",urlencoding::encode(&c.username),urlencoding::encode(&c.password),urlencoding::encode(&c.realm));
        let r=request(&mut s,&format!("{}:{}",c.host,c.port),"POST","/remote/logincheck","",&form)?;
        let body=String::from_utf8_lossy(&r);
        let status=String::from_utf8_lossy(&r[..r.windows(2).position(|w|w==b"\r\n").unwrap_or(r.len())]);
        if !status.contains("200") || (!body.contains("ret=1") && get_cookie(&r).is_none()) { return Err("gateway rejected login or requires an unsupported OTP/SAML flow".into()); }
        get_cookie(&r).ok_or("login response did not include SVPNCOOKIE")?
    };
    request(&mut s,&format!("{}:{}",c.host,c.port),"GET","/remote/index",&cookie,"")?;
    request(&mut s,&format!("{}:{}",c.host,c.port),"GET","/remote/fortisslvpn",&cookie,"")?;
    Ok(cookie)
}
pub fn fetch_vpn_config(c:&Config,cookie:&str)->Result<(),String> {
    let mut s=connect(c)?;
    let r=request(&mut s,&format!("{}:{}",c.host,c.port),"GET","/remote/fortisslvpn_xml",cookie,"")?;
    let line=String::from_utf8_lossy(&r[..r.windows(2).position(|w|w==b"\r\n").unwrap_or(r.len())]);
    if !line.contains("200") { return Err(format!("gateway returned {line}")); }
    let body=r.windows(4).position(|w|w==b"\r\n\r\n").map(|i|&r[i+4..]).unwrap_or(&[]);
    let mut reader=quick_xml::Reader::from_reader(body);
    reader.config_mut().check_end_names=true;
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Eof)=>break,
            Ok(_)=>{},
            Err(e)=>return Err(format!("invalid VPN XML: {e}")),
        }
    }
    Ok(())
}
pub fn logout(c:&Config,cookie:&str)->Result<(),String> { let mut s=connect(c)?; request(&mut s,&format!("{}:{}",c.host,c.port),"GET","/remote/logout",cookie,"").map(|_|()) }

pub mod frame {
    use std::fmt;
    pub const MAX_FRAME:usize=65535;
    #[derive(Debug,Clone,PartialEq,Eq)] pub struct FrameError(pub &'static str);
    impl fmt::Display for FrameError { fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {f.write_str(self.0)} }
    #[derive(Default)] pub struct Decoder { buf:Vec<u8> }
    impl Decoder {
        pub fn feed(&mut self,input:&[u8])->Result<Vec<Vec<u8>>,FrameError> {
            self.buf.extend_from_slice(input); let mut out=Vec::new();
            loop { if self.buf.len()<6 {break;} let total=u16::from_be_bytes([self.buf[0],self.buf[1]]) as usize;
                let magic=u16::from_be_bytes([self.buf[2],self.buf[3]]); let plen=u16::from_be_bytes([self.buf[4],self.buf[5]]) as usize;
                if magic!=0x5050 {return Err(FrameError("invalid gateway frame magic"));}
                if total<6 || total>MAX_FRAME || total!=6+plen {return Err(FrameError("invalid gateway frame length"));}
                if self.buf.len()<total {break;} out.push(self.buf[6..total].to_vec()); self.buf.drain(..total);
            } Ok(out)
        }
    }
    pub fn encode(p:&[u8])->Result<Vec<u8>,FrameError> { if p.len()+6>MAX_FRAME {return Err(FrameError("PPP payload too large"));} let mut b=Vec::with_capacity(p.len()+6); b.extend_from_slice(&((p.len()+6) as u16).to_be_bytes()); b.extend_from_slice(&0x5050u16.to_be_bytes()); b.extend_from_slice(&(p.len() as u16).to_be_bytes()); b.extend_from_slice(p); Ok(b) }
}
