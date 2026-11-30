use clap::Parser;
use std::{fs, path::PathBuf};
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(name="open40vpn", version, about="Native Rust Fortinet SSL VPN client")]
pub struct Cli {
    /// VPN gateway as host[:port]
    pub gateway: Option<String>,
    #[arg(short='c', long)] pub config: Option<PathBuf>,
    #[arg(short='u', long)] pub username: Option<String>,
    #[arg(short='p', long)] pub password: Option<String>,
    #[arg(long)] pub cookie: Option<String>,
    #[arg(long)] pub cookie_on_stdin: bool,
    #[arg(long)] pub realm: Option<String>,
    #[arg(long)] pub ca_file: Option<PathBuf>,
    #[arg(long, value_delimiter=',')] pub trusted_cert: Vec<String>,
    #[arg(long)] pub sni: Option<String>,
    #[arg(long)] pub persistent: Option<u32>,
    #[arg(short='v', action=clap::ArgAction::Count)] pub verbose: u8,
}

pub struct Config {
    pub host: String, pub port: u16,
    pub username: String, pub password: Zeroizing<String>,
    pub cookie: Option<Zeroizing<String>>, pub realm: String,
    pub ca_file: Option<PathBuf>, pub trusted_cert: Vec<String>, pub sni: Option<String>,
    pub persistent: u32,
}

impl Config {
    pub fn load(cli: &Cli) -> Result<Self, String> {
        let path = cli.config.clone().unwrap_or_else(|| PathBuf::from("/etc/openfortivpn/config"));
        let mut values = std::collections::BTreeMap::<String,String>::new();
        if path.exists() {
            for (i, raw) in fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?.lines().enumerate() {
                let line = raw.split('#').next().unwrap_or("").trim();
                if line.is_empty() { continue; }
                let (k,v) = line.split_once('=').ok_or_else(|| format!("{}:{}: expected key = value", path.display(), i+1))?;
                values.insert(k.trim().to_ascii_lowercase(), v.trim().trim_matches('"').to_owned());
            }
        }
        let supported = ["host","port","username","password","cookie","realm","ca-file","sni","persistent"];
        if let Some(k) = values.keys().find(|k| !supported.contains(&k.as_str())) {
            return Err(format!("unsupported config key '{k}' (refusing to ignore it)"));
        }
        let mut host = val(&values,"host","").to_owned();
        let mut port = val(&values,"port","443").parse::<u16>().map_err(|_|"invalid port".to_string())?;
        if let Some(g) = cli.gateway.as_deref() {
            if let Some((h,p)) = g.rsplit_once(':').filter(|(_,p)| p.parse::<u16>().is_ok()) {
                host = h.to_owned(); port = p.parse().unwrap_or(443);
            } else { host = g.to_owned(); }
        }
        let mut password = cli.password.clone().or_else(|| values.get("password").cloned()).unwrap_or_default();
        if cli.cookie_on_stdin {
            use std::io::Read;
            let mut input = String::new(); std::io::stdin().read_to_string(&mut input).map_err(|e|e.to_string())?;
            values.insert("cookie".into(), input.trim().to_owned());
        }
        let cookie = cli.cookie.clone().or_else(|| values.get("cookie").cloned());
        let cfg = Self {
            host, port,
            username: cli.username.clone().or_else(||values.get("username").cloned()).unwrap_or_default(),
            password: Zeroizing::new(std::mem::take(&mut password)),
            cookie: cookie.map(Zeroizing::new),
            realm: cli.realm.clone().or_else(||values.get("realm").cloned()).unwrap_or_default(),
            ca_file: cli.ca_file.clone().or_else(||values.get("ca-file").map(PathBuf::from)),
            trusted_cert: cli.trusted_cert.clone(), sni: cli.sni.clone().or_else(||values.get("sni").cloned()),
            persistent: cli.persistent.or_else(||values.get("persistent").and_then(|s|s.parse().ok())).unwrap_or(0),
        };
        Ok(cfg)
    }
    pub fn validate(&self) -> Result<(),String> {
        if self.host.is_empty() { return Err("gateway host is required (argument or host= in config)".into()); }
        if self.host.len()>253 || self.host.contains('/') { return Err("invalid gateway hostname".into()); }
        if self.cookie.is_none() && self.username.is_empty() { return Err("username or --cookie is required".into()); }
        if self.cookie.is_none() && self.password.is_empty() { return Err("password is required for username login".into()); }
        if !self.trusted_cert.is_empty() { return Err("--trusted-cert pin fallback is not implemented in this build".into()); }
        Ok(())
    }
}
fn val<'a>(m:&'a std::collections::BTreeMap<String,String>, k:&str, d:&'a str)->&'a str { m.get(k).map(String::as_str).unwrap_or(d) }
