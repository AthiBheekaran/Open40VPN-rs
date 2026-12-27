use clap::Parser;
use std::{collections::BTreeMap, fs, io::Read, path::PathBuf};
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(name = "open40vpn", version, about = "Native Rust Fortinet SSL VPN client")]
pub struct Cli {
    /// VPN gateway as host[:port]
    pub gateway: Option<String>,
    #[arg(short = 'c', long)]
    pub config: Option<PathBuf>,
    #[arg(short = 'u', long)]
    pub username: Option<String>,
    #[arg(short = 'p', long)]
    pub password: Option<String>,
    #[arg(long)]
    pub cookie: Option<String>,
    #[arg(long)]
    pub cookie_on_stdin: bool,
    #[arg(long)]
    pub realm: Option<String>,
    #[arg(long)]
    pub ca_file: Option<PathBuf>,
    #[arg(long, value_delimiter = ',')]
    pub trusted_cert: Vec<String>,
    #[arg(long)]
    pub sni: Option<String>,
    #[arg(long)]
    pub persistent: Option<u32>,
    #[arg(short = 'v', action = clap::ArgAction::Count)]
    pub verbose: u8,
}

pub struct Config {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Zeroizing<String>,
    pub cookie: Option<Zeroizing<String>>,
    pub realm: String,
    pub ca_file: Option<PathBuf>,
    pub trusted_cert: Vec<String>,
    pub sni: Option<String>,
    pub persistent: u32,
}

fn parse_config_text(text: &str, source: &str) -> Result<BTreeMap<String, Zeroizing<String>>, String> {
    let mut values = BTreeMap::new();
    for (i, raw) in text.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (k, raw_v) = trimmed
            .split_once('=')
            .ok_or_else(|| format!("{source}:{}: expected key = value", i + 1))?;
        let key = k.trim().to_ascii_lowercase();
        let v = raw_v.trim();
        let parsed = if let Some(rest) = v.strip_prefix('"') {
            let end = rest
                .find('"')
                .ok_or_else(|| format!("{source}:{}: unterminated quote", i + 1))?;
            let after = rest[end + 1..].trim();
            if !after.is_empty() && !after.starts_with('#') {
                return Err(format!("{source}:{}: unexpected trailing text", i + 1));
            }
            rest[..end].to_owned()
        } else {
            v.split('#').next().unwrap_or("").trim().to_owned()
        };
        values.insert(key, Zeroizing::new(parsed));
    }
    Ok(values)
}

impl Config {
    pub fn load(cli: &Cli) -> Result<Self, String> {
        let path = cli
            .config
            .clone()
            .unwrap_or_else(|| PathBuf::from("/etc/openfortivpn/config"));
        let mut values = if path.exists() {
            let text = Zeroizing::new(
                fs::read_to_string(&path)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?,
            );
            parse_config_text(&text, &path.display().to_string())?
        } else {
            BTreeMap::new()
        };
        if cli.cookie_on_stdin {
            let mut input = Zeroizing::new(String::new());
            std::io::stdin()
                .read_to_string(&mut input)
                .map_err(|e| e.to_string())?;
            values.insert("cookie".into(), Zeroizing::new(input.trim().to_owned()));
        }
        Self::from_parts(cli, values)
    }

    fn from_parts(cli: &Cli, mut values: BTreeMap<String, Zeroizing<String>>) -> Result<Self, String> {
        let supported = [
            "host",
            "port",
            "username",
            "password",
            "cookie",
            "realm",
            "ca-file",
            "sni",
            "persistent",
        ];
        if let Some(k) = values.keys().find(|k| !supported.contains(&k.as_str())) {
            return Err(format!("unsupported config key '{k}' (refusing to ignore it)"));
        }
        let mut host = val(&values, "host", "").to_owned();
        let mut port = val(&values, "port", "443")
            .parse::<u16>()
            .map_err(|_| "invalid port".to_string())?;
        if let Some(g) = cli.gateway.as_deref() {
            if let Some((h, p)) = g.rsplit_once(':').filter(|(_, p)| p.parse::<u16>().is_ok()) {
                host = h.trim_matches(|c| c == '[' || c == ']').to_owned();
                port = p.parse().unwrap_or(443);
            } else {
                host = g.trim_matches(|c| c == '[' || c == ']').to_owned();
            }
        }
        let password = match &cli.password {
            Some(p) => Zeroizing::new(p.clone()),
            None => values.remove("password").unwrap_or_else(|| Zeroizing::new(String::new())),
        };
        let cookie = match &cli.cookie {
            Some(c) => Some(Zeroizing::new(c.clone())),
            None => values.remove("cookie"),
        };
        let persistent = match cli.persistent {
            Some(p) => p,
            None => match values.get("persistent") {
                Some(s) => s
                    .parse::<u32>()
                    .map_err(|_| "invalid persistent delay in config".to_string())?,
                None => 0,
            },
        };
        Ok(Self {
            host,
            port,
            username: cli
                .username
                .clone()
                .or_else(|| values.get("username").map(|s| s.to_string()))
                .unwrap_or_default(),
            password,
            cookie,
            realm: cli
                .realm
                .clone()
                .or_else(|| values.get("realm").map(|s| s.to_string()))
                .unwrap_or_default(),
            ca_file: cli
                .ca_file
                .clone()
                .or_else(|| values.get("ca-file").map(|s| PathBuf::from(s.as_str()))),
            trusted_cert: cli.trusted_cert.clone(),
            sni: cli
                .sni
                .clone()
                .or_else(|| values.get("sni").map(|s| s.to_string())),
            persistent,
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.host.is_empty() {
            return Err("gateway host is required (argument or host= in config)".into());
        }
        if self.host.len() > 253
            || self.host.contains('/')
            || self.host.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err("invalid gateway hostname".into());
        }
        if self
            .sni
            .as_deref()
            .is_some_and(|s| s.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err("invalid SNI hostname".into());
        }
        if let Some(cookie) = &self.cookie {
            if cookie.is_empty() || cookie.chars().any(|c| c == '\r' || c == '\n' || c.is_control()) {
                return Err("invalid cookie value".into());
            }
        } else {
            if self.username.is_empty() {
                return Err("username or --cookie is required".into());
            }
            if self.password.is_empty() {
                return Err("password is required for username login".into());
            }
        }
        if !self.trusted_cert.is_empty() {
            return Err("--trusted-cert pin fallback is not implemented in this build".into());
        }
        Ok(())
    }
}

fn val<'a>(m: &'a BTreeMap<String, Zeroizing<String>>, k: &str, d: &'a str) -> &'a str {
    m.get(k).map(|s| s.as_str()).unwrap_or(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_cli() -> Cli {
        Cli::parse_from(["open40vpn"])
    }

    #[test]
    fn preserves_hash_inside_quoted_password() {
        let vals = parse_config_text(
            "host = vpn.example.org\nusername = alice\npassword = \"p@ss#word\" # inline comment\n",
            "test",
        )
        .unwrap();
        let cfg = Config::from_parts(&empty_cli(), vals).unwrap();
        assert_eq!(cfg.password.as_str(), "p@ss#word");
        cfg.validate().unwrap();
    }

    #[test]
    fn rejects_invalid_persistent_in_config() {
        let vals = parse_config_text("host = vpn.example.org\npersistent = abc\n", "test").unwrap();
        let err = Config::from_parts(&empty_cli(), vals).err().unwrap();
        assert!(err.contains("persistent"));
    }

    #[test]
    fn rejects_crlf_in_host_and_cookie() {
        let mut cfg = Config::from_parts(
            &Cli::parse_from(["open40vpn", "vpn.example.org", "-u", "u", "-p", "p"]),
            BTreeMap::new(),
        )
        .unwrap();
        cfg.host = "vpn.example.org\r\nX-Test: 1".into();
        assert!(cfg.validate().is_err());

        cfg.host = "vpn.example.org".into();
        cfg.cookie = Some(Zeroizing::new("SVPNCOOKIE=abc\r\nX-Inject: 1".into()));
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn cli_overrides_config_values() {
        let vals = parse_config_text(
            "host = old.example.org\nport = 8443\nusername = olduser\npassword = oldpass\n",
            "test",
        )
        .unwrap();
        let cli = Cli::parse_from([
            "open40vpn",
            "new.example.org:9443",
            "-u",
            "newuser",
            "--persistent",
            "10",
        ]);
        let cfg = Config::from_parts(&cli, vals).unwrap();
        assert_eq!(cfg.host, "new.example.org");
        assert_eq!(cfg.port, 9443);
        assert_eq!(cfg.username, "newuser");
        assert_eq!(cfg.password.as_str(), "oldpass");
        assert_eq!(cfg.persistent, 10);
    }
}
