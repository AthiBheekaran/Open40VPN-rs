mod config;
mod gateway;
mod ppp;

use clap::Parser;
use config::{Cli, Config};
use std::{process::ExitCode, time::Duration};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cfg = match Config::load(&cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("open40vpn: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = cfg.validate() {
        eprintln!("open40vpn: {e}");
        return ExitCode::FAILURE;
    }
    if cli.verbose > 0 {
        eprintln!("open40vpn: connecting to {}:{}", cfg.host, cfg.port);
    }
    let persistent = cfg.persistent;
    loop {
        match gateway::run_control(&cfg) {
            Ok(cookie) => {
                eprintln!("Authenticated and allocated VPN session.");
                let config_res = gateway::fetch_vpn_config(&cfg, &cookie);
                if let Err(ref e) = config_res {
                    eprintln!("open40vpn: VPN configuration request failed: {e}");
                } else {
                    eprintln!("The HTTPS control plane is ready. PPP PTY relay and network configuration are not implemented in this build.");
                }
                if let Err(e) = gateway::logout(&cfg, &cookie) {
                    if cli.verbose > 0 {
                        eprintln!("open40vpn: logout failed: {e}");
                    }
                }
                return ExitCode::FAILURE;
            }
            Err(e) => {
                eprintln!("open40vpn: {e}");
                if persistent == 0 {
                    return ExitCode::FAILURE;
                }
                std::thread::sleep(Duration::from_secs(persistent as u64));
            }
        }
    }
}
