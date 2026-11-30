mod config;
mod gateway;
mod ppp;

use clap::Parser;
use config::{Cli, Config};
use std::{process::ExitCode, time::Duration};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut cfg = match Config::load(&cli) {
        Ok(c) => c,
        Err(e) => { eprintln!("open40vpn: {e}"); return ExitCode::FAILURE; }
    };
    match cfg.validate() {
        Ok(()) => {},
        Err(e) => { eprintln!("open40vpn: {e}"); return ExitCode::FAILURE; }
    }
    let persistent = cfg.persistent;
    loop {
        match gateway::run_control(&cfg) {
            Ok(cookie) => {
                eprintln!("Authenticated and allocated VPN session.");
                if let Err(e) = gateway::fetch_vpn_config(&cfg, &cookie) {
                    eprintln!("open40vpn: VPN configuration request failed: {e}");
                    return ExitCode::FAILURE;
                }
                eprintln!("The HTTPS control plane is ready. PPP PTY relay and network configuration are not implemented in this build.");
                let _ = gateway::logout(&cfg, &cookie);
                return ExitCode::FAILURE;
            }
            Err(e) => {
                eprintln!("open40vpn: {e}");
                if persistent == 0 { return ExitCode::FAILURE; }
                std::thread::sleep(Duration::from_secs(persistent as u64));
            }
        }
    }
}
