# openfortivpn-rs 🦀✨

> **Just another AI slop in Rust.**

A cross-platform rewrite of [openfortivpn](https://github.com/adrienverge/openfortivpn) in **Rust**, slapped together with a **Flutter** GUI—brought to you by pure vibe coding, excessive LLM context windows, and an irrational fear of C pointers.

## Why does this exist?
Because `openfortivpn` worked perfectly fine in C, which meant it desperately needed to be rewritten in Rust and wrapped in a cross-platform Dart UI so I don't have to type `sudo openfortivpn` in a terminal anymore.

## Architecture (Allegedly)
* **Core (`src/`):** Rust rewrite of the Fortinet PPP+TLS VPN client logic. Memory-safe, fearless, and 90% hallucinated by an agent in Zed.
* **UI (`ui/`):** Cross-platform Flutter frontend for Linux, macOS, and Windows because every CLI tool deserves a 50MB GUI wrapper.
* **Bridge:** `flutter_rust_bridge` (or FFI duct tape) holding both halves together.

## Features
- [x] Compiles (sometimes)
- [ ] Connects to Fortinet SSL VPN gateways
- [ ] SAML / 2FA browser authentication flow
- [ ] Cross-platform privilege elevation without breaking `/etc/resolv.conf`
- [ ] Actual human-written lines of code

## Disclaimer
Use at your own risk. This repository is an unhinged experiment in AI-assisted development. If it nukes your routing table or DNS config, blame the LLM.

## License
Licensed under **GPL-3.0**, inherited from the original `openfortivpn` project.
