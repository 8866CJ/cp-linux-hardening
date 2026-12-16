---
name: cp-config
description: Turn a CyberPatriot (or Bluefire practice) README into a complete config.conf for the cp-linux-hardening scripts - Ubuntu, Linux Mint and Debian (config.conf at the repository root) or FreeBSD (freebsd/config.conf). Use when the user pastes or points to a README and asks for the config, the conf file, or "set this image up".
---

Follow `docs/config-from-readme-linux.md` in this repository. It holds the full procedure, the option tables and the examples.
Inputs: that file, the platform's `config.conf.example` (`freebsd/config.conf.example` for FreeBSD), the README text, and the audit output.
Output: the complete `config.conf` (`freebsd/config.conf` on FreeBSD), then the reply described in the "Output" section.
Repository conventions for any agent are in `AGENTS.md`.
