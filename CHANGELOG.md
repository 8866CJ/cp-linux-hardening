# Changelog

This file logs every change to the hardening scripts: the Linux modules 10-120 and the FreeBSD scripts. Entries are newest first, grouped by date, one line per change. The short hash at the end of a line is the commit that made the change. Dates are the commit's author date.

## Pending

Nothing pending on main.

## History

### 2026-12-16

- Docs (pending, docs PR): added AGENTS.md, CLAUDE.md pointer and this change log; the README-to-config procedures moved out of the Claude skills into normal docs (`docs/config-from-readme-linux.md`); README, catalog and coverage fixed against the scripts.

PRs #7, #8 and #10 merged.

**Linux**
- Debian round: password lists are set by hash so the password-quality check no longer refuses ones that contain the user name; the shadow-copy finder now sees files (it only matched empty ones); a planted Firefox policy removal keeps the pop-up blocker; and new fixes for password hash method, sysctl, extra UFW rules, Firefox policy, nginx, web-root backups, personal-data CSV files, screen lock and unlisted SSH keys. `91c5bb0`
- Credential lists written as `label : user / password` are now caught, and an apt removal that apt cannot solve is reported instead of attempted. `b6d64e0`
- Planted persistence is fixed, not just reported: bad lines in rc.local and shell rc files, sudo/su and PATH hijacks, stray ld.so.preload and pam_exec entries, untrusted apt sources, a planted Firefox policy, system accounts with a shell and no password, and world-readable copies of the password hashes. `581e45a`
- Recursive greps over home and temp skip FIFOs and devices, so one planted FIFO can no longer hang a run. `1a9c9bc`
- Sudoers rules for a single non-admin user are commented out, SUID/SGID is removed from files no package owns, the Debian security source is added when missing, and listener units from no package are removed; recon noise reduced. `c79ebd0`
- recon.sh uses an md5 check of config files instead of a full `dpkg --verify`, which was too slow. `42835b9`
- Unlisted accounts with UID 0 are deleted, and NOPASSWD is taken out of sudoers rules. `d711299`
- Password quality: libpam-pwquality is installed when missing and pwquality.conf is set. `aea75b9`
- Apache directory listing is turned off; password lists, hidden media and netcat are handled; GDM and sshd checks are quieter. `fdf61f3`
- New recon.sh: a read-only survey of what the image author changed, ending with a prioritised findings list. `ed350ba`

**FreeBSD**
- A base package that a vital set needs is reported instead of being deleted and counted as an error. `d06e535`
- pf rules are checked after pf.ko is loaded, and doas.conf is fixed when doas is not installed. `f7b2dfd`
- A jail counts as running only when `jls` lists one (its rc status succeeds even with none). `1203d4c`
- Full audit: X11/ICE socket directories in /tmp and the stock schg flag on /.sujournal and /lib/librt are no longer P1 findings. `1c1cf3f`
- Full audit: security/ libraries pulled in as dependencies are no longer called prohibited. `4ee0ab5`
- Full audit: the password-file search looks at regular files only. `8ec3c4f`
- Full audit: package files are removed from the changed-files list with one join, plus a fast path for package-file checks. `dc01ebb`
- Software audit checksums only security packages, and setup ends with the desktop batch. `8875d50`
- New full-audit.sh: a read-only full audit with prioritised findings. `25cd4ae`
- FreeBSD modules 100-120: persistence and kernel modules, apps and desktop, periodic and updates. `686be93`
- FreeBSD modules 10-50: users and doas, login.conf and passwdqc, sshd, pf/ipfw, rc.conf services. `9376bb1`
- FreeBSD modules 60-90: software, media, permissions and chflags, sysctl/loader/rc.conf. `76c254e`
- FreeBSD base: shared library, config example, runner and parser tests. `e6fe765`

**Docs/tooling**
- The cp-config skill now writes a full config for Debian, Mint, Ubuntu and FreeBSD with every option listed. `3c7d770`
- forensics-answer.py gets FreeBSD branches (sockstat -l, pkg which, /var/cron/tabs, bzip2/xz/zstd logs). `93ecac8`
- New forensics-answer.py: answers Forensics Questions from evidence. `f37ee66`

### 2026-12-15

- Chromium-family browser profiles are hardened for every user. `f28f6dd`
- sysctl is set on every network interface and again at each boot; password classes and `obscure` added; minimum password age set per user. `94a588c`
- GDM and LightDM are hardened, admin-only groups are cleaned, and an empty root password is locked. `bcdc453`
- Apache leaks, open Postfix relays and unlisted games are fixed. `630e3bd`
- The Bluefire scoring engine is protected the same way as CyberPatriot's, so an unattended run never disables or removes it. `d95ff8e`
- Stop tracking compiled Python (`__pycache__`), done twice. `32c9724`, `75cc6d1`

### 2026-11-12

- Added the cp-config skill, which builds config.conf from an image README. `8edcec2`
- First release: CyberPatriot Linux hardening scripts for Ubuntu, Mint and Debian. `d177454`

## How to add an entry

- Add one line under today's date in the same commit as the change. Create the date heading if it is missing, newest date on top.
- Use plain words: say what changed and what it fixes on a real image.
- Put the short commit hash at the end after the change is merged. Before that, put the PR number instead.
- Keep unmerged work under Pending. Move it into History when it is merged.
- No IPs, hostnames, passwords or competition data.
- No AI-tool mentions or co-author lines.
- Group a busy date (more than about 6 lines) under **Linux**, **FreeBSD** and **Docs/tooling**.
