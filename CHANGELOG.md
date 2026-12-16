# Changelog

This file logs every change to the hardening scripts: the Linux modules 10-120, the FreeBSD scripts, and the Windows scripts under windows/. Entries are newest first, grouped by date, one line per change. The short hash at the end of a line is the commit that made the change. Dates are the commit's author date.

## Pending

Open PR #11 (https://github.com/IRIT-able/cp-linux-hardening/pull/11, base windows). Both commits are in this tree but not yet in `windows`.

- Windows (pending, PR #11): domain Group Policy files, DCSync rights, the logon screen's profile, silent uninstallers run one at a time, and shares named in forensics questions. Touches CP-Run, CP-Extras and Forensics-Report. `0617df6`
- Windows (pending, PR #11): Group Policy files, Default profile, COM-handler tasks, Mozilla and LibreOffice prefs, and more forensics evidence. Touches CP-Run, CP-Extras and Forensics-Report. `9fb3e3e`

## History

### 2026-12-16

- Docs (pending, docs PR): added AGENTS.md, CLAUDE.md pointer and this change log; the README-to-config procedures moved out of the Claude skills into normal docs (`docs/config-from-readme-linux.md`, `windows/CONFIG-FROM-README.md`); README, catalog and coverage fixed against the scripts. Windows README and example config comments corrected against the scripts; `Test-AuditPreview.ps1` documented as a Windows PowerShell 5.1 test.

PRs #6 and #9 merged.

- Windows BitsJobs (CP-Extras): when this session may not cancel another account's BITS job (batch or remote logon), it is cancelled as SYSTEM, and a job is reported removed only after checking it is gone. `72bb1e2`
- Windows BitsJobs (CP-Extras): finds BITS jobs of any user that run a notification command (persistence that survives reboots), removes them and quarantines the script they run. `4c236b2`
- Windows (CP-Extras, CP-Run, Forensics-Report): new extras for netsh helper DLLs, AppCertDlls, unquoted service paths, services that Everyone or Users may reconfigure, force-installed browser extensions and Office macro settings; DcDirectory also catches Kerberoastable users and user entries on AdminSDHolder; more hardening settings (SafeDllSearchMode, script block logging, WinRM, RDP shadowing, Defender PUA); the forensics report lists events a question names by ID or source. `1890e2b`
- Windows games (CP-Run): game-genre words (puzzle, racer, duel, tycoon and others) are added to the game pattern. `fd6e7f1`
- Full-Audit: more persistence and policy checks, prioritised flags, and a never-touch list. `6930216`
- Windows domain controller (CP-Run): account flags are cleared in one write and checked to have stayed cleared. `4250088`
- Windows forensics (Forensics-Report): answers "which account did the spray guess" from the credential scan. `b25f75b`
- Windows config: PasswordPolicy overrides and SkipSteps. `dde3d0a`

### 2026-12-14

- Windows: domain controllers are handled, and the real forensics file layout is read correctly. `f14d958`

### 2026-12-11

PRs #4 and #5 merged.

- Windows Hunt: new Hunt.ps1, a read-only whole-drive sweep for planted files (install-to-boot window), disguised media and programs, games and tools by name, hidden folders, alternate data streams, Recycle Bin, Store apps and browser extensions. `fd9a451`
- Windows Full-Audit: new Full-Audit.ps1, a read-only audit of accounts, AD, security policy, user rights, audit policy, registry hardening, Defender, firewall, services, persistence, network, software, files and logs; findings are listed as FLAGS. `faf04df`
- Windows (CP-Run): the backdoor process scan quarantines the cached path after killing the process (the path is empty once it exits; the step aborted on a DC with chisel running), and the Defender settings read retries while the Defender update window holds it. `0c29d4e`
- Windows games (CP-Run): the game-name pattern covers casual and portable games (bubble shooters, casino/slot, jigsaw, match-3, word search, crossword, racing, zombie); a portable game in Downloads was only listed before. `8403eb3`
- Windows FTP (CP-Run): anonymous FTP logon is turned off on every FTP site whenever an FTP server is installed, even when FTP is not needed. `d2e3e07`
- Windows sharing (CP-Run): `FileSharing = 'off'` keeps the Server service when file or printer sharing is critical or a README share exists; Test-AuditPreview covers the guard. `92c7c8a`
- Windows sharing (CP-Run): `FileSharing = 'off'` removes non-default shares and disables the Server service; yes/no style values are accepted; MSI installs get 25 minutes and a failed LibreOffice upgrade installs fresh. `f4dc649`
- Windows (CP-Run): the backdoor process scan reads each process path once, so a process that exits mid-scan (an uninstaller) no longer aborts the backdoors, autoruns, tasks and listeners step. `26e90d4`
- Windows Forensics-Report: new installed-programs section so a config can list unneeded software such as WinRAR. `7e6ddbb`
- Windows (CP-Run): DISM calls retry when another window holds DISM, and a failed Defender feature read no longer aborts that step. `c79ce19`

### 2026-12-10

PR #3 merged.

- Windows: password minimum length is 14, and the RDP policy blocks drive redirection and ends idle sessions after 30 minutes. `25cf7bd`
- Windows (CP-Run): uninstallers registered with an unquoted path under Program Files (WinRAR) run again. `9cd08f7`
- Windows (CP-Run): Point and Print driver installs are limited to administrators, and CCleaner 7 uninstalls silently. `d903087`
- Windows Forensics-Report: SHA-384, SHA-512 and RIPEMD-160 answers, file-name-only questions, and share name/path questions. `d44f697`
- Windows (CP-Run): README opt-outs: KeepGuest keeps the guest account, and "Internet Explorer" in RequiredApps keeps the IE feature. `a5a79a5`
- Windows (CP-Run, CP-Extras): the real CyberPatriot scoring client (CCSClient) is never touched. `9c50ab4`
- Windows (CP-Run): PuTTY updates directly from the official folder, and FileZilla Server counts as prohibited software. `358c4c1`
- Windows review fixes (CP-Run, Forensics-Report): privileged groups read through ADSI, Store games respect RequiredApps, forensics auto-answers never abort or guess, failed checks never trigger a fix, and more. `91ee66f`

### 2026-12-08

PR #1 merged.

**Windows**
- Windows CP-Extras: opt-in extra findings, shown by the forensics report and `-Audit` and fixed only when named in Fix; rot13, URL and owner forensics answers; DNS hardening is now opt-in. `8561352`
- Faster services, scan, listeners and adapters; IIS and FTP are verified; IFEO appears in the forensics report; DNS zone transfers go off when DNS is critical. `65ee04c`
- Sensitive files: "do not share" credential lists and `*accounts*` file names are caught. `fa11421`
- IIS and FTP: fixed appcmd arguments that PowerShell mangled. `b53b382`
- FTP critical: ftpsvc stays running, anonymous logon is off and basic logon is on for every FTP site. `5cb1819`
- Section timings over 3 seconds are logged to find slow spots. `081ade8`
- Faster run and safe forensics answers. `1308259`
- The final check waits for Defender instead of warning while its scan window is busy. `1d47997`
- Loose game files (for example C:\Games\Pinball\Pinball.exe) are deleted, not only installed games. `6fd4e45`
- WMI: Defender update and scan run after the WMI cleanup, and Wait-Wmi checks every area. `a45a5ec`
- `-Verify` reloads the saved settings one by one on PowerShell 5.1. `7325455`
- Unsigned vendor services in Program Files are reported, not removed. `4c2534e`
- Find-UnknownPrograms filters code files by extension. `2ec77d4`
- Detects script launchers, backdoor services, IFEO and accessibility fakes and script listeners; program verdicts appear in the audit. `809c899`
- LLMNR off, RDP service off when not needed, WMI recovery, and a run that verifies itself (`-Verify`). From a practice image that scored 44 of 46. `d55d16d`
- The System32 read waits until the features window has finished. `9bd5728`
- The audit previews what the run will remove, and the reports say what was removed (first full run on a Windows 11 practice image scored 47 of 47). `daedac0`
- Forensics Questions are answered automatically, before any fix. `fc3b393`
- Covers what the first server run missed, and adds a CP-Run menu. `ef193f3`
- Automates the steps that were left for a person: KeepPasswords, folder permission repair, File and Printer Sharing when critical, and quarantine of scripts a removed task launched. `6bd36a0`
- Fewer false alarms on the Server 2022 run. `307b1a7`
- Forensics-Report: faster indexing with progress, and file contents are decoded. `b467ecb`
- New Forensics-Report.ps1: a read-only evidence report for each forensics question. `c811c55`
- The Bluefire scoring engine is protected, and a Corrin & Vale server config is added. `ca3378f`

**Docs/tooling**
- cp-config-windows skill: one-paste rounds, Fix list, and forensics rules learned from practice rounds; README fast-round section. `f86abce`
- README and TODO: test status from blind rounds, forensics example handling, speed notes. `de34929`
- Example config: multi-part forensics answers. `88b36dc`
- TODO: app updates, random apps and games, malicious files and backdoors. `d8b72bd`

### 2026-12-03

- CP-Run makes `-Config` an absolute path before the elevated relaunch (PR #1, merged 2026-12-08). `be1c79a`

### 2026-11-13

- Added the config-driven Windows scripts under windows/ (untested). `0cf170f`

### 2026-11-12

- Added the cp-config skill, which builds config.conf from an image README. `8edcec2`
- First release: CyberPatriot Linux hardening scripts for Ubuntu, Mint and Debian. `d177454`

## How to add an entry

- Add one line under today's date in the same commit as the change. Create the date heading if it is missing, newest date on top.
- Use plain words: say what changed and what it fixes on a real image.
- Put the short commit hash at the end after the change is merged. Before that, put the PR number instead.
- Keep unmerged work under Pending, marked "(pending, PR #N)". Move it into History when it is merged.
- No IPs, hostnames, passwords or competition data.
- No AI-tool mentions or co-author lines.
- For a Windows-script change, also say which of CP-Run, CP-Extras, Full-Audit, Forensics-Report or Hunt it touches.
- Group a busy date (more than about 6 lines) under **Linux**, **FreeBSD**, **Windows** and **Docs/tooling**.
