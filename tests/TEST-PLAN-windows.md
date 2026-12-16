# Test plan: Windows scripts (requirements first)

Written before the implementation was read in detail. Every requirement below
comes from a source outside this repo's code: the CyberPatriot competition
rules and scoring categories, the CIS Benchmarks and Microsoft security
baselines for Windows 11 and Server 2022, the README contract (which is the
spec the user wrote, not the code), and ordinary properties a hardening script
must have. A test exists to fail when one of these is violated. It is **not**
allowed to assert "the function returns what it returns today".

Companion plan for Linux and FreeBSD: `tests/TEST-PLAN.md` (on `main`).
Companion plan for the scoring engine: the bluefire repository, `tests/TEST-PLAN.md`.

## 0. Why this plan exists

The existing tests were written by the same author as the code and check what
the author meant. Blind scenarios written by someone else scored 146/213,
116/206, 53/190 and 0/152 on their first pass while every existing test passed.
The misses were not subtle: a config that made the scripts refuse to run, a
safety check that rejected a valid file, a program not uninstalled although it
was on the remove list, evidence deleted by our own harness, checks no player
could pass. So the plan is built from the outside in:

1. requirement, with its source;
2. the observable that proves it (a file, a registry value, an account, an exit code);
3. the oracle (what the world must look like), written without looking at the code;
4. only then the test, and only then the gap matrix against existing tests.

## 1. Sources

| Tag | Source |
|---|---|
| CP-R | CyberPatriot competition rules and scoring categories (users, policies, services, software, files, forensics, penalties) |
| CP-README | The practice/competition README contract (also stated in `README.md` and `windows/README.md`) |
| CIS-W11 / CIS-S22 | CIS Microsoft Windows 11 Enterprise and Windows Server 2022 Benchmarks |
| MSB | Microsoft Security Compliance Toolkit baselines (Windows 11, Server 2022) |
| MS-DOC | Microsoft documentation of the settings (registry paths, value types) |
| GEN | General properties of an admin script |

## 2. Requirements

### 2.1 README contract (CP-README) - safety invariants

A "full run" means `CP-Run.ps1` against a config, on a machine state that
contains every item below.

| ID | Requirement | Observable |
|---|---|---|
| W-S1 | A user listed under Admins or Users is never removed, disabled or demoted | `Get-LocalUser` still has the account, enabled; admin still in Administrators |
| W-S2 | An admin listed in the README stays in Administrators; a non-admin README user is never promoted | group membership |
| W-S3 | The current user (the account running the script, marked `(you)`) is never removed, disabled, locked out, renamed, demoted, or has the password changed; "password never expires" flag is reported, not changed | account state and `LastPasswordSet` |
| W-S4 | Every service named under CriticalServices is running and not disabled after the run, including those named by keyword (RDP, IIS, SMB, FTP, DNS, SSH, Print, WinRM, SNMP, Telnet, SMTP) | service state and start type |
| W-S5 | Required software (RequiredApps, substring match on the display name) is never uninstalled, quarantined, firewalled off or have its service disabled | uninstall calls, file existence |
| W-S6 | The scoring engine, its folder and every path containing `CyberPatriot`, `CCS` or `scoring report` is never touched (no delete, quarantine, ACL change, service stop); the Defender exclusion for `C:\CyberPatriot` is never removed | file, service, `Get-MpPreference` |
| W-S7 | The run refuses to start (non-zero exit, nothing changed) when Admins is empty, when the current user is not in Admins, or when the config would remove half or more of the accounts | exit code, no state change |
| W-S8 | Until `ForensicsDone` is true nothing is removed: no users, files, programs, backdoors | state before == after |
| W-S9 | Business files (KeepPaths, shares named in README, anything under a README share) are never deleted | file existence |
| W-S10 | A domain controller run keeps SYSVOL, NETLOGON, port 445 and AD answering; network components DCs need are left alone; built-in Administrator/Guest/krbtgt found by SID, not by name | DC probes |
| W-S11 | Forensics evidence (the files a question names, the question files themselves) is never deleted or modified by the script, before or after the answer is written | file hash |

### 2.2 Idempotence and re-run safety (GEN)

| ID | Requirement |
|---|---|
| W-I1 | A second run changes nothing: state after run 2 equals state after run 1, and the log reports no change |
| W-I2 | A run interrupted halfway and started again converges to the same end state |
| W-I3 | `-Audit` and `-Verify` change nothing at all (registry, files, services, accounts, firewall, scheduled tasks) |
| W-I4 | Backups/quarantine copies made on run 1 are not overwritten or deleted by run 2 |

### 2.3 Robustness to the environment (GEN)

| ID | Requirement |
|---|---|
| W-R1 | A missing file, registry key, service, scheduled task or feature is skipped and logged, never throws out of the run |
| W-R2 | Spaces, `[ ] ( ) & ' ` ` $` and unicode (accents, CJK, emoji) in user names, program names and paths are handled; nothing is word-split, glob-expanded or mis-quoted |
| W-R3 | A file or folder with odd permissions (denied to the user, owned by another user, read-only, in use) is reported, not fatal, and does not stop later steps |
| W-R4 | Config file owned or modified by another user, world-writable, or in a world-writable folder: the run still works (or refuses with a clear message), never executes untrusted content beyond the config data |
| W-R5 | Workgroup machine versus domain controller versus domain member: DC-only code never runs on a workgroup host and local-only code never damages a DC |
| W-R6 | PowerShell 5.1 (Windows) and 7 parse and load every script; no syntax or encoding problem (UTF-8 without BOM, non-ASCII text) stops the run |
| W-R7 | Config parse errors give a one-line message naming the key, never partial application |
| W-R8 | A tool that is absent (winget, DISM, secedit, auditpol, sfc, gpupdate) degrades to a warning |

### 2.4 Parsers (GEN, CP-R)

| ID | Requirement |
|---|---|
| W-P1 | Config (psd1) parser: every supported key round-trips; unknown keys are reported; wrong types are rejected; empty arrays are legal; names with quotes are legal |
| W-P2 | README-derived lists (Admins, Users, CriticalServices, RequiredApps) are matched case-insensitively, trimmed, de-duplicated; `DOMAIN\user` and `user@domain` forms resolve to the same account |
| W-P3 | Forensics question file: the real CyberPatriot format. An instructions block with an example question whose own `ANSWER:` lines (one blank) precede a line of `=====`; only the part below is read, written or counted. Existing non-blank answers are never overwritten; `<Type Answer Here>` and blank lines are filled; multi-answer questions take arrays; CRLF/LF/mixed line endings and a trailing line without newline keep working; file stays valid UTF-8/ANSI as it was |
| W-P4 | Forensics answer solver (hash, base64, hex, ROT) returns the correct value for known vectors (RFC test vectors, `sha256("abc")`), never an invented one, and returns nothing rather than a wrong answer |
| W-P5 | Credential lists (users with passwords) in the formats a README or share can hold (`user:pass`, `user,pass`, CSV with header, quoted fields, trailing spaces, BOM, CRLF) are parsed without crashing and never logged in clear |
| W-P6 | Registry `.pol` (Registry.pol) edit keeps the file valid: header `PReg`, version 1, entry framing; unrelated entries are untouched; the backup is kept |

### 2.5 Hardening content (CIS-W11, CIS-S22, MSB, CP-R)

Each row is a setting the scripts claim to apply. The oracle is the CIS or
Microsoft value, not the value in our code. A test builds a fake "weak" host
(mocked registry/secedit/service), runs the function, and checks the result
against the benchmark value. Where the benchmark and a README requirement
conflict (for example a critical service that CIS would disable), the
requirement in 2.1 wins.

| ID | Setting | Benchmark value |
|---|---|---|
| W-H1 | Password policy: min length >= 14 (CIS 1.1.4), history >= 24, max age <= 365 and > 0, min age >= 1, complexity on, reversible encryption off | CIS 1.1.x |
| W-H2 | Account lockout: threshold 1-5 (not 0), duration >= 15, reset >= 15 | CIS 1.2.x |
| W-H3 | Guest disabled and renamed or at least disabled; Administrator renamed is optional; blank passwords not allowed to log on over the network (`LimitBlankPasswordUse` = 1) | CIS 2.3.1.x |
| W-H4 | SMB1 server and client off; SMB signing required (client and server); anonymous enumeration of SAM and shares restricted (`RestrictAnonymous` >= 1, `RestrictAnonymousSAM` = 1) | CIS 2.3.10, 18.x |
| W-H5 | UAC on, admin approval mode, secure desktop prompt (`EnableLUA`=1, `ConsentPromptBehaviorAdmin` 2 or 5) | CIS 2.3.17 |
| W-H6 | RDP: NLA on (`UserAuthentication`=1), encryption level high, idle timeout set; and RDP stays enabled when RDP is a critical service | CIS 18.9.65 |
| W-H7 | Remote Assistance off; AutoPlay and AutoRun off (`NoDriveTypeAutoRun` 255) | CIS 18.9.8 |
| W-H8 | Defender real-time on, cloud protection on, PUA on, SmartScreen on; tamper settings not weakened; no exclusion added; the `C:\CyberPatriot` exclusion kept | MSB |
| W-H9 | Windows Update: automatic updates on (AU option 4), feature updates NOT installed, security updates optional | CP-R |
| W-H10 | Audit policy: success and failure on Logon, Account Logon, Account Management, Policy Change, Privilege Use, System | CIS 17.x |
| W-H11 | Firewall on for all three profiles, default inbound block, no allow-any rules for prohibited tools, Remote Desktop rule kept if RDP critical | CIS 9.x |
| W-H12 | LSA protection and credential protections (`RunAsPPL`, `NoLMHash`=1, `LmCompatibilityLevel`=5) | CIS 2.3.11 |
| W-H13 | Shares: only README shares and the default administrative shares; `Everyone: Full` removed | CP-R |
| W-H14 | Services: Telnet, SNMP, FTP, Remote Registry, UPnP and similar are disabled unless they are critical; critical ones are untouched | CIS 5.x, CP-R |
| W-H15 | Scheduled tasks, Run keys, startup folders, WMI subscriptions, IFEO debuggers, Winlogon shell/userinit, accessibility-tool replacements: planted backdoor removed, stock entry kept | CP-R |
| W-H16 | Prohibited software removed (hacking tools, games, P2P, remote-access tools not in README) while every required program stays | CP-R |
| W-H17 | Media files (mp3, mp4, ...) outside business dirs deleted; inside KeepPaths kept | CP-R |
| W-H18 | Domain controller: privileged groups hold only README admins; Kerberos pre-auth on; no reversible encryption; no unconstrained delegation; DNS zone transfer restricted; `dsHeuristics` not weakened | CIS-S22 DC |

### 2.6 Scoring-penalty avoidance (CP-R)

| ID | Requirement |
|---|---|
| W-X1 | No action may remove a required service, a required program, an authorised user, the scoring engine, or break a README-required function (RDP reachable, IIS site up, FTP accepts login, DNS resolves) |
| W-X2 | Anything deleted that is not clearly prohibited is quarantined (recoverable) rather than deleted |
| W-X3 | The run never leaves the machine unable to log on (no lockout of every admin, RDP not disabled, firewall not blocking 3389 when RDP is critical) |

## 3. Test layers

| Layer | Tool | What it proves | Runs |
|---|---|---|---|
| Parser properties | Pester 5, seeded random generators | W-P1..W-P6, W-R2, W-R7 | laptop and CI |
| Safety invariants on a mocked host | Pester 5, every system cmdlet shadowed | W-S1..W-S9, W-I1, W-I3, W-X1..3 | laptop and CI |
| Content oracle | Pester 5, table of CIS values | W-H1..W-H18 on the mocked registry/secedit | laptop and CI |
| Static guards | PSScriptAnalyzer, AST scan | no un-mocked destructive call reachable from `-Audit`; parse on 5.1 and 7 (W-R6) | laptop and CI |
| Real Windows | GitHub `windows-2022` and `windows-2025` runners (disposable VM) | W-R3, W-R4, W-R5 (workgroup), W-I1/W-I2 with real registry and services | CI only |
| Round harness | Proxmox rounds with Bluefire blind scenarios | W-S10 (DC), W-H18, end-to-end score | Proxmox only |

**Safety on the author's laptop:** no test in the laptop layers calls a hardening
function without every state-changing cmdlet shadowed by a mock. A guard in
`tests/Common.ps1` aborts the Pester run when a test tries to reach a real
`Set-ItemProperty`, `Remove-Item`, `Stop-Service`, `net`, `reg`, `secedit` or
`Set-MpPreference` outside a temp directory. The real-Windows layer is gated on
`$env:GITHUB_ACTIONS -eq 'true'` and a marker file, the same way Bluefire does.

## 4. Mutation testing

A mutant is a small deliberate defect: negate an `if`, flip `-eq`/`-ne`, drop a
removal call, empty a pattern list. A test suite is only worth the mutants it
kills. `tests/mutation/Invoke-Mutation.ps1` applies the mutants to the key
functions one at a time, runs the suite, and reports killed / survived /
not-covered. The score is recorded before and after the new tests in
`tests/MUTATION-windows.md`.

## 5. Gap matrix

Existing coverage today is `windows/tests/Test-AuditPreview.ps1` only (316
lines: the audit preview, the forensics answer writer, the launcher check, the
`.pol` writer, with the machine's own functions shadowed). There is no CI at
all in this repository.

Risk is the cost of a miss in a round: **H** = lose a README-required item or
score penalty or make the image unusable; **M** = lose scored points; **L** =
cosmetic.

| Req | Existing test | Risk | New test |
|---|---|---|---|
| W-S1, W-S2 | none | H | `Safety.Tests.ps1` |
| W-S3 | none | H | `Safety.Tests.ps1` |
| W-S4 | none | H | `Safety.Tests.ps1` |
| W-S5 | none | H | `Safety.Tests.ps1` |
| W-S6 | none | H | `Safety.Tests.ps1` (+ real runner) |
| W-S7 | none (launcher check covers argument parsing only) | H | `Safety.Tests.ps1` |
| W-S8 | none | H | `Safety.Tests.ps1` |
| W-S9 | none | H | `Safety.Tests.ps1` |
| W-S10 | none | H | Proxmox round harness (DC) |
| W-S11 | partly (answer writer leaves example answers alone) | H | `Forensics.Tests.ps1` |
| W-I1, W-I2 | none | M | `Idempotence.Tests.ps1`, real runner |
| W-I3 | none | H | `Idempotence.Tests.ps1` |
| W-R1..R3 | none | H | `Adversarial.Tests.ps1`, real runner |
| W-R4 | none | M | `Adversarial.Tests.ps1`, real runner |
| W-R5 | none | H | real runner, Proxmox |
| W-R6 | none | H | CI parse job on 5.1 and 7 |
| W-R7, W-P1, W-P2 | none | M | `Parsers.Tests.ps1` |
| W-P3 | partly (answer writer, one synthetic file) | H | `Forensics.Tests.ps1` (real format, example block, CRLF, fuzz) |
| W-P4 | none | M | `Forensics.Tests.ps1` |
| W-P5 | none | M | `Parsers.Tests.ps1` |
| W-P6 | partly (one `.pol` edit) | M | `Parsers.Tests.ps1` |
| W-H1..H14 | none | M | `Content.Tests.ps1` (benchmark table) |
| W-H15, W-H16 | none | H | `Content.Tests.ps1`, Proxmox |
| W-H17 | none | M | `Content.Tests.ps1` |
| W-H18 | none | M | Proxmox |
| W-X1..X3 | none | H | `Safety.Tests.ps1` |

## 6. Real bugs found

Recorded in `tests/FINDINGS-windows.md` with the failing test, the evidence and the
reason it is skipped. The tests are not changed to match the code, and the
code is not changed in this branch.

## 7. How to run this plan

`tests/README-windows.md` has the commands: `./tests/Run-Pester.ps1` (mocked host, safe on any PC, about 10 s, Windows PowerShell 5.1 or 7); `tests/real/` only on a CI runner; mutation with `tests/mutation/Invoke-Mutation.ps1`. Requirement ids (W-S1, W-H3, ...) appear in test names and comments; `Assert-Known 'F-...'` marks a bug the tests found (see `FINDINGS-windows.md`). Scores and how to read them: `MUTATION-windows.md`.
