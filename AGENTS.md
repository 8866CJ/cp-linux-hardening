# AGENTS.md

Instructions for any AI coding agent (Grok, Codex, Cursor, Gemini, Claude or another) and for human
contributors. This file is the single place for repo rules. Other files (`CLAUDE.md`, `.claude/`, editor rule
files) only point here.

## What this repo is

`cp-linux-hardening` is a set of hardening scripts for CyberPatriot-style practice and competition prep. This branch
(`windows`) holds the **Windows 10/11 and Windows Server 2016+ PowerShell scripts in `windows/`** together with the
Linux bash scripts (Ubuntu 22.04/24.04, Linux Mint 21, Debian 12) as they were when this branch was last merged with
`main`. The newest Linux work and the FreeBSD scripts (`freebsd/`) are on `main` only until the merger decides how
`windows` and `main` are joined (an open decision).

The scripts read a per-image config (written from the image's README), audit the machine without changing it, and fix
it. The companion repo `bluefire` builds scored practice images and a pipeline that plays rounds with these scripts;
its scores are how the scripts are tested.

Both repos are PUBLIC. Remotes: `fork` = 8866CJ/cp-linux-hardening, `origin` = IRIT-able/cp-linux-hardening.

## Layout

| Path | What |
|---|---|
| `windows/CP-Run.ps1` | the automatic run driven by the config (`-Audit`, `-Verify`, `-ForensicsDone`, `-Config`) |
| `windows/CyberPatriot-Toolkit.ps1` | all functions, plus an interactive menu |
| `windows/CP-Extras.ps1` | extra findings (opt-in fixes named in the config's `Fix` list) |
| `windows/CP-Domain.ps1` | domain controller / Active Directory handling |
| `windows/Full-Audit.ps1` | read-only full audit with prioritised findings |
| `windows/Forensics-Report.ps1` | read-only report of evidence the Forensics Questions ask about |
| `windows/Hunt.ps1` | search helper |
| `windows/cp-config.example.psd1` | the config template (copy to `cp-config.psd1`; never commit that) |
| `windows/configs/` | three finished example configs: `server.psd1`, `server2022-cp19-r2.psd1`, `win11-cp19-r2.psd1` |
| `windows/CONFIG-FROM-README.md` | the procedure for turning a README plus forensics report into a config (person or any AI agent) |
| `windows/tests/Test-AuditPreview.ps1` | offline test of the audit-preview helpers (run it in Windows PowerShell 5.1) |
| `windows/README.md`, `windows/TODO.md` | usage and open work |
| root `10-users.sh` ... `120-updates.sh`, `run-all.sh`, `lib/`, `config.conf.example`, `configs/`, `README.md`, `catalog.md`, `coverage.md` | the Linux scripts and their docs |
| `docs/config-from-readme-linux.md` | the same for the Linux `config.conf` |
| `.claude/skills/*/SKILL.md` | short pointers for Claude Code users to the docs above; not needed by other agents |
| `CHANGELOG.md` | dated change log; update with every change |

## Build, test, run

There is nothing to build.

```powershell
# Windows script test: run it in Windows PowerShell 5.1 (the scripts' target). Under PowerShell 7 it fails at the
# RIPEMD-160 check, which PowerShell 7's Get-FileHash lacks. On Linux under `pwsh` it stalls.
# Run it in Windows PowerShell 5.1 on Windows. Creates and removes C:\cp-preview-test; needs no admin.
powershell -NoProfile -ExecutionPolicy Bypass -File windows/tests/Test-AuditPreview.ps1     # expect: ALL CHECKS PASSED
# Every script must parse (prints nothing when clean)
Get-ChildItem windows -Filter *.ps1 -Recurse | ForEach-Object { $e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$null, [ref]$e); if ($e) { "$($_.Name): $($e[0].Message)" } }
```

```bash
for f in *.sh lib/*.sh; do bash -n "$f" || echo "SYNTAX: $f"; done      # Linux scripts must parse
```

Run on a practice VM (snapshot first), elevated:

```powershell
powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -Audit                    # changes nothing
powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -ForensicsDone            # applies, using cp-config.psd1
powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -Verify                   # points missing: re-check
```

The real test is a round on a Bluefire practice image (bluefire repo, `lab/proxmox/RUNBOOK.md`): score, then fix what
was missed. A change is proven by a replay on a fresh image.

## Rules

Code
- **Windows PowerShell 5.1 only.** The guest runs 5.1: no PowerShell 7 syntax (`??`, `?.`, ternary, `-Parallel`,
  `ForEach-Object -AsJob`, `&&`). Parse-check every changed script.
- Keep each file's encoding (BOM or not) and line endings; check with `file` or a hex view before editing.
- Audit is read-only. Apply honours the config's opt-outs and keep-lists (`KeepPaths`, `CriticalServices`, ...).
- **Never remove the `C:\CyberPatriot` Microsoft Defender exclusion.** It protects the real scoring engine on
  competition images. Also never touch anything whose path or name contains `CyberPatriot`, `CCS` or `Bluefire`.
- A fix must work on a real competition image. Never match a practice scenario's names, seeds, file names or planted
  values; detect the class of problem (for example "a Run entry in the Default profile that starts a program outside
  Windows"). Every value in a config comes from the README or the forensics report.
- Forensics answers come only from evidence the report shows; a wrong guess on a question with a penalty costs points.
- Linux scripts follow the rules in the `main` AGENTS.md (audit default, forensics gate, idempotent, protected names).

Safety
- Delete only VMs and volumes you created; the practice pipeline uses the Proxmox pools `colby-pool` (Windows) and
  `colby-linux` (Linux and FreeBSD) and nothing outside them.
- Hosts that run rounds have no GitHub credentials: they commit locally and send patch files (with sha256). The
  coordinator applies them with `git am --keep-cr`, tests, pushes to the fork and opens PRs; the merger merges.

Do not commit
- Any config made for an image: `windows/configs/bf-*` (practice round configs), `cp-config.psd1`, `config.conf`; the
  three example configs already in `windows/configs/` are the only ones tracked.
- Forensics answers, round folders (`rounds/`, `lab/rounds`), coach keys (`coach-keys/`), `practice-vms.json`,
  `pve.json`, `results.ndjson`, logs, `*.pdf` answer keys, `*.tar.gz`, `__pycache__/`, tokens, ISOs, installers.
- Passwords, IP addresses, host names, token ids or competition data in any file, doc, commit message or PR text.
- A co-author trailer, "Generated with" footer or any other AI-tool attribution.

## Commit and PR conventions

- One logical change per commit, message in plain words: what changed and what it fixes on a real image. No trailers,
  no footer.
- Every change adds one line to `CHANGELOG.md` under today's date (see "How to add an entry" there; name the script
  touched: CP-Run, CP-Extras, Full-Audit, Forensics-Report, Hunt). Update `windows/README.md` and
  `windows/cp-config.example.psd1` when behaviour or config keys change.
- Branches `feat/...`, `fix/...`, `docs/...` off `origin/windows`. Push to `fork` and open the PR into
  `IRIT-able/cp-linux-hardening` base `windows` (Linux or FreeBSD work: base `main`).

## Where to look next

[windows/README.md](windows/README.md) · [windows/CONFIG-FROM-README.md](windows/CONFIG-FROM-README.md) ·
[windows/TODO.md](windows/TODO.md) · [CHANGELOG.md](CHANGELOG.md) · [README.md](README.md) (Linux).
The practice pipeline, blind-test protocol and hand-off are in the bluefire repo: `lab/proxmox/RUNBOOK.md` and
`docs/HANDOFF-TO-NEW-AGENT.md`.
