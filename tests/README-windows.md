# Tests for the Windows scripts

Two kinds of test live here, and they answer different questions.

* `windows/tests/Test-AuditPreview.ps1` (older) checks that the audit preview and the forensics writer do what their author meant.
* `tests/` (this folder) checks what the README, CyberPatriot and the CIS benchmarks **need**. Start with [`TEST-PLAN-windows.md`](TEST-PLAN-windows.md):
  every requirement, where it came from, and which test covers it. [`FINDINGS-windows.md`](FINDINGS-windows.md) lists the real bugs the tests found.
  [`MUTATION-windows.md`](MUTATION-windows.md) says how strong the tests are, as numbers.

## Run it (safe on your own PC)

```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser -SkipPublisherCheck   # once
./tests/Run-Pester.ps1                      # about 10 seconds; works in Windows PowerShell 5.1 and PowerShell 7
```

Nothing here changes the machine it runs on:

* the toolkit's functions are loaded by reading the file with the PowerShell parser (`Loader.ps1`); its top level, which elevates and starts a menu, never runs;
* `Common.ps1` replaces every state-changing cmdlet and tool (`net`, `sc.exe`, `Remove-LocalUser`, `Set-ItemProperty`, `Start-Process`, ...) with a function that throws, and lets the file cmdlets work only under the test's own temp folder. A test that reaches the real machine fails with `SAFETY: ...`;
* accounts, groups, services and programs are an in-memory model (`FakeHost.ps1`);
* `tests/real/` creates real accounts and runs **only** on a CI runner (needs `GITHUB_ACTIONS=true` and the marker file `C:\cp-test-sandbox`).

| File | Requirements (see the plan) |
|---|---|
| `Safety.Tests.ps1` | README contract for accounts: nobody listed is removed, disabled or demoted, the current user is untouched, nothing happens before `ForensicsDone`, a second run changes nothing |
| `Services.Tests.ps1` | every critical-service keyword and exact name keeps its service running; unwanted services are disabled |
| `Software.Tests.ps1` | required software is never uninstalled; prohibited tools go; business software is not mistaken for them; uninstall commands for NSIS, Inno, MSI, paths with spaces, brackets and unicode |
| `Files.Tests.ps1` | media and tool files go; KeepPaths, README shares, the scoring engine and the quarantine folder never |
| `Forensics.Tests.ps1` | the real question-file layout (instructions, example block, ruler): only the scored `ANSWER:` line is written, line endings and encodings kept, rerun is a no-op, hash and decode answers match RFC/NIST vectors |
| `Config.Tests.ps1` | config loader and its refusal rules, credential-line formats, `Registry.pol` |
| `Content.Tests.ps1` | the values written for password policy, lockout, UAC, SMB, LSA, WinRM, AutoPlay against CIS |
| `real/Real.Tests.ps1` | the account contract against real local accounts on a CI runner |

## Known bugs

A test that fails because the code is wrong is written with `Assert-Known 'F-...' 'why'`. It runs, is **skipped** with the
finding id while it fails, and **fails** the day the code is fixed ("no longer reproduces: remove Assert-Known").
`CP_STRICT=1 ./tests/Run-Pester.ps1` turns every known bug into a plain failure so you can see the list.

## Mutation score

`pwsh tests/mutation/Invoke-Mutation.ps1 -Tests new -Sample 60 -Seed 1` plants one defect at a time (negated `if`, flipped
operator, a removal call deleted, a pattern emptied) in a copy of the toolkit and counts the ones the tests miss. `-Tests old`
runs the older test instead; that one reads and writes machine state, so use it on a disposable machine (the CI `mutation`
job does). The same `-Seed` gives the same sample.

## CI

`.github/workflows/tests-windows.yml`: parse every script in Windows PowerShell 5.1 and 7, Pester on both, the real-account tests on a
Windows Server 2022 runner, and (on demand) the mutation measurement.
