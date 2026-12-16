# Mutation score: Windows toolkit (PowerShell)

How to rerun and read this: see `tests/README-windows.md`, sections "Rerun the mutation measurement" and "How to read a mutation score".

Method: `tests/mutation/Invoke-Mutation.ps1` plants one defect at a time in `CP-Run.ps1` (negated `if`, flipped operator or logic, flipped return, deleted call), runs the tests in Windows PowerShell 5.1 and counts a mutant as killed when a test fails (or hangs). Score = killed / all valid mutants. Same sample (120 of 473 candidate mutants), same seed (1) for both suites. The control run on unmutated code must pass.

## Result (CI, windows-2022, GitHub Actions run 49876076630)

| Suite | Killed | Survived | Score |
|---|---|---|---|
| New suite (`tests/pester`) | 79 (77 + 2 timeouts) | 41 | **65.8%** |
| Older test (`Test-AuditPreview.ps1`) | see below | | |

The older test's leg runs on one worker (it writes fixed paths and registry keys) and takes hours. Its number is the artifact `mutation-old` of that run (`mut-old.txt`); it is entered here when it finishes. The earlier 100%/100% figures from my first attempts were wrong: the 5.1 child shells inherited pwsh's module path and every mutant "failed" for that reason. The harness now sets `PSModulePath` per runspace and records why each mutant was killed (`Why` in the JSON); the kills above name real test failures (Registry.pol flags, prohibited files, UTF-16 answer files, Test-CpConfig refusals, ...).

## Per function, new suite

```
  $BadSoftware                       killed   2 /   2
  $MediaExt                          killed   1 /   1
  $SensitivePattern                  killed   1 /   1
  $ToolFilePattern                   killed   1 /   1
  CanDestroy                         killed   1 /   1
  Find-BadFiles                      killed   0 /   4
  Get-AutoAnswer                     killed   3 /  10
  Get-BadFileHits                    killed   5 /   8
  Get-BadPolEntries                  killed  16 /  17
  Get-ScoredStart                    killed   0 /   1
  Invoke-UserAudit                   killed  10 /  13
  Protect-Service                    killed   2 /   2
  Read-PolFile                       killed   4 /   4
  Remove-BadPolEntries               killed   1 /   3
  Remove-BadSoftware                 killed   0 /   1
  Resolve-QuestionPath               killed   3 /   3
  Select-Items                       killed   1 /   3
  Set-ForensicsAnswers               killed   8 /  12
  Set-PasswordPolicy                 killed   2 /   2
  Set-SecurityOptions                killed   1 /   3
  Set-Services                       killed   3 /   7
  Sync-Group                         killed   0 /   2
  Test-AutoDeleteFile                killed   2 /   2
  Test-CpConfig                      killed   4 /   4
  Test-KeptPath                      killed   1 /   1
  Test-Required                      killed   1 /   1
  Test-SharingNeeded                 killed   1 /   1
  Uninstall-App                      killed   5 /   8
  Use-CpConfig                       killed   0 /   2
```

## What the survivors say

- Functions no test kills anything in: `Find-BadFiles` (0/4), `Sync-Group` (0/2), `Use-CpConfig` (0/2), `Get-ScoredStart` (0/1), `Remove-BadSoftware` (0/1). These need either the real file system walk, real local groups or a real DC, so they belong to the Proxmox round harness (W-S10, W-H18 in `TEST-PLAN-windows.md`).
- Weak spots a fake host can still reach: `Get-AutoAnswer` (3/10), `Set-Services` (3/7), `Select-Items` (1/3), `Set-SecurityOptions` (1/3), `Remove-BadPolEntries` (1/3).
