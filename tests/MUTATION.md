# Mutation scores (bash)

Tool: `tests/mutation/mutate.py` (standard library only). It plants one defect at a time in a copy of the scripts (negate an `if`, flip
`== != -eq -ne -gt -lt -z -n && ||`, `return 0`/`1`, delete a `fix`/`userdel`/`rm`/`sed -i`/... line, empty an array), runs the tests, and counts
the defects the tests missed. Same seed 1 and the same sample for before and after. Runs on CI (Debian 12 container): workflow `tests`, "Run workflow", tick `mutation`.
How to rerun by hand and how to read a score: `tests/README.md`.

| Scripts | Sample | Before: tests that existed (`freebsd/tests/*`) | After: plus the new bats tests | Change |
|---|---|---|---|---|
| FreeBSD library (`freebsd/lib/common.sh`, `pam.sh`, `persist.sh`) | 120 (115 valid) | 28.7 % (33 killed, 82 survived) | 28.7 % (33 / 82) | 0 |
| Linux library and user module (`lib/common.sh`, `10-users.sh`) | 100 (98 valid) | 0.0 % (0 / 98) | 27.6 % (27 / 71) | +27.6 |

## What this says

* **Linux scripts had no tests at all**, so before is zero by construction. The new tests kill 27 of 98 sampled defects; 71 still go unnoticed. The user module (`10-users.sh`) is at 12 of 50: its forensics gate, deletion and demotion paths are tested, its hidden-account, UID-0, sudoers and shell-fixing sections are not. Only `10-users.sh`, `lib/common.sh` and the config loader are tested; modules 20-120 have only the "audit changes nothing" test.
* **FreeBSD: the new tests added nothing measurable.** The older tests already killed every sampled defect in the text editors (`sh_set`, `kv_eq_set`, ...); what survives (82 of 115) is in the code the new editor tests do not reach: package and service helpers, listeners, `detect_os`, `pkg_safe`, `doas_check`. Those need a FreeBSD VM with real `pkg`, `service` and `sockstat`; the CI FreeBSD job runs only the editors and the older tests.
* Sampled numbers (100-120 mutants): read them as plus or minus 8 points.
* The new suite's mutation run uses only the bats files for the mutated area (`--bats`), and runs Linux mutants one at a time because those tests create and delete real users.

Raw results (each mutant with file, line, change and result): the `mutation-old` / `mutation-new` artifacts of the workflow run.
