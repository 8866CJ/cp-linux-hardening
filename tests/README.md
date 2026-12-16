# Tests for the Linux and FreeBSD scripts

* `freebsd/tests/` (older) checks parsing helpers on sample text.
* `tests/` (this folder) checks what the README, CyberPatriot and the CIS benchmarks **need**. Start with
  [`TEST-PLAN.md`](TEST-PLAN.md): every requirement, its source, and which test covers it. [`FINDINGS.md`](FINDINGS.md) lists the
  real bugs found. [`MUTATION.md`](MUTATION.md) says how strong the tests are, as numbers.

## These tests change the machine. Run them in a container

`tests/bats/helpers.bash` refuses to run unless it sees `/.dockerenv`, `GITHUB_ACTIONS=true` or `CP_TEST_SANDBOX=1`.

```bash
docker run --rm -v "$PWD":/cp -w /cp debian:12 bash -c '
  apt-get update -qq && apt-get install -y -qq sudo adduser passwd python3 git ca-certificates procps psmisc iproute2 file findutils bats &&
  bats tests/bats && python3 tests/py/test_forensics_answer.py'
```

(Debian 12 packages bats 1.8; on Ubuntu 22.04 install bats-core 1.11 from GitHub, as the workflow does: its apt bats is too old for `BATS_TEST_TMPDIR`.)

| File | What it checks |
|---|---|
| `bats/users.bats` | `10-users.sh --apply` on a real container: unlisted user removed, listed users and admins kept, the current user untouched (home, hash, sudo), nothing before `FORENSICS_DONE`, refusal when the lists are empty or the config looks wrong, a second run changes nothing |
| `bats/config.bats` | world-writable and foreign-owned config, missing file, syntax error, CRLF, bad names: a clear message and nothing half-applied |
| `bats/audit.bats` | every module in `--audit` leaves files, accounts and packages exactly as they were |
| `bats/lib.bats` | `lib/common.sh`: names, protected services/packages/paths, `login.defs`, `sysctl.conf`, `sshd_config` (Match blocks, case, `=`), PAM structural check |
| `bats/editors.bats` | the FreeBSD editors on 200 random rc.conf / sysctl.conf / vsftpd-style files: one value, other lines kept, idempotent. Runs on Linux and on FreeBSD |
| `py/test_forensics_answer.py` | `forensics-answer.py` on question files in the real layout, expected values from `hashlib`/`base64` |
| `mutation/mutate.py` | the mutation tester |

## Known bugs

A test that fails because the code is wrong is skipped with `KNOWN F-...` and a reason. `CP_STRICT=1` turns it into a failure.

## CI

`.github/workflows/tests.yml`: static checks (`bash -n`, ShellCheck errors, no CRLF), the suite in `debian:12` and `ubuntu:22.04`
containers, the FreeBSD part in a FreeBSD 14 VM (`vmactions/freebsd-vm`), and on demand the mutation measurement
(Actions > tests > Run workflow > mutation).
