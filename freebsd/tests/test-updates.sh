#!/usr/bin/env bash
# freebsd/tests/test-updates.sh - offline tests of freebsd/lib/updates.sh (pkg upgrade/audit output, mbox reader).
# Usage: bash freebsd/tests/test-updates.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE_DIR=$(mktemp -d); export CP_STATE_DIR
trap 'rm -rf "$CP_STATE_DIR"' EXIT
. "$HERE/../lib/common.sh"
. "$HERE/../lib/updates.sh"
T=$CP_STATE_DIR
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }

plan='Updating FreeBSD repository catalogue...
FreeBSD repository is up to date.
Checking for upgrades (3 candidates): 100%
The following 4 package(s) will be affected (of 0 checked):

Installed packages to be REMOVED:
	py311-old: 1.0

New packages to be INSTALLED:
	libfoo: 2.0

Installed packages to be UPGRADED:
	curl: 8.10.0 -> 8.11.0
	sudo: 1.9.15p5 -> 1.9.16

Number of packages to be removed: 1
The operation will free 1 MiB.'
eq "plan parse" $'REMOVED\tpy311-old\nINSTALLED\tlibfoo\nUPGRADED\tcurl\nUPGRADED\tsudo' "$(pkg_plan_parse <<<"$plan")"
eq "plan old format" $'UPGRADED\tcurl' "$(printf 'Installed packages to be UPGRADED:\n\tcurl-8.10.0 -> 8.11.0\n\nok\n' | pkg_plan_parse)"
eq "plan empty" "" "$(printf 'Your packages are up to date.\n' | pkg_plan_parse)"

aud='vulnxml file up-to-date
curl-8.10.0 is vulnerable:
  curl -- some bug
  CVE: CVE-2024-0001
sudo-1.9.15p5 is vulnerable:
  sudo -- other
2 problem(s) in 2 installed package(s) found.'
eq "audit parse" $'curl-8.10.0\nsudo-1.9.15p5' "$(pkg_audit_parse <<<"$aud")"

cat >"$T/mbox" <<'EOF'
From root@bsd Mon Dec 14 03:01:00 2026
Subject: bsd daily run output

daily one
From root@bsd Mon Dec 14 03:02:00 2026
Subject: bsd daily security run output
X-Other: y

old security
From root@bsd Tue Dec 15 03:02:00 2026
Subject: bsd daily security run output

Checking setuid files and devices:
new security
From root@bsd Tue Dec 15 03:03:00 2026
Subject: bsd daily run output

daily two
EOF
eq "mbox last security" $'Checking setuid files and devices:\nnew security' "$(mbox_last_message "$T/mbox" 'security run output')"
eq "mbox last daily" "daily two" "$(mbox_last_message "$T/mbox" 'daily run output$')"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
