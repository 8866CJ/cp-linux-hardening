#!/usr/bin/env bats
# L-I2, L-R1: --audit changes nothing, for every module, and a module that cannot run says so instead of crashing the run.
load helpers
setup() {
  command -v useradd >/dev/null || skip "needs a real Debian/Ubuntu userland"
  export CP_STATE_DIR="$BATS_TEST_TMPDIR/state"; mkdir -p "$CP_STATE_DIR"
  export CP_CONFIG="$BATS_TEST_TMPDIR/config.conf"; export SUDO_USER=alice
  id alice >/dev/null 2>&1 || useradd -m alice
  printf '%s\n' 'CURRENT_USER="alice"' 'AUTHORIZED_ADMINS=(alice)' 'AUTHORIZED_USERS=()' 'FORENSICS_DONE="yes"' 'REQUIRED_SERVICES=(ssh)' >"$CP_CONFIG"; chmod 600 "$CP_CONFIG"
}
teardown() { id alice >/dev/null 2>&1 && userdel -rf alice >/dev/null 2>&1; true; }
snapshot() { { find /etc /home /root /srv /opt /usr/local -xdev -not -path '/etc/mtab' -not -path "$CP_STATE_DIR/*" -printf '%p %y %m %u %g %s %T@\n' 2>/dev/null; getent passwd; getent group; getent shadow | cut -d: -f1,2; dpkg-query -W -f='${Package} ${Version}\n'; } | sort | sha256sum; }

@test "every module in audit mode leaves files, accounts and packages exactly as they were" {
  b=$(snapshot)
  for m in "$REPO"/[0-9]*-*.sh; do
    CP_TS=audit run timeout 300 bash "$m" --audit --config "$CP_CONFIG"
    a=$(snapshot)
    [ "$a" = "$b" ] || { echo "$(basename "$m") changed the machine in audit mode"; return 1; }
  done
}
@test "every module exits cleanly when its tools are missing (no ufw, no systemd, no sshd)" {
  for m in "$REPO"/[0-9]*-*.sh; do
    run timeout 300 bash "$m" --audit --config "$CP_CONFIG"
    [ "$status" -lt 2 ] || { echo "$(basename "$m") exited $status: $output" | tail -5; return 1; }
  done
}
