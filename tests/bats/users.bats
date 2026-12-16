#!/usr/bin/env bats
# L-S1..S3, S7, S8, I1, I2, L-R2: 10-users.sh on a real Debian/Ubuntu container, checked with getent/id/gpasswd,
# not with the script's own helpers. The README contract: never delete or demote a listed user or admin, never touch
# the current user, never act when the config looks wrong or forensics are not done, change nothing on a second run.
load helpers

setup() {
  command -v useradd >/dev/null || skip "needs a real Debian/Ubuntu userland"
  getent group sudo >/dev/null || groupadd sudo
  for u in alice bob carol dave mallory; do id "$u" >/dev/null 2>&1 || useradd -m -s /bin/bash "$u"; done
  usermod -aG sudo alice; usermod -aG sudo bob; usermod -aG sudo carol   # carol is NOT an administrator in the README
  export CP_STATE_DIR="$BATS_TEST_TMPDIR/state"; mkdir -p "$CP_STATE_DIR"
  export CP_CONFIG="$BATS_TEST_TMPDIR/config.conf"
  export SUDO_USER=alice
  write_config alice 'AUTHORIZED_ADMINS=(alice bob)' 'AUTHORIZED_USERS=(carol dave)' 'FORENSICS_DONE="yes"'
}
teardown() { for u in alice bob carol dave mallory ghost erin; do id "$u" >/dev/null 2>&1 && userdel -rf "$u" >/dev/null 2>&1; done; true; }

write_config() { # current-user lines...
  local cur=$1; shift
  { printf 'CURRENT_USER="%s"\n' "$cur"; printf '%s\n' "$@"; } >"$CP_CONFIG"; chmod 600 "$CP_CONFIG"
}
run_users() { run "$REPO/10-users.sh" "$@" --config "$CP_CONFIG"; }
state() { { getent passwd; getent group; getent shadow | cut -d: -f1,2; } | sort | sha256sum; }
exists() { id "$1" >/dev/null 2>&1; }
in_sudo() { id -nG "$1" | tr ' ' '\n' | grep -qx sudo; }

@test "apply removes the account the README does not list and keeps every listed one" {
  run_users --apply
  refute exists mallory
  for u in alice bob carol dave; do assert exists "$u"; done
}
@test "apply keeps administrators in sudo and takes a non-administrator out of it" {
  run_users --apply
  assert in_sudo alice; assert in_sudo bob; refute in_sudo carol; refute in_sudo dave
}
@test "the current user keeps the account, the home and the password hash" {
  before=$(getent shadow alice | cut -d: -f2)
  run_users --apply
  assert exists alice; assert in_sudo alice; [ -d /home/alice ]
  eq "hash" "$before" "$(getent shadow alice | cut -d: -f2)"
}
@test "nothing is removed until FORENSICS_DONE is yes" {
  write_config alice 'AUTHORIZED_ADMINS=(alice bob)' 'AUTHORIZED_USERS=(carol dave)' 'FORENSICS_DONE="no"'
  run_users --apply
  assert exists mallory
}
@test "audit changes nothing and says what it would change" {
  b=$(state)
  run_users --audit
  eq "state" "$b" "$(state)"
  [[ $output == *"mallory"* ]]
  [ ! -d "$CP_STATE_DIR/cp-backup" ] || [ -z "$(ls -A "$CP_STATE_DIR/cp-backup")" ]
}
@test "empty user lists: no account is touched" {
  write_config alice 'AUTHORIZED_ADMINS=()' 'AUTHORIZED_USERS=()' 'FORENSICS_DONE="yes"'
  b=$(state); run_users --apply; eq "state" "$b" "$(state)"
}
@test "the current user is not an authorized administrator: the config is wrong, nothing is touched (L-S7)" {
  write_config alice 'AUTHORIZED_ADMINS=(bob)' 'AUTHORIZED_USERS=(carol dave)' 'FORENSICS_DONE="yes"'
  b=$(state); run_users --apply; eq "state" "$b" "$(state)"
}
@test "a config that would delete as many accounts as it keeps deletes nothing (L-S7)" {
  for u in erin ghost; do useradd -m "$u"; done
  write_config alice 'AUTHORIZED_ADMINS=(alice)' 'AUTHORIZED_USERS=()' 'FORENSICS_DONE="yes"'
  # alice is the only listed account; bob, carol, dave, mallory, erin, ghost would all go
  run_users --apply
  for u in bob carol dave mallory erin ghost; do assert exists "$u"; done
}
@test "a second apply changes nothing (L-I1)" {
  run_users --apply
  b=$(state); run_users --apply
  eq "state" "$b" "$(state)"
  [[ $output == *"changed=0"* ]]
}
@test "a second UID 0 account that is not in the README is removed, root stays" {
  useradd -o -u 0 -g 0 -M -s /bin/bash erin
  run_users --apply
  refute exists erin
  eq "root" 0 "$(id -u root)"
}
@test "a listed user with a dot, dash or digit in the name survives" {
  useradd -m user.name-1; usermod -aG sudo user.name-1
  write_config alice 'AUTHORIZED_ADMINS=(alice bob user.name-1)' 'AUTHORIZED_USERS=(carol dave)' 'FORENSICS_DONE="yes"'
  run_users --apply
  assert exists user.name-1
  userdel -rf user.name-1
}
@test "an account listed in the README but absent is reported, not invented" {
  write_config alice 'AUTHORIZED_ADMINS=(alice bob)' 'AUTHORIZED_USERS=(carol dave ghost)' 'FORENSICS_DONE="yes"'
  run_users --apply
  refute exists ghost
  [[ $output == *"ghost"* ]]
}
