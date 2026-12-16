#!/usr/bin/env bats
# L-P1..P3, L-P7, L-R2: the text editors and name checks in lib/common.sh, against what the file formats allow
# (sshd_config(5), login.defs(5), sysctl.conf(5), pam.conf(5)) - not against what the helpers happen to print.
load helpers
setup() { use_lib; T="$BATS_TEST_TMPDIR"; }

@test "valid_name accepts real login names" {
  for n in alice bob_1 a.b a-b _svc 'host$'; do assert valid_name "$n"; done
}
@test "valid_name refuses anything a shell or sed would treat as syntax" {
  for n in '' 'Al ice' 'a;b' '$(id)' '`id`' '-rf' 'a/b' "a'b" 'a"b' '(you)' 'a|b' 'a&b' 'a*'; do refute valid_name "$n"; done
}
@test "in_list is exact: no prefix, no substring, no glob" {
  assert in_list bob alice bob carol
  refute in_list bo alice bob carol
  refute in_list '*' alice bob
  refute in_list '' alice bob
  refute in_list x
}
@test "in_list treats a name with spaces and glob characters as one item" {
  assert in_list 'a b' 'a b' 'c'
  refute in_list 'a' 'a b'
  assert in_list '[x]' '[x]'
}

# ---------- scoring engine protection ----------
@test "is_protected_path covers the scoring engine and Bluefire, in any case" {
  for p in /opt/CyberPatriot/x /home/u/Desktop/CCSClient/y '/usr/share/Scoring Report/a' /opt/bluefire/engine /var/lib/UniqueID/z /srv/ccs-client; do assert is_protected_path "$p"; done
  for p in /home/u/Music/a.mp3 /etc/passwd /srv/www/index.html; do refute is_protected_path "$p"; done
}
@test "required services are protected under every name README authors use" {
  REQUIRED_SERVICES=(sshd apache2 samba mysql)
  for s in ssh sshd.service openssh-server apache httpd apache2 smb smbd mariadb mysqld mysql; do assert is_protected_service "$s"; done
  for s in vsftpd nginx telnet cups; do refute is_protected_service "$s"; done
}
@test "the scoring-engine services are protected without being listed" {
  REQUIRED_SERVICES=()
  for s in CCSClient cyberpatriot-engine scoring bluefire-engine.service; do assert is_protected_service "$s"; done
}
@test "required and install packages are protected, with arch suffix and glob" {
  REQUIRED_PACKAGES=(firefox 'libreoffice*'); INSTALL_PACKAGES=(x2goserver); REQUIRED_SERVICES=()
  assert is_protected_pkg firefox; assert is_protected_pkg 'firefox:amd64'; assert is_protected_pkg libreoffice-writer; assert is_protected_pkg x2goserver
  assert is_protected_pkg sudo; assert is_protected_pkg ccs-client
  refute is_protected_pkg nmap; refute is_protected_pkg aisleriot
}
@test "a package that provides a required service is protected" {
  REQUIRED_PACKAGES=(); INSTALL_PACKAGES=(); REQUIRED_SERVICES=(ssh apache2 mysql)
  for p in openssh-server apache2 apache2-bin mysql-server-8.0 mariadb-server; do assert is_protected_pkg "$p"; done
}

# ---------- login.defs (key value, whitespace separated) ----------
@test "kv_space_set replaces the active line, keeps everything else, and does not duplicate" {
  printf '# comment PASS_MAX_DAYS 1\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\n' >"$T/login.defs"
  kv_space_set "$T/login.defs" PASS_MAX_DAYS 90
  eq "get" 90 "$(kv_space_get "$T/login.defs" PASS_MAX_DAYS)"
  eq "one line" 1 "$(grep -c '^PASS_MAX_DAYS' "$T/login.defs")"
  eq "others" "PASS_MIN_DAYS	0
PASS_WARN_AGE	7" "$(grep -E '^PASS_(MIN|WARN)' "$T/login.defs")"
  eq "comment kept" "# comment PASS_MAX_DAYS 1" "$(sed -n 1p "$T/login.defs")"
}
@test "kv_space_set twice is the same as once" {
  printf 'UMASK 022\nPASS_MAX_DAYS 99999\n' >"$T/a"; cp "$T/a" "$T/b"
  kv_space_set "$T/a" PASS_MAX_DAYS 90; kv_space_set "$T/b" PASS_MAX_DAYS 90; kv_space_set "$T/b" PASS_MAX_DAYS 90
  cmp "$T/a" "$T/b"
}
@test "kv_space_set uncomments the commented default and appends when absent" {
  printf '#PASS_MIN_DAYS 0\n' >"$T/a"; kv_space_set "$T/a" PASS_MIN_DAYS 2
  eq "uncomment" 2 "$(kv_space_get "$T/a" PASS_MIN_DAYS)"
  printf 'UMASK 022\n' >"$T/b"; kv_space_set "$T/b" PASS_MAX_DAYS 90
  eq "append" 90 "$(kv_space_get "$T/b" PASS_MAX_DAYS)"
}
@test "kv_space_set does not touch a longer key that starts with the same letters" {
  printf 'PASS_MAX_DAYS_EXTRA 5\nPASS_MAX_DAYS 99999\n' >"$T/a"
  kv_space_set "$T/a" PASS_MAX_DAYS 90
  eq "extra untouched" "PASS_MAX_DAYS_EXTRA 5" "$(sed -n 1p "$T/a")"
}

# ---------- sysctl.conf (key = value) ----------
@test "kv_eq_set sets exactly one active line and keeps the dots in keys literal" {
  printf 'net.ipv4.tcp_syncookies = 0\nnetXipv4.tcp_syncookies=7\n# net.ipv4.tcp_syncookies=5\n' >"$T/s"
  kv_eq_set "$T/s" net.ipv4.tcp_syncookies 1
  eq "value" 1 "$(kv_eq_get "$T/s" net.ipv4.tcp_syncookies)"
  eq "lookalike" "netXipv4.tcp_syncookies=7" "$(sed -n 2p "$T/s")"
  eq "comment" "# net.ipv4.tcp_syncookies=5" "$(sed -n 3p "$T/s")"
}
@test "kv_eq_set is idempotent" {
  printf 'kernel.randomize_va_space = 0\n' >"$T/a"; cp "$T/a" "$T/b"
  kv_eq_set "$T/a" kernel.randomize_va_space 2; kv_eq_set "$T/b" kernel.randomize_va_space 2; kv_eq_set "$T/b" kernel.randomize_va_space 2
  cmp "$T/a" "$T/b"
}

# ---------- sshd_config: the value sshd uses is the FIRST one outside a Match block ----------
sshd_effective() { # file key -> what sshd -T would use for a connection that matches no Match block
  awk -v k="$2" 'BEGIN{k=tolower(k)} { t=$0; sub(/^[ \t]+/,"",t); if (t ~ /^#/ || t=="") next; n=split(t,a,/[ \t=]+/); if (tolower(a[1])=="match") exit; if (tolower(a[1])==k && !f) { f=1; v=a[2] } } END{print v}' "$1"
}
@test "ssh_set_in sets the value sshd will use, whatever the file looks like" {
  cases=(
    $'PermitRootLogin yes\nUsePAM yes\n'
    $'#PermitRootLogin prohibit-password\nUsePAM yes\n'
    $'UsePAM yes\nMatch User bob\n  PermitRootLogin yes\n'
    $'permitrootlogin   yes\n'
    $'PermitRootLogin=yes\n'
    $'PermitRootLogin yes\nPermitRootLogin without-password\n'
    $'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n'
    $''
    $'PermitRootLogin yes'
  )
  for c in "${cases[@]}"; do
    printf '%s' "$c" >"$T/in"
    ssh_set_in "$T/in" PermitRootLogin no >"$T/out"
    eq "effective for: $c" no "$(sshd_effective "$T/out" PermitRootLogin)"
    ssh_set_in "$T/out" PermitRootLogin no >"$T/out2"
    cmp "$T/out" "$T/out2"
  done
}
@test "ssh_set_in leaves a setting inside a Match block alone" {
  printf 'UsePAM yes\nMatch User bob\n  PermitRootLogin yes\n' >"$T/in"
  ssh_set_in "$T/in" PermitRootLogin no >"$T/out"
  eq "match block kept" "  PermitRootLogin yes" "$(tail -1 "$T/out")"
}
@test "ssh_set_in keeps every unrelated line" {
  printf 'Port 22\nUsePAM yes\nPermitRootLogin yes\nX11Forwarding yes\n' >"$T/in"
  ssh_set_in "$T/in" PermitRootLogin no >"$T/out"
  eq "unrelated" "Port 22
UsePAM yes
X11Forwarding yes" "$(grep -v PermitRootLogin "$T/out")"
}

# ---------- PAM ----------
stock_common_auth() {
  cat <<'PAM'
# here are the per-package modules (the "Primary" block)
auth	[success=1 default=ignore]	pam_unix.so nullok
# here's the fallback if no module succeeds
auth	requisite			pam_deny.so
auth	required			pam_permit.so
auth	optional			pam_cap.so
PAM
}
@test "pam_sane accepts the stock Debian and Ubuntu common-auth" { stock_common_auth >"$T/p"; assert pam_sane "$T/p"; }
@test "pam_sane accepts a stock common-password with an @include and a - module" {
  printf '@include common-account\npassword\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt\n-password\toptional\tpam_gnome_keyring.so\n' >"$T/p"
  assert pam_sane "$T/p"
}
@test "pam_sane accepts tabs, comments and blank lines in any mix" {
  printf '\n  # x\n\tauth\trequired\tpam_unix.so\n\n' >"$T/p"; assert pam_sane "$T/p"
}
@test "pam_sane refuses an empty file, a truncated line and a file without pam_unix" {
  : >"$T/p"; refute pam_sane "$T/p"
  printf 'auth required\n' >"$T/p"; refute pam_sane "$T/p"
  printf 'auth required pam_deny.so\n' >"$T/p"; refute pam_sane "$T/p"
  printf 'garbage line here pam_unix.so\n' >"$T/p"; refute pam_sane "$T/p"
}
@test "pam_opt_min reports the weakest line and 0 when a line lacks the option" {
  printf 'password requisite pam_pwquality.so retry=3 minlen=12\npassword required pam_pwquality.so minlen=8\n' >"$T/p"
  eq "min" 8 "$(pam_opt_min "$T/p" 'pam_pwquality\.so' minlen)"
  printf 'password requisite pam_pwquality.so retry=3\n' >"$T/p"
  eq "missing" 0 "$(pam_opt_min "$T/p" 'pam_pwquality\.so' minlen)"
  printf '# password requisite pam_pwquality.so minlen=1\n' >"$T/p"
  eq "comment only" "" "$(pam_opt_min "$T/p" 'pam_pwquality\.so' minlen)"
}
@test "pam_opt_script sets the option once on the module line, and twice is the same as once" {
  printf 'password requisite pam_pwquality.so retry=3 minlen=6\n' >"$T/p"
  sed -E "$(pam_opt_script 'pam_pwquality\.so' minlen 14)" "$T/p" >"$T/q"
  eq "set" "password requisite pam_pwquality.so retry=3 minlen=14" "$(cat "$T/q")"
  sed -E "$(pam_opt_script 'pam_pwquality\.so' minlen 14)" "$T/q" >"$T/r"; cmp "$T/q" "$T/r"
}
