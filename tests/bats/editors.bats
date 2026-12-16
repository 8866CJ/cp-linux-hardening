#!/usr/bin/env bats
# L-P2, L-R2, L-I1, L-R5: the config-file editors of the FreeBSD library, against random but valid files.
# Properties that must hold for ANY rc.conf / sysctl.conf / key-value file, whatever the editor's code does:
#   1. after the edit the effective value is the one asked for, set exactly once;
#   2. every line that is not about the key is kept, in order (no unrelated setting is lost or reordered);
#   3. editing twice gives the same file as editing once;
#   4. keys that merely start or end with the same letters are left alone.
# Runs on Linux and FreeBSD: the editors are awk and sh.
load helpers
setup() {
  export CP_STATE_DIR="$BATS_TEST_TMPDIR/state"; mkdir -p "$CP_STATE_DIR"
  export CP_CONFIG="$BATS_TEST_TMPDIR/none.conf"
  # shellcheck disable=SC1091
  . "$REPO/freebsd/lib/common.sh"; . "$REPO/freebsd/lib/persist.sh"; . "$REPO/freebsd/lib/pam.sh"
  set +u
  T="$BATS_TEST_TMPDIR"
}

rand() { RANDOM=$1; }
pick() { local a=("$@"); printf '%s' "${a[RANDOM % ${#a[@]}]}"; }

# gen_sh KEY SEED FILE : an rc.conf-style file with the key in random forms and noise around it
gen_sh() {
  local k=$1; RANDOM=$2; : >"$3"
  local i n=$((RANDOM % 14 + 3))
  for ((i = 0; i < n; i++)); do
    case $((RANDOM % 14)) in
      0) echo "# $k=\"commented\"" ;;
      1) echo "" ;;
      2) echo "   # indented comment" ;;
      3) echo "$k=\"old$i\"" ;;
      4) echo "$k='old$i'" ;;
      5) echo "$k=old$i" ;;
      6) echo "$k=\"old$i\"	# trailing comment" ;;
      7) echo "  $k=\"indented$i\"" ;;
      8) echo "other_$i=\"x y z\"" ;;
      9) echo "${k}_extra=\"keep$i\"" ;;
      10) echo "x${k}=\"keep$i\"" ;;
      11) echo "${k:0:3}board=\"keep$i\"" ;;
      12) echo "path=\"/usr/local/bin:/bin\"" ;;
      13) echo "dumpdev=\"AUTO\"" ;;
    esac >>"$3"
  done
}
without_key() { awk -v k="$2" '{ t=$0; sub(/^[ \t]+/,"",t) } !(t !~ /^#/ && index(t, k "=") == 1)' "$1"; }
active_count() { awk -v k="$2" '{ t=$0; sub(/^[ \t]+/,"",t) } t !~ /^#/ && index(t, k "=") == 1 { n++ } END { print n+0 }' "$1"; }

@test "sh_set_stream: effective value, one assignment, other lines kept in order, idempotent (200 random files)" {
  for seed in $(seq 1 200); do
    key=$(pick sendmail_enable syslogd_flags clear_tmp_enable sshd_enable)
    gen_sh "$key" "$seed" "$T/in"
    val=$(pick YES NO NONE "-ss" "-s -a" "a b c")
    sh_set_stream "$T/in" "$key" "$val" >"$T/out"
    eq "seed $seed get" "$val" "$(sh_get "$T/out" "$key")"
    eq "seed $seed count" 1 "$(active_count "$T/out" "$key")"
    eq "seed $seed others" "$(without_key "$T/in" "$key")" "$(without_key "$T/out" "$key")"
    sh_set_stream "$T/out" "$key" "$val" >"$T/out2"
    cmp -s "$T/out" "$T/out2" || { echo "seed $seed: second edit changed the file"; diff "$T/out" "$T/out2"; return 1; }
  done
}
@test "sh_set_stream keeps a final line that has no newline, and CRLF files keep their other lines" {
  printf 'a="1"\nsendmail_enable="YES"' >"$T/in"
  sh_set_stream "$T/in" sendmail_enable NONE >"$T/out"
  eq "no-newline" 'sendmail_enable="NONE"' "$(tail -1 "$T/out")"
  printf 'a="1"\r\nb="2"\r\n' >"$T/in"
  sh_set_stream "$T/in" c 3 >"$T/out"
  grep -q '^a="1"' "$T/out"; grep -q '^b="2"' "$T/out"
  eq "set" 3 "$(sh_get "$T/out" c)"
}
@test "sh_get reads the last active assignment and strips quotes and trailing comments" {
  printf '# k="no"\nk="a"\nk='"'"'b'"'"'\nk=c # why\n' >"$T/in"
  eq "last" c "$(sh_get "$T/in" k)"
  printf 'k="has # hash inside"\n' >"$T/in"; eq "hash in quotes" "has # hash inside" "$(sh_get "$T/in" k)"
  printf 'k=\n' >"$T/in"; eq "empty" "" "$(sh_get "$T/in" k)"
  refute sh_get "$T/in" nothing
  refute sh_get "$T/does-not-exist" k
}
@test "sh_unset comments out every active assignment of the key and nothing else" {
  printf 'a="1"\nk="x"\n  k="y"\n# k="z"\nkk="keep"\n' >"$T/in"; cp "$T/in" "$T/w"
  sh_unset "$T/w" k
  eq "active" 0 "$(active_count "$T/w" k)"
  eq "others" 'a="1"
kk="keep"' "$(grep -E '^(a|kk)=' "$T/w")"
  eq "lines" 5 "$(wc -l <"$T/w" | tr -d ' ')"
}

gen_kv() { # KEY SEED FILE : sysctl.conf style
  local k=$1; RANDOM=$2; : >"$3"
  local i n=$((RANDOM % 12 + 3))
  for ((i = 0; i < n; i++)); do
    case $((RANDOM % 11)) in
      0) echo "# $k=9" ;;
      1) echo "" ;;
      2) echo "$k=old$i" ;;
      3) echo "$k = old$i" ;;
      4) echo "$k=old$i # planted" ;;
      5) echo "  $k	=	old$i" ;;
      6) echo "other.setting$i=$i" ;;
      7) echo "${k}2=keep$i" ;;
      8) echo "2${k}=keep$i" ;;
      9) echo "# comment, not a setting" ;;
      10) echo "vfs.zfs.arc_max=1073741824" ;;
    esac >>"$3"
  done
}
@test "kv_eq_set_stream: value, single line, other lines kept in order, idempotent (200 random files)" {
  for seed in $(seq 1 200); do
    key=$(pick security.bsd.see_other_uids kern.randompid net.inet.tcp.blackhole)
    gen_kv "$key" "$seed" "$T/in"
    val=$(pick 0 1 2 3)
    kv_eq_set_stream "$T/in" "$key" "$val" >"$T/out"
    eq "seed $seed get" "$val" "$(kv_eq_get "$T/out" "$key")"
    n=$(awk -F= -v k="$key" '/^[ \t]*#/ {next} {x=$1; gsub(/[ \t]/,"",x)} x==k {n++} END{print n+0}' "$T/out")
    eq "seed $seed count" 1 "$n"
    eq "seed $seed others" "$(awk -F= -v k="$key" '/^[ \t]*#/ {print; next} {x=$1; gsub(/[ \t]/,"",x)} x!=k' "$T/in")" "$(awk -F= -v k="$key" '/^[ \t]*#/ {print; next} {x=$1; gsub(/[ \t]/,"",x)} x!=k' "$T/out")"
    kv_eq_set_stream "$T/out" "$key" "$val" >"$T/out2"
    cmp -s "$T/out" "$T/out2" || { echo "seed $seed: second edit changed the file"; return 1; }
  done
}
@test "kv_eq_set_stream does not mistake a key that ends with the same dotted name" {
  printf 'x.kern.randompid=5\nkern.randompid=0\nkern.randompid.extra=7\n' >"$T/in"
  kv_eq_set_stream "$T/in" kern.randompid 1 >"$T/out"
  grep -qx 'x.kern.randompid=5' "$T/out"; grep -qx 'kern.randompid.extra=7' "$T/out"; grep -qx 'kern.randompid=1' "$T/out"
}

gen_flat() { # KEY SEED FILE : vsftpd.conf / php.ini style, key case varies
  local k=$1; RANDOM=$2; : >"$3"
  local i n=$((RANDOM % 12 + 3)) K=${1^^}
  for ((i = 0; i < n; i++)); do
    case $((RANDOM % 10)) in
      0) echo "#$k=old" ;;
      1) echo ";$k = old" ;;
      2) echo "$k=old$i" ;;
      3) echo "$k = old$i" ;;
      4) echo "$k old$i" ;;
      5) echo "$K old$i" ;;
      6) echo "other$i=$i" ;;
      7) echo "${k}_x=keep$i" ;;
      8) echo "" ;;
      9) echo "[section$i]" ;;
    esac >>"$3"
  done
}
@test "flat_set_stream: effective value, other lines kept, idempotent (150 random files)" {
  for seed in $(seq 1 150); do
    key=$(pick local_enable anonymous_enable expose_php)
    gen_flat "$key" "$seed" "$T/in"
    flat_set_stream "$T/in" "$key" "$key=NO" >"$T/out"
    eq "seed $seed get" NO "$(flat_get "$T/out" "$key")"
    eq "seed $seed lookalike" "$(grep -c "^${key}_x=" "$T/in")" "$(grep -c "^${key}_x=" "$T/out")"
    flat_set_stream "$T/out" "$key" "$key=NO" >"$T/out2"
    cmp -s "$T/out" "$T/out2" || { echo "seed $seed: second edit changed the file"; return 1; }
  done
}

@test "passwdqc_stream replaces, uncomments or inserts exactly one pam_passwdqc line, and is idempotent" {
  want=$(passwdqc_line 14 yes)
  for body in $'password\trequisite\tpam_passwdqc.so\tmin=old\npassword\trequired\tpam_unix.so\n' \
              $'#password\trequisite\tpam_passwdqc.so\tmin=old\npassword\trequired\tpam_unix.so\n' \
              $'password\trequired\tpam_unix.so\n' \
              $'auth\trequired\tpam_unix.so\n' \
              $'password\trequisite\tpam_passwdqc.so\ta\npassword\trequisite\tpam_passwdqc.so\tb\npassword\trequired\tpam_unix.so\n'; do
    printf '%s' "$body" >"$T/in"
    passwdqc_stream "$T/in" "$want" >"$T/out"
    eq "count" 1 "$(grep -c '^[ 	]*password[ 	].*pam_passwdqc\.so' "$T/out")"
    eq "line" "$want" "$(grep '^[ 	]*password[ 	].*pam_passwdqc\.so' "$T/out")"
    grep -q 'pam_unix.so' "$T/out" || [[ $body != *pam_unix* ]]
    passwdqc_stream "$T/out" "$want" >"$T/out2"; cmp -s "$T/out" "$T/out2"
  done
}
@test "passwdqc_line asks for the length it was given in the field that matters for the class setting" {
  eq "four classes" "password	requisite	pam_passwdqc.so	min=disabled,disabled,disabled,14,14 similar=deny retry=3 enforce=everyone" "$(passwdqc_line 14 yes)"
  [[ $(passwdqc_line 14 no) == *"min=disabled,14,14,14,14"* ]]
}
