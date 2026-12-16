#!/usr/bin/env bash
# freebsd/lib/pam.sh - pure helpers for /etc/pam.d and login.conf edits (no side effects when sourced).
# Used by freebsd/20-passwords-pam.sh and tested offline by freebsd/tests/test-pam.sh.

# passwdqc_line minlen classes(yes|no) -> the pam_passwdqc.so line the scripts want
passwdqc_line() {
  local l=$1 min
  if [[ ${2,,} != no ]]; then min="disabled,disabled,disabled,$l,$l"   # three or four character classes only
  else min="disabled,$l,$l,$l,$l"; fi
  printf 'password\trequisite\tpam_passwdqc.so\tmin=%s similar=deny retry=3 enforce=everyone\n' "$min"
}

# passwdqc_stream file wanted-line -> stdout: an active pam_passwdqc line is replaced; else a commented-out one is
# replaced; else the line is inserted before the first active "password ... pam_unix.so" line (or appended).
passwdqc_stream() {
  awk -v want="$2" '
    { lines[NR] = $0 }
    /^[ \t]*password[ \t].*pam_passwdqc\.so/ && !act { act = NR }
    /^[ \t]*#[ \t]*password[ \t].*pam_passwdqc\.so/ && !com { com = NR }
    /^[ \t]*password[ \t].*pam_unix\.so/ && !unx { unx = NR }
    END {
      for (i = 1; i <= NR; i++) {
        if (act) { if (i == act) { print want; continue } if (lines[i] ~ /^[ \t]*password[ \t].*pam_passwdqc\.so/) continue }
        else if (com) { if (i == com) { print want; continue } }
        else if (unx && i == unx) print want
        print lines[i]
      }
      if (!act && !com && !unx) print want
    }' "$1"
}

# the active pam_passwdqc line of a file, whitespace squeezed ("" if none)
passwdqc_current() { awk '/^[ \t]*password[ \t].*pam_passwdqc\.so/ { $1 = $1; print; exit }' "$1"; }

# sed -E script: drop nullok from active pam_unix.so lines (BSD and GNU sed)
NULLOK_SED='/^[^#]*pam_unix\.so/ s/[[:space:]]+nullok(_secure)?([[:space:]]|$)/\2/g'

# login.conf class names (first name of each record)
logincap_classes() { awk '/^[ \t]*#/ || /^[ \t]/ || !/:/ { next } { split($0, h, ":"); split(h[1], n, "|"); print n[1] }' "$1"; }

# login.conf time value -> days ("" if not a plain number of days/weeks/seconds)
logincap_days() {
  local v=$1
  case $v in
    *[!0-9dwDW]*|'') echo "" ;;
    *d|*D) echo "${v%[dD]}" ;;
    *w|*W) echo $(( ${v%[wW]} * 7 )) ;;
    *) echo $(( v / 86400 )) ;;
  esac
}
