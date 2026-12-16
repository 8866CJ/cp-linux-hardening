#!/usr/bin/env bash
# freebsd/lib/updates.sh - pure text helpers for 120-updates.sh (tested offline by tests/test-updates.sh).

[[ -n "${CP_BSD_UPDATES_LOADED:-}" ]] && return 0
CP_BSD_UPDATES_LOADED=1

# pkg upgrade -n output -> "ACTION<tab>name" lines; ACTION is UPGRADED, INSTALLED, REINSTALLED, DOWNGRADED or REMOVED.
pkg_plan_parse() {
  awk '/to be (UPGRADED|INSTALLED|REINSTALLED|DOWNGRADED|REMOVED):/ { a = $0; sub(/:.*/, "", a); n = split(a, w, " "); act = w[n]; next }
       act != "" && /^[ \t]+[^ \t]/ { s = $1; if (s ~ /:$/) sub(/:$/, "", s); else sub(/-[^-]+$/, "", s); print act "\t" s; next }
       act != "" && /^[^ \t]/ { act = "" }'
}

# pkg audit output -> vulnerable package names (with version), one per line
pkg_audit_parse() { awk '/ is vulnerable:?$/ { print $1 }' | sort -u; }

# mbox file, subject regex -> body of the LAST message whose Subject matches (headers dropped)
mbox_last_message() {
  awk -v re="$2" '
    /^From / { if (match_cur) { last = body } body = ""; hdr = 1; match_cur = 0; next }
    hdr && /^$/ { hdr = 0; next }
    hdr && /^Subject:/ { if ($0 ~ re) match_cur = 1; next }
    hdr { next }
    { body = body $0 "\n" }
    END { if (match_cur) last = body; printf "%s", last }' "$1"
}
