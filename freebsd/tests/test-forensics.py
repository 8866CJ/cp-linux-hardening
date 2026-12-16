#!/usr/bin/env python3
"""Offline tests of the FreeBSD branches in forensics-answer.py (runs on Linux: platform checks are patched)."""
import importlib.util, os, sys, tempfile

root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("fa", os.path.join(root, "forensics-answer.py"))
fa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fa)
fails = 0


def eq(name, want, got):
    global fails
    if want != got:
        fails += 1
        print(f"FAIL {name}\n  expected: {want!r}\n  actual:   {got!r}")


SS = """USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS
root     sshd        812   4  tcp6   *:22                  *:*
nobody   nc          999   3  tcp4   *:4444                *:*
root     syslogd     600   6  udp4   127.0.0.1:514         *:*
?        ?           ?     ?  tcp4   *:5555                *:*
"""
eq("sockstat rows", [("22", "sshd", "812"), ("4444", "nc", "999"), ("514", "syslogd", "600"), ("5555", "", "")], fa.parse_sockstat(SS))

# FreeBSD listeners: sockstat output and ps args are faked
fa.FREEBSD = True
fa.sh = lambda cmd, timeout=60: SS if cmd[0] == "sockstat" else ("nc -l 4444\n" if cmd[0] == "ps" else "")
ports, ev = fa.backdoor_ports()
eq("backdoor port", {"4444"}, ports)

# failed-login IPs from a bzip2-rotated FreeBSD auth.log (decompressor faked)
log = """Dec 16 01:00:00 bsd sshd-session[1]: error: PAM: Authentication error for root from 10.0.0.9
Dec 16 01:00:01 bsd sshd-session[1]: Failed keyboard-interactive/pam for invalid user admin from 10.0.0.9 port 5 ssh2
Dec 16 01:00:02 bsd sshd-session[1]: Invalid user bob from 10.0.0.7 port 6
"""
d = tempfile.mkdtemp()
open(os.path.join(d, "auth.log.0.bz2"), "w").write("x")
fa.sh = lambda cmd, timeout=60: log if cmd[0] == "bzcat" else ""
eq("bz2 log read", log, fa.logs([os.path.join(d, "auth.log*")]))
orig_logs = fa.logs
fa.logs = lambda globs: log
ans, ev = fa.s_failed_ip("Which IP address made the failed login attempts?")
eq("failed ip", ["10.0.0.9"], ans)

# pkg which for the package question
fa.which = lambda n: "/usr/local/bin/hydra" if n == "hydra" else None
fa.sh = lambda cmd, timeout=60: "hydra-9.5_1\n" if cmd[:2] == ["pkg", "which"] else ""
ans, ev = fa.s_package('Which package installed the program "hydra"?')
eq("pkg which", ["hydra"], ans)

# Linux branch unchanged: dpkg -S is used when not FreeBSD
fa.FREEBSD = False
fa.sh = lambda cmd, timeout=60: "hydra: /usr/bin/hydra\n" if cmd[0] == "dpkg" else ""
fa.which = lambda n: "/usr/bin/hydra" if n == "hydra" else None
ans, ev = fa.s_package('Which package installed the program "hydra"?')
eq("dpkg -S", ["hydra"], ans)

print("ok" if not fails else f"{fails} failure(s)")
sys.exit(1 if fails else 0)
