#!/usr/bin/env python3
"""forensics-answer.py - answer Forensics Questions from evidence on this machine.

Reads every "Forensics Question*.txt" on every Desktop, works out what kind of question it is (a binary's Build ID,
the port of a backdoor listener, a file hash, a decoded string, a file's owner or location, a UID, group members,
the IP in failed logins, the package that owns a program, ...), gathers the evidence read-only, and:
  default      prints each question with the answer it would write and the evidence
  --apply      writes the answer into the file (only when exactly one answer was found; the example block above the
               ruler is never touched; a backup copy goes to /root/cp-state/forensics-backup)
Nothing else on the system is changed. Run as root:  sudo python3 -I forensics-answer.py [--apply] [FILE...]
A question it cannot classify, or with no single answer, is left blank and listed for a human.
Works on Linux (ss, dpkg, journalctl) and FreeBSD (sockstat, pkg which, /var/cron/tabs, bzip2/xz/zstd-rotated logs).
"""
import base64, binascii, codecs, glob, grp, hashlib, os, pwd, re, shutil, subprocess, sys, time

APPLY = "--apply" in sys.argv
FILES = [a for a in sys.argv[1:] if not a.startswith("--")]
BLANK_RE = re.compile(r"^\s*ANSWER:\s*(<.*>)?\s*$", re.I)
PROTECT = re.compile(r"ccs|cyberpatriot|bluefire|scoring", re.I)
FREEBSD = sys.platform.startswith("freebsd")


def sh(cmd, timeout=60):
    try:
        return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def question_files():
    if FILES:
        return FILES
    out = []
    for d in glob.glob("/home/*/Desktop") + ["/root/Desktop"]:
        out += sorted(glob.glob(os.path.join(d, "Forensics Question*.txt")))
    return out


def split(text):
    """-> (head lines incl. ruler, question text, index of the last ANSWER line)"""
    lines = text.splitlines()
    ruler = max((i for i, l in enumerate(lines) if re.fullmatch(r"\s*={20,}\s*", l)), default=-1)
    ans = [i for i, l in enumerate(lines) if i > ruler and l.strip().upper().startswith("ANSWER:")]
    q = "\n".join(l for i, l in enumerate(lines) if i > ruler and i not in ans).strip()
    return lines, q, (ans[-1] if ans else None)


# ---------------------------------------------------------------- evidence helpers
def which(name):
    p = shutil.which(name, path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games")
    return os.path.realpath(p) if p else None


def find_files(name, roots=("/home", "/root", "/srv", "/opt", "/var", "/etc", "/usr/local", "/tmp", "/usr/share")):
    hits = []
    for r in roots:
        for dp, dns, fns in os.walk(r):
            dns[:] = [d for d in dns if not d.startswith("proc") and d not in (".cache",)]
            for f in fns:
                if f == name or f.lower() == name.lower():
                    hits.append(os.path.join(dp, f))
            if len(hits) > 20:
                return hits
    return hits


def quoted_tokens(q):
    toks = re.findall(r"[\"'`“”‘’]([^\"'`“”‘’]{1,300})[\"'`“”‘’]", q)
    toks += re.findall(r"(/[\w.@+\-/]+)", q)
    return [t.strip() for t in toks if t.strip()]


def path_in(q):
    for t in quoted_tokens(q):
        if t.startswith("/") and os.path.exists(t):
            return t
    for t in re.findall(r"\b([\w.\-]+\.[A-Za-z0-9]{1,5})\b", q):
        hits = [h for h in find_files(t) if not PROTECT.search(h)]
        if len(hits) == 1:
            return hits[0]
    return None


def proc_cmdline(pid):
    if FREEBSD:  # no /proc by default
        return sh(["ps", "-ww", "-o", "args=", "-p", pid]).strip()
    try:
        return open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return ""


def parse_sockstat(text):
    """sockstat -46l output -> [(port, program, pid)]. Columns: USER COMMAND PID FD PROTO LOCAL FOREIGN."""
    out = []
    for l in text.splitlines():
        f = l.split()
        if len(f) < 6 or f[0] == "USER":
            continue
        port = re.split(r"[:.]", f[5])[-1]
        out.append((port, f[1] if f[1] != "?" else "", f[2] if f[2].isdigit() else ""))
    return out


def listeners():
    """[(port, program, cmdline, pid)] for every listening socket."""
    out = []
    if FREEBSD:
        for port, prog, pid in parse_sockstat(sh(["sockstat", "-46l"])):
            out.append((port, prog, proc_cmdline(pid) if pid else "", pid))
        return out
    for l in sh(["ss", "-H", "-tulnp"]).splitlines():
        f = l.split()
        if len(f) < 5:
            continue
        port = f[4].rsplit(":", 1)[-1]
        m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', l)
        prog, pid = (m.group(1), m.group(2)) if m else ("", "")
        cmd = ""
        if pid:
            try:
                cmd = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
            except OSError:
                pass
        out.append((port, prog, cmd, pid))
    return out


SHELLY = re.compile(r"^(nc|ncat|netcat|nc\.\w+|socat|bash|sh|dash|python[\d.]*|perl|ruby|php[\d.]*|node)$")
PORT_IN_CMD = re.compile(r"(?:-l\w*\s+(?:-\w+\s+)*-?p?\s*|-p\s+|\bport[= :]+|LISTEN[:=]|TCP-LISTEN:|:)(\d{2,5})\b", re.I)


def backdoor_ports():
    ports = {p for p, prog, cmd, pid in listeners() if SHELLY.match(prog) and not PROTECT.search(cmd)}
    if ports:
        return ports, "live listeners: " + ", ".join(sorted(ports))
    # Not running now: read what would start it.
    texts = []
    for f in glob.glob("/etc/cron*/*") + ["/etc/crontab", "/etc/rc.local"] + glob.glob("/var/spool/cron/crontabs/*") + \
            glob.glob("/etc/systemd/system/*.service") + glob.glob("/home/*/.config/autostart/*") + glob.glob("/etc/profile.d/*") + \
            (BSD_STARTUP() if FREEBSD else []):
        try:
            texts += [(f, l) for l in open(f, errors="replace") if not l.lstrip().startswith("#")]
        except OSError:
            pass
    found = set()
    for f, l in texts:
        if re.search(r"\b(nc|ncat|netcat|socat)\b|socket|bind\(|/dev/tcp", l) and not PROTECT.search(l):
            for m in PORT_IN_CMD.finditer(l):
                if 1 <= int(m.group(1)) <= 65535:
                    found.add(m.group(1))
    return found, "from start-up files: " + ", ".join(sorted(found))


def BSD_STARTUP():
    """FreeBSD places a backdoor can start from: cron tabs, rc scripts and rc.conf, shell start-up files."""
    fs = glob.glob("/var/cron/tabs/*") + glob.glob("/usr/local/etc/cron.d/*") + glob.glob("/usr/local/etc/rc.d/*") + \
        ["/etc/rc.conf", "/etc/rc.conf.local", "/etc/rc.shutdown.local", "/etc/profile", "/etc/csh.cshrc", "/etc/csh.login",
         "/root/.profile", "/root/.shrc", "/root/.cshrc", "/root/.login"] + \
        glob.glob("/usr/local/etc/periodic/*/*") + glob.glob("/usr/local/etc/xdg/autostart/*")
    for n in (".profile", ".shrc", ".cshrc", ".login", ".bashrc", ".bash_profile", ".xinitrc", ".xsession"):
        fs += glob.glob(f"/home/*/{n}") + glob.glob(f"/usr/home/*/{n}")
    return fs


def decode_candidates(s):
    out = []
    s2 = s.strip()
    try:
        if re.fullmatch(r"[A-Za-z0-9+/=\s]{8,}", s2):
            d = base64.b64decode(s2 + "=" * (-len(s2) % 4), validate=False).decode()
            if d.isprintable():
                out.append(("base64", d))
    except Exception:
        pass
    try:
        if re.fullmatch(r"(?:[0-9a-fA-F]{2}\s?){4,}", s2):
            d = binascii.unhexlify(re.sub(r"\s", "", s2)).decode()
            if d.isprintable():
                out.append(("hex", d))
    except Exception:
        pass
    try:
        if re.fullmatch(r"[A-Z2-7=]{8,}", s2):
            d = base64.b32decode(s2 + "=" * (-len(s2) % 8)).decode()
            if d.isprintable():
                out.append(("base32", d))
    except Exception:
        pass
    if re.fullmatch(r"[01\s]{16,}", s2):
        bits = re.sub(r"\s", "", s2)
        try:
            out.append(("binary", "".join(chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits), 8))))
        except ValueError:
            pass
    return out


BSD_DECOMP = {".gz": "zcat", ".bz2": "bzcat", ".xz": "xzcat", ".zst": "zstdcat"}


def logs(globs):
    text = ""
    for g in globs:
        for f in sorted(glob.glob(g)):
            ext = os.path.splitext(f)[1]
            if FREEBSD and ext in BSD_DECOMP:  # newsyslog compresses with bzip2, xz or zstd as well as gzip
                text += sh([BSD_DECOMP[ext], f])
                continue
            text += sh(["zcat", "-f", f]) if f.endswith(".gz") else open(f, errors="replace").read() if os.path.isfile(f) else ""
    return text


# ---------------------------------------------------------------- question kinds: (regex, solver)
def s_buildid(q):
    names = [t for t in quoted_tokens(q)] + re.findall(r"\b(?:the\s+)?[`'\"]?([\w.+\-]+)[`'\"]?\s+(?:binary|program|executable|command|utility)", q, re.I) \
        + re.findall(r"(?:binary|program|executable|command|utility)\s+[`'\"]?([\w.+\-/]+)", q, re.I)
    for n in names:
        p = n if n.startswith("/") else which(n)
        if p and os.path.isfile(p):
            out = sh(["readelf", "-n", p]) or sh(["file", "-L", p])
            m = re.search(r"Build ID:\s*([0-9a-f]+)", out) or re.search(r"BuildID\[\w+\]=([0-9a-f]+)", out)
            if m:
                return [m.group(1)], f"{p}: {m.group(0)}"
    return [], "no binary named in the question was found"


def s_port(q):
    ports, ev = backdoor_ports()
    return sorted(ports), ev


def s_hash(q):
    algo = next((a for a in ("sha512", "sha256", "sha1", "md5") if re.search(a.replace("sha", r"sha-?"), q, re.I)), "sha256")
    p = path_in(q)
    if not p:
        return [], "no file found for the hash question"
    h = hashlib.new(algo, open(p, "rb").read()).hexdigest()
    return [h], f"{algo} of {p}"


def s_decode(q):
    toks = sorted((t for t in re.findall(r"[A-Za-z0-9+/=]{12,}|(?:[0-9a-fA-F]{2}\s?){6,}|[01\s]{24,}", q)), key=len, reverse=True)
    p = path_in(q)
    if p:
        try:
            toks.insert(0, open(p, errors="replace").read().strip())
        except OSError:
            pass
    for t in toks:
        c = decode_candidates(t)
        if len(c) == 1:
            return [c[0][1].strip()], f"{c[0][0]} of {t[:40]}"
    if re.search(r"rot-?13|caesar", q, re.I):
        t = next((t for t in quoted_tokens(q) if not t.startswith("/")), None)
        if t:
            return [codecs.decode(t, "rot13")], "rot13"
    return [], "nothing decodable found"


def s_owner(q):
    p = path_in(q)
    if not p:
        return [], "no file found"
    return [pwd.getpwuid(os.stat(p).st_uid).pw_name], f"owner of {p}"


def s_location(q):
    for t in quoted_tokens(q) + re.findall(r"\b([\w.\-]+\.[A-Za-z0-9]{1,5})\b", q):
        if t.startswith("/"):
            continue
        hits = [h for h in find_files(t) if not PROTECT.search(h)]
        if len(hits) == 1:
            return [hits[0]], f"find {t}"
        if hits:
            return [], f"{t} found in several places: {hits[:5]}"
    return [], "no file name found in the question"


def s_uid(q):
    for u in re.findall(r"\b([a-z_][a-z0-9_.\-]{1,31})\b", q):
        try:
            e = pwd.getpwnam(u)
        except KeyError:
            continue
        return [str(e.pw_gid if re.search(r"\bGID\b", q) else e.pw_uid)], f"passwd entry of {u}"
    return [], "no account named in the question"


def s_group(q):
    for g in re.findall(r"\b([a-z_][a-z0-9_.\-]{1,31})\b", q):
        try:
            e = grp.getgrnam(g)
        except KeyError:
            continue
        if g in ("the", "group", "users", "members"):
            continue
        prim = [p.pw_name for p in pwd.getpwall() if p.pw_gid == e.gr_gid]
        mem = sorted(set(e.gr_mem + prim))
        return mem, f"members of {g}"
    return [], "no group named in the question"


def s_failed_ip(q):
    t = logs(["/var/log/auth.log*", "/var/log/secure*"]) + sh("journalctl -q --no-pager -o cat _COMM=sshd 2>/dev/null", 120)
    ips = re.findall(r"(?:Failed password|authentication failure|Invalid user).*?(?:from|rhost=)\s*(\d+\.\d+\.\d+\.\d+)", t)
    if FREEBSD:  # FreeBSD's sshd logs keyboard-interactive/PAM failures, not "Failed password"
        ips += re.findall(r"(?:Failed keyboard-interactive/pam|PAM: Authentication error|error: PAM:).*?from\s+(\d+\.\d+\.\d+\.\d+)", t)
    if not ips:
        return [], "no failed logins in the logs"
    top = max(set(ips), key=ips.count)
    return [top], f"{ips.count(top)} failed logins from {top} (of {len(ips)})"


def s_package(q):
    for t in quoted_tokens(q) + re.findall(r"\b([\w.+\-]{2,})\b", q):
        p = t if t.startswith("/") else which(t)
        if p and FREEBSD:
            out = sh(["pkg", "which", "-q", p]).strip().splitlines()
            if out and "not found" not in out[0]:
                return [re.sub(r"-[^-]+$", "", out[0].strip())], f"pkg which {p}: {out[0].strip()}"
            continue
        if p:
            out = sh(["dpkg", "-S", p]).split(":")[0].strip()
            if out:
                return [out], f"dpkg -S {p}"
    return [], "no program found"


def s_cron_user(q):
    users = set()
    for f in glob.glob("/var/cron/tabs/*" if FREEBSD else "/var/spool/cron/crontabs/*"):
        try:
            if re.search(r"\b(nc|ncat|netcat|socat|python[\d.]*|bash -i|/dev/tcp)\b", open(f, errors="replace").read()):
                users.add(os.path.basename(f))
        except OSError:
            pass
    return sorted(users), "crontabs with a listener or shell"


KINDS = [
    (r"build[\s-]*id", s_buildid),
    (r"\bport\b", s_port),
    (r"\b(md5|sha-?1|sha-?256|sha-?512|hash)\b", s_hash),
    (r"decod|base64|base32|\bhex\b|binary string|rot-?13|cipher|encoded", s_decode),
    (r"\b(owns?|owner)\b", s_owner),
    (r"(full|absolute)\s+path|where\s+is|location|directory", s_location),
    (r"\b(UID|GID|user id)\b", s_uid),
    (r"members? of|in the .* group|which users .* group", s_group),
    (r"\bIP\b.*(fail|brute|attempt|log ?in)|(fail|brute).*\bIP\b", s_failed_ip),
    (r"which package|what package|package (name|provides)", s_package),
    (r"which user.*(cron|schedul|backdoor)|whose crontab", s_cron_user),
]


def main():
    if os.geteuid() != 0:
        print("run as root: sudo python3 -I forensics-answer.py [--apply]")
        return 1
    todo = []
    for f in question_files():
        raw = open(f, "rb").read()
        nl = "\r\n" if b"\r\n" in raw else "\n"
        text = raw.decode(errors="replace")
        lines, q, ai = split(text)
        print(f"\n===== {f}\n{q}")
        if ai is None:
            print("  !! no ANSWER: line below the ruler")
            todo.append(f)
            continue
        if not BLANK_RE.match(lines[ai]):
            print(f"  already answered: {lines[ai].strip()}")
            continue
        answers, why = [], "no question kind matched"
        for rx, fn in KINDS:
            if re.search(rx, q, re.I):
                try:
                    answers, why = fn(q)
                except Exception as e:  # evidence gathering must never stop the run
                    answers, why = [], f"{fn.__name__} failed: {e}"
                if len(answers) >= 1:
                    break
        print(f"  evidence: {why}")
        multi = re.search(r"more than one|each answer|list (all|every)|all of the|which users", q, re.I)
        if len(answers) == 1 or (multi and answers):
            print("  answer: " + " | ".join(answers))
            if APPLY:
                bdir = "/root/cp-state/forensics-backup"
                os.makedirs(bdir, exist_ok=True)
                b = os.path.join(bdir, os.path.basename(f) + "." + time.strftime("%Y%m%d-%H%M%S"))
                shutil.copy2(f, b)
                new = lines[:ai] + [f"ANSWER: {a}" for a in answers] + lines[ai + 1:]
                st = os.stat(f)
                with open(f, "w", newline="") as fh:
                    fh.write(nl.join(new) + nl)
                os.chown(f, st.st_uid, st.st_gid)
                print(f"  WRITTEN (backup {b})")
        else:
            print(f"  !! left blank for a human: {len(answers)} candidate(s) {answers[:6]}")
            todo.append(f)
    if todo:
        print("\nNeeds a human: " + "; ".join(todo))
    return 0


if __name__ == "__main__":
    sys.exit(main())
