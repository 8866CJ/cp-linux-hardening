#!/usr/bin/env python3
"""Mutation testing for the bash scripts (standard library only). Run it in a container or CI runner only.

One small defect at a time is applied to a COPY of the repository, a test command is run in the copy, and the mutant
counts as killed when the command fails. Score = killed / (killed + survived); mutants that are not valid bash do not count.

  negate-if     if COND; then      -> if ! { COND; }; then
  flip-op       == != -eq -ne -gt -ge -lt -le -z -n && ||   (inside [[ ]], (( )) and if lines)
  flip-return   return 0 <-> return 1
  delete-stmt   a line that runs fix/userdel/gpasswd/rm/sed -i/... is replaced by ':'
  empty-list    NAME=(a b c) -> NAME=()

  python3 tests/mutation/mutate.py --files freebsd/lib/common.sh,freebsd/lib/pam.sh --tests old --sample 80 --seed 1
  --tests old  : the tests that existed before this suite (freebsd/tests/*)
  --tests new  : old + the bats files named by --bats (default all of tests/bats)
"""
import argparse, concurrent.futures as cf, json, os, random, re, shutil, subprocess, sys, tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
OLD = ["for t in freebsd/tests/test-*.sh; do bash \"$t\" >/dev/null 2>&1 || exit 1; done", "python3 freebsd/tests/test-forensics.py >/dev/null 2>&1 || exit 1"]


def new_cmds(bats):
    """old tests + the bats files that exercise the mutated area. The Linux ones create and delete real users,
    so they must not run in parallel (--workers 1)."""
    return OLD + [f"bats {bats} >/tmp/cpmut-bats.$$ 2>&1 || {{ tail -n 40 /tmp/cpmut-bats.$$; exit 1; }}"]
OPS = [(" == ", " != "), (" != ", " == "), (" -eq ", " -ne "), (" -ne ", " -eq "), (" -gt ", " -le "), (" -ge ", " -lt "),
       (" -lt ", " -ge "), (" -le ", " -gt "), (" -z ", " -n "), (" -n ", " -z "), (" && ", " || "), (" || ", " && ")]
DELETE = re.compile(r"^\s*(fix |userdel|deluser|gpasswd|usermod|rm |rm$|sed (-E )?-i|chmod|chown|kv_space_set|kv_eq_set|sh_set |sh_unset|backup_file|cron_install|passwd -l|systemctl (stop|disable|mask)|service \S+ (stop|disable)|sysrc|pw |pkg delete|apt-get (purge|remove))")


def enumerate_mutants(rel, text):
    lines = text.split("\n")
    out = []
    heredoc = None
    for i, line in enumerate(lines):
        s = line.strip()
        if heredoc:
            if s == heredoc:
                heredoc = None
            continue
        m = re.search(r"<<-?\s*['\"]?(\w+)['\"]?", line)
        if m and not s.startswith("#"):
            heredoc = m.group(1)
        if not s or s.startswith("#") or line.rstrip().endswith("\\"):
            continue
        m = re.match(r"^(\s*)(if|elif)\s+(.+?);\s*then\b(.*)$", line)
        if m:
            out.append((i, "negate-if", f"{m.group(1)}{m.group(2)} ! {{ {m.group(3)}; }}; then{m.group(4)}"))
        if "[[" in line or "((" in line or re.match(r"^\s*(if|elif|while)\b", line):
            for a, b in OPS:
                for mm in re.finditer(re.escape(a), line):
                    out.append((i, "flip-op", line[: mm.start()] + b + line[mm.end():]))
        if re.match(r"^\s*return [01]\s*(;|$)", line):
            out.append((i, "flip-return", line.replace("return 0", "return X").replace("return 1", "return 0").replace("return X", "return 1")))
        if DELETE.match(line) and not s.endswith("{") and not s.endswith("then") and not s.endswith("do"):
            out.append((i, "delete-stmt", re.match(r"^\s*", line).group(0) + ":"))
        m = re.match(r"^(\s*)([A-Za-z_][A-Za-z0-9_]*)=\((.+)\)\s*$", line)
        if m:
            out.append((i, "empty-list", f"{m.group(1)}{m.group(2)}=()"))
    return [dict(file=rel, line=i + 1, kind=k, new=n, old=lines[i].strip()[:90]) for i, k, n in out]


def run_one(m, workdir, cmds, timeout):
    path = os.path.join(workdir, m["file"])
    orig = open(path, encoding="utf-8").read().split("\n")
    mut = orig[:]
    mut[m["line"] - 1] = m["new"]
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(mut))
    try:
        if subprocess.run(["bash", "-n", path], capture_output=True).returncode != 0:
            return "compile"
        for c in cmds:
            try:
                r = subprocess.run(["bash", "-c", c], cwd=workdir, capture_output=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return "timeout"
            if r.returncode != 0:
                return "killed"
        return "survived"
    finally:
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(orig))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--files", required=True)
    ap.add_argument("--tests", choices=["old", "new"], default="old")
    ap.add_argument("--bats", default="tests/bats", help="bats files for --tests new")
    ap.add_argument("--sample", type=int, default=80)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--out", default="")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    if not (os.path.exists("/.dockerenv") or os.environ.get("GITHUB_ACTIONS") == "true" or os.environ.get("CP_TEST_SANDBOX") == "1"):
        sys.exit("REFUSING TO RUN: not a container or CI runner")
    allm = []
    for rel in a.files.split(","):
        allm += enumerate_mutants(rel, open(os.path.join(ROOT, rel), encoding="utf-8").read())
    print(f"{len(allm)} mutants available")
    if a.list:
        return
    random.Random(a.seed).shuffle(allm)
    pick = allm[: a.sample] if a.sample else allm
    cmds = OLD if a.tests == "old" else new_cmds(a.bats)
    tmp = tempfile.mkdtemp(prefix="cpmut-")
    dirs = []
    for w in range(a.workers):
        d = os.path.join(tmp, f"w{w}")
        shutil.copytree(ROOT, d, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        dirs.append(d)
    # control: the unmutated copy must pass, or every mutant would count as killed
    for c in cmds:
        r = subprocess.run(["bash", "-c", c], cwd=dirs[0], capture_output=True, timeout=a.timeout)
        if r.returncode != 0:
            sys.exit(f"control run failed on the unmutated scripts: {c}\n{r.stdout.decode()[-1500:]}{r.stderr.decode()[-1500:]}")
    results = [None] * len(pick)

    def job(i):
        d = dirs[i % a.workers]
        return i, run_one(pick[i], d, cmds, a.timeout)

    # one worker directory per thread: map each worker's mutants onto its own directory sequentially
    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        def lane(w):
            for i in range(w, len(pick), a.workers):
                results[i] = run_one(pick[i], dirs[w], cmds, a.timeout)
        list(ex.map(lane, range(a.workers)))
    for m, r in zip(pick, results):
        m["result"] = r
    cnt = {}
    for r in results:
        cnt[r] = cnt.get(r, 0) + 1
    killed = cnt.get("killed", 0) + cnt.get("timeout", 0)
    den = killed + cnt.get("survived", 0)
    score = round(100 * killed / den, 1) if den else 0.0
    print(f"sampled {len(pick)}: killed {cnt.get('killed',0)}, timeout {cnt.get('timeout',0)}, survived {cnt.get('survived',0)}, invalid {cnt.get('compile',0)} => score {score}%")
    by = {}
    for m in pick:
        if m["result"] in ("killed", "timeout", "survived"):
            k = by.setdefault(m["file"], [0, 0]); k[1] += 1; k[0] += m["result"] != "survived"
    for f, (k, n) in sorted(by.items()):
        print(f"  {f:34s} killed {k:3d} / {n:3d}")
    if a.out:
        json.dump(dict(tests=a.tests, seed=a.seed, files=a.files, counts=cnt, score=score, mutants=pick), open(a.out, "w"), indent=1)
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
