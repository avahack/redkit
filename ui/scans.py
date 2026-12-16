"""Scan subprocess runner and disk run history helpers."""
import os
import re
import secrets
import signal
import subprocess
import threading
import time

from config import ANSI, MODULES, OUTDIR_RE, PENTEST, ROOT


class Run:
    def __init__(self, rid, module, target):
        self.id = rid
        self.module = module
        self.target = target
        self.lines = []
        self.status = "running"
        self.rc = None
        self.outdir = None
        self.proc = None
        self.stopping = False
        self.started = time.time()
        self.cond = threading.Condition()


class Runs:
    def __init__(self, scope):
        self._runs = {}
        self._order = []
        self._lock = threading.Lock()
        self.scope = scope

    def launch(self, module, target, bool_flags, valued, globals_):
        if module not in MODULES:
            raise ValueError("unknown module")
        tflag, allowed_bool, allowed_valued = MODULES[module]
        if tflag:
            if not target or re.search(r"\s", target):
                raise ValueError("bad target")
        argv = ["bash", PENTEST, "-y"]
        if self.scope:
            argv += ["--scope", self.scope]
        for g in globals_:
            if g in ("--online", "--ai", "--stealth"):
                argv.append(g)
        argv.append(module)
        if tflag:
            argv += [tflag, target]
        for f in bool_flags:
            if f in allowed_bool:
                argv.append(f)
        child_env = dict(os.environ)
        for f, field in allowed_valued.items():
            val = valued.get(field)
            if not val:
                continue
            # Pass secrets via env rather than argv so they stay out of `ps`.
            if field == "token":
                child_env["API_TOKEN"] = str(val)
            else:
                argv += [f, str(val)]

        rid = secrets.token_hex(6)
        run = Run(rid, module, target)
        with self._lock:
            self._runs[rid] = run
            self._order.insert(0, rid)
        threading.Thread(target=self._pump, args=(run, argv, child_env), daemon=True).start()
        return rid

    def _pump(self, run, argv, child_env=None):
        try:
            # Own process group so stopping terminates pentest.sh and its child tools.
            proc = subprocess.Popen(argv, cwd=ROOT, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, bufsize=1, env=child_env,
                                    start_new_session=True)
        except OSError as exc:
            self._append(run, f"[x] failed to launch: {exc}")
            run.status = "failed"
            return
        run.proc = proc
        for raw in proc.stdout:
            line = ANSI.sub("", raw.rstrip("\n"))
            if run.outdir is None:
                m = OUTDIR_RE.search(line)
                if m:
                    run.outdir = m.group(1)
            self._append(run, line)
        proc.wait()
        run.rc = proc.returncode
        if run.stopping:
            run.status = "stopped"
        else:
            run.status = "done" if proc.returncode == 0 else ("refused" if proc.returncode == 3 else "failed")
        self._append(run, f"\n== exit {proc.returncode} ({run.status}) ==")

    def stop(self, rid):
        run = self.get(rid)
        if not run or run.status != "running" or not run.proc:
            return False
        run.stopping = True
        self._append(run, "\n[*] stop requested, terminating scan...")
        try:
            os.killpg(run.proc.pid, signal.SIGTERM)
        except (ProcessLookupError, OSError):
            try:
                run.proc.terminate()
            except OSError:
                pass

        def _hard_kill():
            try:
                run.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(run.proc.pid, signal.SIGKILL)
                except (ProcessLookupError, OSError):
                    pass
        threading.Thread(target=_hard_kill, daemon=True).start()
        return True

    def _append(self, run, line):
        with run.cond:
            run.lines.append(line)
            run.cond.notify_all()

    def get(self, rid):
        with self._lock:
            return self._runs.get(rid)

    def list(self):
        with self._lock:
            return [self._runs[r] for r in self._order]


def disk_runs():
    base = os.path.join(ROOT, "output")
    out = []
    if not os.path.isdir(base):
        return out
    for name in sorted(os.listdir(base), reverse=True):
        d = os.path.join(base, name)
        if not os.path.isdir(d) or not re.search(r"-\d{8}-\d{6}$", name):
            continue
        counts = {"CRIT": 0, "HIGH": 0, "MED": 0, "LOW": 0, "INFO": 0, "GOOD": 0}
        f = os.path.join(d, ".findings")
        if os.path.isfile(f):
            with open(f, encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    sev = ln.split("\t", 1)[0]
                    if sev in counts:
                        counts[sev] += 1
        out.append({"name": name, "counts": counts, "has_summary": os.path.isfile(os.path.join(d, "SUMMARY.md"))})
    return out


def read_findings(outdir):
    res = []
    f = os.path.join(outdir, ".findings")
    if os.path.isfile(f):
        with open(f, encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                cols = ln.rstrip("\n").split("\t")
                res.append({"sev": cols[0], "msg": cols[1] if len(cols) > 1 else ""})
    return res


def safe_outdir(name):
    """Resolve a run name to its output dir, refusing path traversal."""
    base = os.path.join(ROOT, "output")
    d = os.path.realpath(os.path.join(base, name))
    if d == base or not d.startswith(base + os.sep) or not os.path.isdir(d):
        return None
    return d
