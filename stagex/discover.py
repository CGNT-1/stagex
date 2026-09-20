"""Stage 1: discover. Inventory a host. No analysis, no judgement, no filtering by opinion.

Fixed order (the filesystem is LAST so structure cannot be forgotten once files look "done"):
    containers -> volumes/disks -> cron+systemd -> ports/services -> git repos -> databases -> filesystem

Each category ends in one of three states, never silently "empty":
    ok           - the probe ran and this is what it found (possibly nothing)
    absent       - the tool for the category is not installed (that fact is recorded)
    unavailable  - the tool exists but could not answer (permissions, error). This is a
                   COVERAGE ERROR: it is listed in body["coverage_errors"] and carried to the report.
"""
import json
import re

from . import manifest as M
from .transport import ItemTimeout

CATEGORY_ORDER = ["containers", "volumes", "cron", "systemd", "ports", "git", "databases", "filesystem"]

PSEUDO_FS = {"proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "securityfs", "debugfs",
             "tracefs", "configfs", "fusectl", "mqueue", "hugetlbfs", "pstore", "bpf", "autofs", "binfmt_misc",
             "efivarfs", "ramfs", "nsfs", "overlay", "squashfs", "rpc_pipefs", "fuse.portal", "fuse.gvfsd-fuse"}

DEFAULT_ROOTS = ["/home", "/root", "/etc", "/opt", "/srv", "/var/lib", "/usr/local", "/mnt", "/media"]
SQLITE_NAMES = ("*.sqlite", "*.sqlite3", "*.db", "*.db3")


def _redact(url):
    """Strip userinfo from a remote URL: https://user:tok@host/x -> https://host/x"""
    return re.sub(r"^([a-z][a-z0-9+.-]*://)[^/@\s]+@", r"\1", url, flags=re.I)


def _probe(t, tool, argv, timeout=60):
    """-> (state, Result|None). state in ok/absent/unavailable."""
    if not t.which(tool):
        return "absent", None
    r = t.run(argv, timeout=timeout)
    if r.ok:
        return "ok", r
    return "unavailable", r


def _cat(state, items=None, note=None, **extra):
    d = {"status": state, "items": items if items is not None else []}
    if note:
        d["note"] = note
    d.update(extra)
    return d


def _err(r):
    if r is None:
        return ""
    return (f"rc={r.rc}{' (timeout)' if r.timed_out else ''} {r.errtext()[:200]}").strip()


# ---------------------------------------------------------------- categories
def d_containers(t):
    items, notes, worst = [], [], "ok"
    seen_any_tool = False
    for tool in ("docker", "podman"):
        if not t.which(tool):
            continue
        seen_any_tool = True
        st, r = _probe(t, tool, [tool, "ps", "-a", "--no-trunc", "--format", "{{json .}}"])
        if st != "ok":
            worst = "unavailable"
            notes.append(f"{tool} present but `ps -a` failed: {_err(r)}")
            continue
        for line in r.text().splitlines():
            try:
                c = json.loads(line)
            except ValueError:
                continue
            cid = c.get("ID") or c.get("Id") or ""
            insp = t.run([tool, "inspect", cid], timeout=60)
            mounts, image, restart = [], c.get("Image"), None
            if insp.ok:
                try:
                    j = json.loads(insp.text())[0]
                    mounts = [{"type": m.get("Type"), "name": m.get("Name"), "source": m.get("Source"),
                               "destination": m.get("Destination"), "rw": m.get("RW")}
                              for m in j.get("Mounts", [])]
                    restart = (j.get("HostConfig") or {}).get("RestartPolicy", {}).get("Name")
                except (ValueError, IndexError, AttributeError):
                    notes.append(f"{tool} inspect of {cid[:12]} unparseable")
            else:
                notes.append(f"{tool} inspect of {cid[:12]} failed: {_err(insp)}")
            items.append({"engine": tool, "id": cid, "names": c.get("Names"), "image": image,
                          "state": c.get("State"), "status": c.get("Status"),
                          "restart_policy": restart, "mounts": mounts})
        st, r = _probe(t, tool, [tool, "volume", "ls", "--format", "{{.Name}}"])
        if st == "ok":
            for name in r.text().split():
                items.append({"engine": tool, "kind": "volume", "name": name})
        else:
            worst = "unavailable"
            notes.append(f"{tool} volume ls failed: {_err(r)}")
    if not seen_any_tool:
        return _cat("absent", note="neither docker nor podman is installed")
    return _cat(worst, items, "; ".join(notes) or None)


def d_volumes(t):
    notes, mounts, disks, state = [], [], [], "ok"
    r = t.run(["cat", "/proc/self/mountinfo"], timeout=30)
    if not r.ok:
        return _cat("unavailable", note=f"cannot read /proc/self/mountinfo: {_err(r)}")
    for line in r.text().splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        lf, rf = left.split(), right.split()
        if len(lf) < 5 or len(rf) < 2:
            continue
        mounts.append({"target": lf[4].encode().decode("unicode_escape", "ignore") if "\\" in lf[4] else lf[4],
                       "fstype": rf[0], "source": rf[1], "options": lf[5] if len(lf) > 5 else "",
                       "pseudo": rf[0] in PSEUDO_FS})
    if t.which("lsblk"):
        b = t.run(["lsblk", "-J", "-b", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,LABEL,UUID,RO"], timeout=30)
        if b.ok:
            try:
                disks = json.loads(b.text()).get("blockdevices", [])
            except ValueError:
                state, _ = "unavailable", notes.append("lsblk output unparseable")
        else:
            state = "unavailable"
            notes.append(f"lsblk failed: {_err(b)}")
    else:
        notes.append("lsblk not installed; attached-but-unmounted disks cannot be listed")
    return _cat(state, mounts, "; ".join(notes) or None, disks=disks)


def d_cron(t):
    items, notes, state = [], [], "ok"
    r = t.run(["crontab", "-l"], timeout=30) if t.which("crontab") else None
    if r is None:
        notes.append("crontab command absent")
    elif r.ok:
        items.append({"where": "user-crontab", "user": "current", "text": r.text()})
    elif b"no crontab" in (r.err or b"").lower():
        items.append({"where": "user-crontab", "user": "current", "text": ""})
    else:
        state = "unavailable"
        notes.append(f"crontab -l failed: {_err(r)}")
    for p in ["/etc/crontab"]:
        b = t.read_bytes(p)
        if b is not None:
            items.append({"where": p, "text": b.decode("utf-8", "replace")})
    ents, lr = t.list_tree("/etc/cron.d", timeout=30)
    for e in ents:
        if e["t"] == "f":
            b = t.read_bytes(e["p"])
            items.append({"where": e["p"], "text": b.decode("utf-8", "replace") if b is not None else None})
            if b is None:
                state = "unavailable"
                notes.append(f"cannot read {e['p']}")
    for d in ("hourly", "daily", "weekly", "monthly"):
        ents, _ = t.list_tree(f"/etc/cron.{d}", timeout=30)
        for e in ents:
            if e["t"] in "fl":
                items.append({"where": f"/etc/cron.{d}", "script": e["p"]})
    sp = t.run(["ls", "-A", "/var/spool/cron/crontabs"], timeout=30)
    if sp.ok:
        for name in sp.text().split():
            b = t.read_bytes(f"/var/spool/cron/crontabs/{name}")
            items.append({"where": "/var/spool/cron/crontabs", "user": name,
                          "text": b.decode("utf-8", "replace") if b is not None else None})
    else:
        notes.append("other users' crontabs not readable (needs root) - only the current user's is inventoried")
        state = "unavailable" if state == "ok" and t.exists("/var/spool/cron/crontabs") else state
    return _cat(state, items, "; ".join(notes) or None)


def d_systemd(t):
    if not t.which("systemctl"):
        return _cat("absent", note="systemctl not installed")
    items, notes, state = [], [], "ok"
    probes = [("system", "running-services", ["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager"]),
              ("system", "enabled-unit-files", ["systemctl", "list-unit-files", "--state=enabled", "--no-legend", "--plain", "--no-pager"]),
              ("system", "timers", ["systemctl", "list-timers", "--all", "--no-legend", "--plain", "--no-pager"]),
              ("user", "running-services", ["systemctl", "--user", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager"]),
              ("user", "enabled-unit-files", ["systemctl", "--user", "list-unit-files", "--state=enabled", "--no-legend", "--plain", "--no-pager"]),
              ("user", "timers", ["systemctl", "--user", "list-timers", "--all", "--no-legend", "--plain", "--no-pager"])]
    for scope, what, argv in probes:
        r = t.run(argv, timeout=60)
        if r.ok:
            items.append({"scope": scope, "what": what, "lines": [l for l in r.text().splitlines() if l.strip()]})
        else:
            state = "unavailable"
            notes.append(f"{scope} {what}: {_err(r)}")
    return _cat(state, items, "; ".join(notes) or None)


def d_ports(t):
    if not t.which("ss"):
        return _cat("absent", note="ss not installed")
    r = t.run(["ss", "-H", "-tulnp"], timeout=30)
    if not r.ok:
        return _cat("unavailable", note=f"ss failed: {_err(r)}")
    items = [{"line": l} for l in r.text().splitlines() if l.strip()]
    note = None
    if any("users:" not in i["line"] for i in items):
        note = "some listeners show no owning process (needs root to see other users' processes)"
    return _cat("ok", items, note)


def _find_named(t, roots, argv_extra, timeout=900):
    out = []
    for root in roots:
        r = t.run(["find", root, "-xdev", *argv_extra, "-print0"], timeout=timeout)
        if r.timed_out:
            raise ItemTimeout(f"find in {root} exceeded {timeout}s")
        out += [x.decode("utf-8", "surrogateescape") for x in r.out.split(b"\0") if x]
    return out


def d_git(t, roots):
    if not t.which("git"):
        # repos might still exist; find them by directory and record the coverage gap
        repos = _find_named(t, roots, ["-type", "d", "-name", ".git"])
        if repos:
            return _cat("unavailable", [{"path": p[:-5], "detail": "git not installed; state not read"} for p in repos],
                        "git is not installed but repositories exist")
        return _cat("absent", note="git not installed and no .git directories found")
    items, notes = [], []
    dots = _find_named(t, roots, ["(", "-name", "node_modules", "-o", "-name", ".cache", ")", "-prune", "-o",
                                  "(", "-name", ".git", ")"])
    for dot in sorted(set(dots)):
        if not dot.endswith("/.git"):
            continue
        repo = dot[:-5]
        g = ["git", "-c", "safe.directory=*", "-C", repo]
        head = t.run(g + ["rev-parse", "HEAD"], timeout=30)
        branch = t.run(g + ["rev-parse", "--abbrev-ref", "HEAD"], timeout=30)
        remotes = t.run(g + ["remote", "-v"], timeout=30)
        status = t.run(g + ["status", "--porcelain=v1", "--untracked-files=all"], timeout=120)
        refs = t.run(g + ["for-each-ref", "--format=%(refname) %(objectname)"], timeout=60)
        stash = t.run(g + ["stash", "list"], timeout=30)
        entry = {"path": repo,
                 "head": head.text().strip() if head.ok else None,
                 "branch": branch.text().strip() if branch.ok else None,
                 "remotes": sorted(set(_redact(l) for l in remotes.text().splitlines())) if remotes.ok else None,
                 "refs": sorted(refs.text().splitlines()) if refs.ok else None,
                 "dirty_files": len(status.text().splitlines()) if status.ok else None,
                 "stashes": len(stash.text().splitlines()) if stash.ok else None}
        if not all(x.ok or (x is head) for x in (branch, remotes, status, refs)):
            entry["error"] = "one or more git queries failed (ownership/corruption?)"
            notes.append(f"{repo}: git queries failed")
        if head.ok is False and refs.ok and refs.text().strip():
            entry["error"] = "HEAD unresolved but refs exist"
        items.append(entry)
    return _cat("unavailable" if notes else "ok", items, "; ".join(notes) or None)


def d_databases(t, roots):
    items, notes, state = [], [], "ok"
    # sqlite: by name, then confirmed by magic header (a name alone proves nothing)
    argv = ["-type", "f", "("]
    for i, pat in enumerate(SQLITE_NAMES):
        if i:
            argv.append("-o")
        argv += ["-name", pat]
    argv.append(")")
    cands = _find_named(t, roots, argv)
    for p in sorted(set(cands)):
        r = t.run(["head", "-c", "16", "--", p], timeout=30)
        if r.ok and r.out == b"SQLite format 3\x00":
            st = t.stat(p) or {}
            items.append({"engine": "sqlite", "path": p, "size": st.get("size"),
                          "wal_present": t.exists(p + "-wal"), "shm_present": t.exists(p + "-shm"),
                          "vector_store": p.rsplit("/", 1)[-1] == "chroma.sqlite3"})
    # server engines: presence of binaries and listeners is evidence, not proof - recorded as such
    for tool in ("psql", "pg_lsclusters", "mysql", "redis-cli", "mongod", "qdrant"):
        if t.which(tool):
            items.append({"engine": tool, "detail": "client/server binary present; data dir not enumerated (manual)"})
    for d in ("/var/lib/postgresql", "/var/lib/mysql", "/var/lib/redis", "/var/lib/qdrant", "/var/lib/mongodb"):
        if t.exists(d):
            items.append({"engine": "datadir", "path": d, "detail": "database data directory exists (manual)"})
    return _cat(state, items, "; ".join(notes) or None)


def d_filesystem(t, roots, exclude, mounts):
    entries, unscanned, errors = [], [], []
    real = [m for m in mounts if not m.get("pseudo")]
    for root in roots:
        if not t.exists(root):
            errors.append(f"root {root} does not exist")
            continue
        ents, r = t.list_tree(root, exclude=exclude)
        if r.rc not in (0, 1):     # find rc=1: some dirs unreadable
            errors.append(f"find {root}: {_err(r)}")
        elif r.rc == 1:
            errors.append(f"find {root}: some paths unreadable ({r.errtext()[:150]})")
        for e in ents:
            e["root"] = root
        entries += ents
        rn = root.rstrip("/") + "/"
        for m in real:
            tgt = m["target"]
            if tgt.startswith(rn) and tgt != root:
                unscanned.append({"mount": tgt, "fstype": m["fstype"], "source": m["source"], "under_root": root})
    # de-duplicate paths reached through two overlapping roots
    seen, out = set(), []
    for e in entries:
        if e["p"] in seen:
            continue
        seen.add(e["p"])
        out.append(e)
    return _cat("ok" if not errors else "unavailable", out, "; ".join(errors) or None,
                roots=list(roots), exclude=list(exclude), unscanned_mounts=unscanned)


# ---------------------------------------------------------------- stage entry
def run(t, host_label, roots=None, exclude=(), log=print):
    roots = list(roots) if roots else [r for r in DEFAULT_ROOTS if t.exists(r)]
    cats, coverage = {}, []

    def step(name, fn):
        log(f"[discover:{host_label}] {name} ...")
        try:
            cats[name] = fn()
        except ItemTimeout as e:
            cats[name] = _cat("unavailable", note=f"timed out: {e}")
        c = cats[name]
        log(f"[discover:{host_label}]   -> {c['status']} ({len(c['items'])} items)")
        if c["status"] == "unavailable":
            coverage.append({"category": name, "problem": c.get("note") or "probe failed"})

    step("containers", lambda: d_containers(t))
    step("volumes", lambda: d_volumes(t))
    step("cron", lambda: d_cron(t))
    step("systemd", lambda: d_systemd(t))
    step("ports", lambda: d_ports(t))
    step("git", lambda: d_git(t, roots))
    step("databases", lambda: d_databases(t, roots))
    step("filesystem", lambda: d_filesystem(t, roots, exclude, cats["volumes"]["items"]))
    idr = t.run(["id", "-un"], timeout=15)
    uid = t.run(["id", "-u"], timeout=15)
    body = {"probe_identity": {"user": idr.text().strip(), "uid": uid.text().strip()},
            "category_order": CATEGORY_ORDER, "roots": roots, "categories": cats, "coverage_errors": coverage}
    return body


def make_manifest(host_label, body):
    return M.make("discover", host=host_label, body=body, inputs=[])
