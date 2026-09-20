"""Stage 2: plan. Classify every discovered item against the destination by HASH, never name+size.

Tiers (in the order a human must look at them):
    diverged     same path, different content (or different type). Loud. Never auto-resolved.
    missing      absent at destination. Must copy.
    manual       things this tool will not move (containers, volumes, services, DB servers,
                 live SQLite). Listed so they cannot be forgotten, with a suggested command.
    reproducible caches/venvs/node_modules/build output. Skippable ONLY when a regeneration
                 recipe (lockfile) exists on disk; otherwise flagged UNPROVEN and held for a human.
    unsupported  sockets/fifos/devices - cannot be copied as files.
    unmapped     source paths under no --map root. Counted, never silently dropped.
    identical    hash match at both ends. Skip. (Listed with the hash that proves it.)
"""
import hashlib
import os

from . import manifest as M
from .transport import make_transport, ItemTimeout

TIER_ORDER = ["diverged", "missing", "manual", "reproducible", "unsupported", "unmapped", "identical"]
CACHE_DIRS = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".cache"}
NODE_LOCKS = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json")
PY_LOCKS = ("poetry.lock", "Pipfile.lock", "uv.lock", "pdm.lock")


def item_id(kind, path):
    return hashlib.sha256((kind + "\0" + path).encode("utf-8", "surrogateescape")).hexdigest()[:10]


def _parse_maps(maps):
    out = []
    for m in maps:
        if "=" not in m:
            raise M.ManifestError(f"--map must be SRC=DEST, got {m!r}")
        s, d = m.split("=", 1)
        out.append((s.rstrip("/") or "/", d.rstrip("/") or "/"))
    out.sort(key=lambda x: -len(x[0]))
    return out


def _map_path(p, maps):
    for s, d in maps:
        if p == s:
            return d
        if s == "/" or p.startswith(s + "/"):
            return (d + p[len(s):]) if s != "/" else (d + p)
    return None


def _ancestors(p):
    while True:
        p = os.path.dirname(p)
        yield p
        if p in ("", "/"):
            return


def _reproducible_roots(entries):
    """{root_path: recipe|None}. Outermost roots only."""
    paths = {e["p"]: e for e in entries}
    dirs = {p for p, e in paths.items() if e["t"] == "d"}
    names_in = {}
    for p in paths:
        names_in.setdefault(os.path.dirname(p), set()).add(os.path.basename(p))
    roots = {}
    for d in dirs:
        base = os.path.basename(d)
        parent = os.path.dirname(d)
        sib = names_in.get(parent, set())
        recipe, kind = None, None
        if base == "node_modules":
            kind = "node_modules"
            for l in NODE_LOCKS:
                if l in sib:
                    recipe = {"manifest": f"{parent}/{l}", "cmd": "npm ci  (or the lockfile's own tool)"}
                    break
        elif "pyvenv.cfg" in names_in.get(d, set()):
            kind = "python-venv"
            for l in PY_LOCKS:
                if l in sib:
                    recipe = {"manifest": f"{parent}/{l}", "cmd": "recreate venv, install from lockfile"}
                    break
            if recipe is None:
                reqs = sorted(n for n in sib if n.startswith("requirements") and n.endswith(".txt"))
                if reqs:
                    recipe = {"manifest": f"{parent}/{reqs[0]}", "cmd": "python -m venv && pip install -r " + reqs[0]}
        elif base in CACHE_DIRS:
            kind = "cache"
            recipe = {"manifest": None, "cmd": "regenerated automatically on use"}
        elif base == "target" and "Cargo.toml" in sib:
            kind = "cargo-target"
            if "Cargo.lock" in sib:
                recipe = {"manifest": f"{parent}/Cargo.lock", "cmd": "cargo build"}
        if kind:
            roots[d] = {"reproducible_kind": kind, "recipe": recipe}
    # keep outermost only
    out = {}
    for d in sorted(roots, key=len):
        if any(a in out for a in _ancestors(d)):
            continue
        out[d] = roots[d]
    return out


def _group_of(p, groups):
    if p in groups:
        return p
    for a in _ancestors(p):
        if a in groups:
            return a
    return None


MANUAL_HINTS = {
    "container": "Recreate from its image + compose/run config; do not copy the container filesystem. Note its volumes/bind mounts below.",
    "docker-volume": "docker run --rm -v VOL:/v -v $PWD:/out alpine tar czf /out/VOL.tgz -C /v .   then hash both ends",
    "systemd": "Copy the unit files (listed in /etc/systemd/system or ~/.config/systemd/user) and re-enable on the new host.",
    "ports": "Listening services must be re-established on the new host; note which are public.",
    "database-server": "Use the engine's own dump/replication tooling (pg_dump/pg_basebackup, redis SAVE, ...); never copy live data dirs.",
    "sqlite-live": "Writer active (WAL/SHM present): stop the writer, or `sqlite3 SRC \".backup DEST\"`, then re-run discover+plan.",
}


def build(source_manifest, source_path, dest_host, maps, meta_dir=None, hash_timeout=3600, log=print):
    body_src = source_manifest["body"]
    src_host = source_manifest["host"]
    st = make_transport(src_host)
    dt = make_transport(dest_host)
    maps = _parse_maps(maps)
    if not maps:
        raise M.StageRefusal("REFUSING: at least one --map SRC=DEST is required; the plan will not guess where things go")
    meta_dir = (meta_dir or (maps[0][1] + "/_stagex_meta")).rstrip("/")
    cats = body_src["categories"]
    items = []
    ident_dirs = 0

    def add(kind, tier, src=None, dst=None, **kw):
        it = {"id": item_id(kind, src or dst or str(len(items))), "kind": kind, "tier": tier, "src": src, "dst": dst}
        it.update(kw)
        items.append(it)
        return it

    # ---- 1. structure items (from the non-filesystem categories) ------------------
    for c in cats["containers"]["items"]:
        if c.get("kind") == "volume":
            add("docker-volume", "manual", src=f"{c['engine']}:volume:{c['name']}", detail=c, suggest=MANUAL_HINTS["docker-volume"])
        else:
            add("container", "manual", src=f"{c['engine']}:container:{(c.get('names') or c['id'][:12])}", detail=c, suggest=MANUAL_HINTS["container"])
    for what in cats["systemd"]["items"]:
        add("systemd", "manual", src=f"systemd:{what['scope']}:{what['what']}",
            detail={"count": len(what["lines"]), "lines": what["lines"]}, suggest=MANUAL_HINTS["systemd"])
    if cats["ports"]["items"]:
        add("ports", "manual", src="ports:listening", detail={"count": len(cats["ports"]["items"]),
            "lines": [i["line"] for i in cats["ports"]["items"]]}, suggest=MANUAL_HINTS["ports"])
    live_db = set()
    for d in cats["databases"]["items"]:
        if d.get("engine") == "sqlite":
            if d.get("wal_present") or d.get("shm_present"):
                live_db.update([d["path"], d["path"] + "-wal", d["path"] + "-shm"])
                add("sqlite-live", "manual", src=d["path"], detail=d, suggest=MANUAL_HINTS["sqlite-live"])
        else:
            add("database-server", "manual", src=f"db:{d.get('engine')}:{d.get('path', '')}", detail=d, suggest=MANUAL_HINTS["database-server"])

    # ---- 2. text captures (cron): compared by hash of the captured text ------------
    for c in cats["cron"]["items"]:
        text = c.get("text")
        if not text or not text.strip():
            continue
        where = c["where"] + (":" + c["user"] if c.get("user") else "")
        slug = where.strip("/").replace("/", "_").replace(":", "_")
        dst = f"{meta_dir}/cron_{slug}.txt"
        probe = ["crontab", "-l"] if c["where"] == "user-crontab" else ["cat", "--", c["where"] if c["where"].startswith("/etc/cron.d") or c["where"] == "/etc/crontab" else c["where"]]
        if c["where"] == "/var/spool/cron/crontabs":
            probe = ["cat", "--", f"/var/spool/cron/crontabs/{c['user']}"]
        shash = M.sha256_bytes(text.encode("utf-8"))
        it = add("text-capture", "missing", src=f"cron:{where}", dst=dst, size=len(text.encode()),
                 src_sha256=shash, probe=probe, note="captured text is written to the destination for reference; it is NEVER installed as a live crontab")
        dh = dt.sha256(dst) if dt.exists(dst) else None
        it["dst_sha256"] = dh
        if dh is None:
            it["reason"] = "not present at destination"
        elif dh == shash:
            it["tier"], it["reason"] = "identical", "hash match"
        else:
            it["tier"], it["reason"] = "diverged", "destination capture differs from source capture"

    # ---- 3. git repos --------------------------------------------------------------
    repo_paths = []
    for g in cats["git"]["items"]:
        repo = g["path"]
        repo_paths.append(repo)
        dst_repo = _map_path(repo, maps)
        if dst_repo is None:
            add("git", "unmapped", src=repo, reason="no --map covers this repository", detail=g)
            continue
        bundle_dst = f"{meta_dir}/git/{item_id('git', repo)}_{os.path.basename(repo) or 'repo'}.bundle"
        it = add("git", "missing", src=repo, dst=bundle_dst, dst_repo=dst_repo, detail=g,
                 src_refs=g.get("refs"), head=g.get("head"),
                 note="bundle is written to the destination; restore with: git clone BUNDLE DIR (or git init + git fetch BUNDLE '+refs/*:refs/*')")
        if g.get("error") or g.get("refs") is None:
            it["tier"], it["reason"] = "manual", "git state could not be read at discovery; " + (g.get("error") or "")
            it["suggest"] = "Fix repository access (safe.directory / ownership / corruption) and re-run discover"
            continue
        if g.get("dirty_files"):
            it["warn"] = f"{g['dirty_files']} uncommitted/untracked path(s): the bundle holds COMMITTED history only; working-tree files are copied as ordinary files"
        if g.get("stashes"):
            it["warn2"] = f"{g['stashes']} stash entr(y/ies): stashes are refs/stash and ARE bundled only if included in refs"
        # destination: is there already a repo at the mapped path?
        if dt.exists(dst_repo + "/.git") or dt.exists(dst_repo + "/HEAD"):
            r = dt.run(["git", "-c", "safe.directory=*", "-C", dst_repo, "for-each-ref", "--format=%(refname) %(objectname)"], timeout=60)
            if r.ok:
                drefs = sorted(r.text().splitlines())
                it["dst_refs"] = drefs
                if drefs == sorted(g["refs"]):
                    it["tier"], it["reason"] = "identical", "every ref name and commit hash matches"
                else:
                    it["tier"], it["reason"] = "diverged", "destination repo exists with different refs/commits"
                continue
        it["reason"] = "no repository at destination"

    # ---- 4. filesystem -------------------------------------------------------------
    fs = cats["filesystem"]
    entries = fs["items"]
    groups = _reproducible_roots(entries)
    group_acc = {}
    unmapped = {}
    unsupported = []
    src_files, src_links, dst_needed_roots = [], [], set()
    repo_set = set(repo_paths)
    git_prefixes = tuple(r + "/.git" for r in repo_set)
    live_prefixes = live_db

    plan_entries = []
    for e in entries:
        p = e["p"]
        if git_prefixes and (p in git_prefixes or p.startswith(tuple(x + "/" for x in git_prefixes))):
            continue                       # folded into the git item
        if p in live_prefixes:
            continue                       # folded into the sqlite-live manual item
        g = _group_of(p, groups)
        if g is not None:
            a = group_acc.setdefault(g, {"n": 0, "bytes": 0})
            a["n"] += 1
            a["bytes"] += e["s"] if e["t"] == "f" else 0
            continue
        dp = _map_path(p, maps)
        if dp is None:
            u = unmapped.setdefault(e.get("root", "?"), {"n": 0, "bytes": 0})
            u["n"] += 1
            u["bytes"] += e["s"] if e["t"] == "f" else 0
            continue
        if e["t"] in ("f", "l", "d"):
            plan_entries.append((e, dp))
        else:
            unsupported.append((e, dp))

    for g, a in sorted(groups.items()):
        acc = group_acc.get(g, {"n": 0, "bytes": 0})
        info = groups[g]
        proven = info["recipe"] is not None
        add("reproducible", "reproducible", src=g, detail={"files": acc["n"], "bytes": acc["bytes"]},
            reproducible_kind=info["reproducible_kind"], recipe=info["recipe"], proven=proven,
            reason=("safe to skip: regeneration recipe present on disk" if proven
                    else "UNPROVEN: no lockfile/requirements found beside it - cannot be shown to be regenerable; needs a human decision"))
    for root, u in sorted(unmapped.items()):
        add("unmapped-root", "unmapped", src=root, detail=u, reason="no --map covers this discovered root; these paths were NOT compared or copied")
    for e, dp in unsupported:
        add("special", "unsupported", src=e["p"], dst=dp, reason=f"file type '{e['t']}' (socket/fifo/device) cannot be copied")

    # destination listing per mapped dest root actually used
    dst_index = {}
    seen_roots = set()
    for s, d in maps:
        if d in seen_roots:
            continue
        seen_roots.add(d)
        if dt.exists(d):
            log(f"[plan] listing destination {d} ...")
            ents, _ = dt.list_tree(d)
            for de in ents:
                dst_index[de["p"]] = de

    to_hash_src, to_hash_dst, pairs = [], [], []
    for e, dp in plan_entries:
        de = dst_index.get(dp)
        base = {"src": e["p"], "dst": dp, "size": e["s"], "mode": e["o"], "mtime": e["m"]}
        if e["t"] == "d":
            if de is None:
                add("dir", "missing", reason="directory absent at destination", **base)
            elif de["t"] != "d":
                add("dir", "diverged", reason=f"destination is type '{de['t']}', source is a directory", **base)
            else:
                ident_dirs += 1
            continue
        if e["t"] == "l":
            if de is None:
                add("symlink", "missing", link=e["l"], reason="absent at destination", **base)
            elif de["t"] == "l" and de["l"] == e["l"]:
                add("symlink", "identical", link=e["l"], reason="same link target", **base)
            else:
                add("symlink", "diverged", link=e["l"], dst_type=de["t"], dst_link=de.get("l"), reason="destination differs from source link", **base)
            continue
        # regular file
        if de is None:
            add("file", "missing", reason="absent at destination", **base)
        elif de["t"] != "f":
            add("file", "diverged", dst_type=de["t"], reason=f"destination is type '{de['t']}', source is a regular file", **base)
        else:
            it = add("file", "identical", reason="pending hash", **base)
            to_hash_src.append(e["p"]); to_hash_dst.append(dp); pairs.append(it)

    if pairs:
        log(f"[plan] hashing {len(pairs)} file(s) present at BOTH ends (source, then destination) ...")
        sh = st.sha256_many(to_hash_src, timeout=hash_timeout)
        dh = dt.sha256_many(to_hash_dst, timeout=hash_timeout)
        for it in pairs:
            s_h, d_h = sh.get(it["src"]), dh.get(it["dst"])
            it["src_sha256"], it["dst_sha256"] = s_h, d_h
            if s_h is None or d_h is None:
                it["tier"] = "diverged"
                it["reason"] = "UNVERIFIABLE: could not hash " + ("source" if s_h is None else "destination") + " - treated as diverged, never as identical"
            elif s_h == d_h:
                it["tier"], it["reason"] = "identical", "sha256 match (size not consulted)"
            else:
                it["tier"], it["reason"] = "diverged", "same path, DIFFERENT sha256" + (
                    " (sizes equal - a name+size check would have called this identical)" if it["size"] == (dst_index[it["dst"]]["s"]) else "")

    items.sort(key=lambda i: (TIER_ORDER.index(i["tier"]), i["kind"], i["src"] or ""))
    counts = {t: sum(1 for i in items if i["tier"] == t) for t in TIER_ORDER}
    counts["identical_dirs_not_listed"] = ident_dirs
    bytes_missing = sum(i.get("size") or 0 for i in items if i["tier"] == "missing" and i["kind"] == "file")
    body = {"source_host": src_host, "dest_host": dest_host, "maps": [list(m) for m in maps], "meta_dir": meta_dir,
            "discover_coverage_errors": body_src.get("coverage_errors", []),
            "unscanned_mounts": fs.get("unscanned_mounts", []),
            "counts": counts, "bytes_to_copy": bytes_missing, "items": items}
    return body


def summary_text(plan_manifest):
    b = plan_manifest["body"]
    L = []
    L.append(f"STAGEX PLAN  {plan_manifest['created_utc']}   {b['source_host']} -> {b['dest_host']}")
    L.append("maps: " + ", ".join(f"{s} => {d}" for s, d in b["maps"]))
    L.append("")
    cnt = b["counts"]
    L.append("counts: " + "  ".join(f"{t}={cnt[t]}" for t in TIER_ORDER) + f"  (identical dirs not listed: {cnt['identical_dirs_not_listed']})")
    L.append(f"bytes to copy (missing files): {b['bytes_to_copy']}")
    if b["discover_coverage_errors"]:
        L.append("")
        L.append("!! DISCOVERY COVERAGE ERRORS (categories that could not be fully inventoried):")
        for c in b["discover_coverage_errors"]:
            L.append(f"   - {c['category']}: {c['problem']}")
    if b["unscanned_mounts"]:
        L.append("")
        L.append("!! MOUNTS NOT SCANNED (find -xdev does not cross them) - their contents are NOT in this plan:")
        for m in b["unscanned_mounts"]:
            L.append(f"   - {m['mount']}  ({m['fstype']}, {m['source']})")
    for tier in TIER_ORDER:
        its = [i for i in b["items"] if i["tier"] == tier]
        if not its or tier == "identical":
            continue
        L.append("")
        banner = {"diverged": "!!!!  DIVERGED - SAME PATH, DIFFERENT CONTENT - HUMAN DECISION REQUIRED  !!!!"}.get(tier, tier.upper())
        L.append(f"=== {banner}  ({len(its)}) ===")
        for i in its:
            L.append(f"[{i['id']}] {i['kind']:<13} {i['src']}" + (f"  ->  {i['dst']}" if i.get("dst") else ""))
            if i.get("reason"):
                L.append(f"      {i['reason']}")
            if tier == "diverged" and i.get("src_sha256"):
                L.append(f"      src {i['src_sha256']}\n      dst {i.get('dst_sha256')}")
            for k in ("warn", "warn2", "suggest"):
                if i.get(k):
                    L.append(f"      {k}: {i[k]}")
            if i["tier"] == "reproducible" and i.get("recipe"):
                L.append(f"      recipe: {i['recipe']['cmd']}  [{i['recipe'].get('manifest')}]")
    L.append("")
    L.append(f"=== identical ({cnt['identical']}) : hash-verified equal, skipped ===")
    L.append("")
    L.append("Next: review the above, then `stagex approve <plan> ...` (a human decision), then `stagex copy`.")
    return "\n".join(L) + "\n"
