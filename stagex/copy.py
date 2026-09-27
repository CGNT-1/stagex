"""Stage 3: approve + copy.

`approve` records a human decision (a manifest of its own, bound to the plan's hash).
`copy` refuses to run without a plan AND a matching approval on disk. Then, for every item:

    hash source BEFORE -> transfer to a temp name -> hash destination -> hash source AFTER
    all three must be identical, or the item is FAILED (never assumed fine), the temp file is
    removed, and nothing is left at the final path. Only then is the temp renamed into place
    (no-clobber). Overwriting an existing destination file is not supported in v1.

Diverged items are never overwritten: an approved one is copied SIDE-BY-SIDE under
<dest-root>/_stagex_diverged/<timestamp>/... and the original destination file is left untouched.
"""
import getpass
import os
import socket
import sys
import time

from . import manifest as M
from .transport import make_transport, ItemTimeout, TransferError

DEFAULT_ITEM_TIMEOUT = 1200   # seconds: the 20-minute pattern


# ---------------------------------------------------------------- approve
def approve(plan_path, copy_missing=False, diverged=None, decide=None, accept_unproven=False, by=None, note=""):
    plan = M.require(plan_path, "plan", purpose="approval must be bound to a plan")
    b = plan["body"]
    decisions = {}
    ids = {i["id"]: i for i in b["items"]}
    if diverged not in (None, "side-by-side", "skip"):
        raise M.ManifestError("--diverged must be 'side-by-side' or 'skip'")
    for i in b["items"]:
        if i["tier"] == "diverged" and diverged:
            decisions[i["id"]] = diverged
        if i["tier"] == "reproducible" and not i.get("proven") and accept_unproven:
            decisions[i["id"]] = "accept-skip"
    for d in decide or []:
        if "=" not in d:
            raise M.ManifestError(f"--decide wants ID=ACTION, got {d!r}")
        k, v = d.split("=", 1)
        it = ids.get(k)
        if it is None:
            raise M.ManifestError(f"no item with id {k!r} in this plan")
        ok = {"diverged": ("side-by-side", "skip"), "reproducible": ("accept-skip",)}.get(it["tier"])
        if not ok or v not in ok:
            raise M.ManifestError(f"item {k} is tier '{it['tier']}': allowed decisions {ok or 'none'}, got {v!r}")
        decisions[k] = v
    undecided = [i["id"] for i in b["items"]
                 if (i["tier"] == "diverged" or (i["tier"] == "reproducible" and not i.get("proven"))) and i["id"] not in decisions]
    body = {"plan_sha256": M.sha256_file(plan_path), "copy_missing": bool(copy_missing), "decisions": decisions,
            "undecided_ids": undecided, "approved_by": by or f"{getpass.getuser()}@{socket.gethostname()}", "note": note}
    m = M.make("approval", host=plan["host"], body=body, inputs=[M.ref(plan_path, plan)])
    return m


# ---------------------------------------------------------------- helpers
def _dst_root_for(dst, maps):
    best = None
    for s, d in maps:
        if dst == d or dst.startswith(d.rstrip("/") + "/"):
            if best is None or len(d) > len(best):
                best = d
    return best


def _fail(res, msg):
    res["status"], res["detail"] = "failed", msg
    return res


def _copy_file(st, dt, it, dst, timeout, res, mtime_from=None):
    src = it["src"]
    if dt.exists(dst):
        return _fail(res, f"destination path appeared since planning; refusing to overwrite: {dst}")
    parent = dst.rsplit("/", 1)[0]
    if not dt.mkdir_p(parent):
        return _fail(res, f"cannot create destination directory {parent}")
    tmp = f"{dst}.stagex-part.{it['id']}"
    dt.remove(tmp)
    h_before = st.sha256(src)
    res["src_sha256_before"] = h_before
    if h_before is None:
        return _fail(res, "cannot hash source (unreadable or missing)")
    try:
        st.transfer_to(src, dt, tmp, timeout)
    except ItemTimeout as e:
        dt.remove(tmp)
        return _fail(res, f"TIMEOUT: {e}")
    except TransferError as e:
        dt.remove(tmp)
        return _fail(res, f"transfer error: {e}")
    h_dest = dt.sha256(tmp)
    h_after = st.sha256(src)
    res["dst_sha256"], res["src_sha256_after"] = h_dest, h_after
    if h_dest is None or h_after is None:
        dt.remove(tmp)
        return _fail(res, "verification incomplete (could not hash destination or source-after); marked failed, not assumed good")
    if h_before != h_after:
        dt.remove(tmp)
        return _fail(res, "SOURCE CHANGED DURING COPY (before != after); nothing kept - quiesce the writer and re-run")
    if h_dest != h_before:
        dt.remove(tmp)
        return _fail(res, "DESTINATION HASH MISMATCH (corruption in transit); nothing kept")
    if not dt.rename_noclobber(tmp, dst):
        dt.remove(tmp)
        return _fail(res, "could not move verified temp into place (destination appeared?); nothing kept")
    dt.chmod(dst, it["mode"])
    dt.set_mtime(dst, it["mtime"])
    res["status"], res["detail"] = "verified", "3-way sha256 match (src-before = dst = src-after)"
    return res


def _copy_text(st, dt, it, timeout, res):
    dst = it["dst"]
    if dt.exists(dst):
        return _fail(res, f"destination path appeared since planning; refusing to overwrite: {dst}")
    r1 = st.run(it["probe"], timeout=60)
    if not r1.ok:
        return _fail(res, f"source probe failed: {r1.errtext()[:200]}")
    h1 = M.sha256_bytes(r1.out)
    res["src_sha256_before"] = h1
    if h1 != it["src_sha256"]:
        return _fail(res, "source text changed since the plan was made; re-run discover+plan")
    if not dt.mkdir_p(dst.rsplit("/", 1)[0]):
        return _fail(res, "cannot create destination directory")
    tmp = f"{dst}.stagex-part.{it['id']}"
    if not dt.write_bytes(tmp, r1.out):
        dt.remove(tmp)
        return _fail(res, "could not write destination temp")
    hd = dt.sha256(tmp)
    r2 = st.run(it["probe"], timeout=60)
    h2 = M.sha256_bytes(r2.out) if r2.ok else None
    res["dst_sha256"], res["src_sha256_after"] = hd, h2
    if not (h1 == hd == h2):
        dt.remove(tmp)
        return _fail(res, "3-way hash mismatch on captured text; nothing kept")
    if not dt.rename_noclobber(tmp, dst):
        dt.remove(tmp)
        return _fail(res, "could not move into place")
    res["status"], res["detail"] = "verified", "3-way sha256 match on captured text (reference copy only; not installed)"
    return res


def _refs_from_heads(text):
    out = set()
    for l in text.splitlines():
        parts = l.split(" ", 1)
        if len(parts) == 2 and parts[1] != "HEAD":
            out.add(f"{parts[1]} {parts[0]}")
    return out


def _copy_git(st, dt, it, timeout, res):
    repo, dst = it["src"], it["dst"]
    g = ["git", "-c", "safe.directory=*", "-C", repo]
    if dt.exists(dst):
        return _fail(res, f"bundle path already exists at destination; refusing to overwrite: {dst}")
    if not it.get("src_refs"):
        res["status"], res["detail"] = "skipped", "repository has no refs; nothing to bundle"
        return res
    r0 = st.run(g + ["for-each-ref", "--format=%(refname) %(objectname)"], timeout=60)
    if not r0.ok:
        return _fail(res, f"cannot read source refs: {r0.errtext()[:200]}")
    before = set(r0.text().splitlines())
    res["src_refs_before"] = sorted(before)
    if not dt.which("git"):
        return _fail(res, "git is not installed on the destination; cannot verify a bundle - marked failed")
    if not dt.mkdir_p(dst.rsplit("/", 1)[0]):
        return _fail(res, "cannot create destination directory")
    tmp = f"{dst}.stagex-part.{it['id']}"
    dt.remove(tmp)
    try:
        st.pipe_to(g + ["bundle", "create", "-", "--all"], dt, tmp, timeout)
    except ItemTimeout as e:
        dt.remove(tmp)
        return _fail(res, f"TIMEOUT: {e}")
    except TransferError as e:
        dt.remove(tmp)
        return _fail(res, f"bundle transfer error: {e}")
    v = dt.run(["git", "bundle", "verify", tmp], timeout=timeout)
    lh = dt.run(["git", "bundle", "list-heads", tmp], timeout=120)
    r1 = st.run(g + ["for-each-ref", "--format=%(refname) %(objectname)"], timeout=60)
    after = set(r1.text().splitlines()) if r1.ok else None
    got = _refs_from_heads(lh.text()) if lh.ok else None
    res["dst_refs"] = sorted(got) if got is not None else None
    res["src_refs_after"] = sorted(after) if after is not None else None
    if not v.ok or got is None:
        dt.remove(tmp)
        return _fail(res, f"bundle did not verify at destination: {v.errtext()[:200]}")
    if after is None or before != after:
        dt.remove(tmp)
        return _fail(res, "SOURCE REFS CHANGED DURING BUNDLE (before != after); nothing kept - re-run")
    if got != before:
        dt.remove(tmp)
        return _fail(res, "BUNDLE REFS != SOURCE REFS (ref-triple check failed); nothing kept")
    if not dt.rename_noclobber(tmp, dst):
        dt.remove(tmp)
        return _fail(res, "could not move into place")
    res["status"], res["detail"] = "verified", f"bundle verified; {len(got)} refs match source before and after"
    return res


# ---------------------------------------------------------------- copy
def run(plan_path, approval_path, item_timeout=DEFAULT_ITEM_TIMEOUT, cutoff_minutes=None,
        resume_path=None, log=print, confirm=input):
    plan = M.require(plan_path, "plan", purpose="copy executes a plan")
    appr = M.require(approval_path, "approval", purpose="copy needs a recorded human approval")
    if appr["body"]["plan_sha256"] != M.sha256_file(plan_path):
        raise M.StageRefusal("REFUSING: the approval was made for a different plan file (hash mismatch)")
    pb, ab = plan["body"], appr["body"]
    st, dt = make_transport(pb["source_host"]), make_transport(pb["dest_host"])
    done = {}
    inputs = [M.ref(plan_path, plan), M.ref(approval_path, appr)]
    if resume_path:
        prev = M.require(resume_path, "copy", purpose="--resume")
        if prev["inputs"][0]["sha256"] != inputs[0]["sha256"]:
            raise M.StageRefusal("REFUSING: --resume copy manifest belongs to a different plan")
        done = {r["id"]: r for r in prev["body"]["results"] if r["status"] == "verified"}
        inputs.append(M.ref(resume_path, prev))
    ts = M.utc_stamp()
    maps = [tuple(m) for m in pb["maps"]]
    results, t_start = [], time.time()
    aborted = None
    todo = []
    for i in pb["items"]:
        if i["tier"] == "missing" and i["kind"] in ("file", "dir", "symlink", "text-capture", "git"):
            todo.append((i, "copy" if ab["copy_missing"] else None))
        elif i["tier"] == "diverged":
            todo.append((i, ab["decisions"].get(i["id"])))
    # dirs first (shallow to deep) so files land in existing directories
    todo.sort(key=lambda x: (0 if x[0]["kind"] == "dir" else 1, len(x[0]["src"] or "")))
    log(f"[copy] {len(todo)} candidate item(s); per-item timeout {item_timeout}s"
        + (f"; overall cutoff {cutoff_minutes} min" if cutoff_minutes else ""))
    for n, (it, act) in enumerate(todo, 1):
        res = {"id": it["id"], "kind": it["kind"], "tier": it["tier"], "src": it["src"], "dst": it.get("dst"), "action": act}
        if it["id"] in done:
            res.update(status="verified", detail="carried over from a previous verified copy run (--resume)")
            results.append(res); continue
        if act is None:
            res.update(status="skipped", detail="no approval decision recorded for this item" if it["tier"] == "diverged"
                       else "copy_missing was not approved")
            results.append(res); continue
        if act == "skip":
            res.update(status="skipped", detail="human decided: skip")
            results.append(res); continue
        if aborted:
            res.update(status="not_attempted", detail=aborted); results.append(res); continue
        if cutoff_minutes and (time.time() - t_start) > cutoff_minutes * 60:
            log(f"[copy] CUTOFF of {cutoff_minutes} min reached after {n-1} item(s).")
            go = False
            if sys.stdin is not None and sys.stdin.isatty():
                try:
                    go = confirm("Continue past the cutoff? type 'yes' to continue: ").strip().lower() == "yes"
                except EOFError:  # a tty with nothing behind it (e.g. CI pseudo-tty): no answer means abort
                    go = False
            if not go:
                aborted = f"stopped at the {cutoff_minutes}-minute cutoff without confirmation"
                res.update(status="not_attempted", detail=aborted); results.append(res); continue
            cutoff_minutes = None
        t0 = time.time()
        try:
            dst = it.get("dst")
            if act == "side-by-side":
                root = _dst_root_for(dst, maps) or maps[0][1]
                dst = f"{root.rstrip('/')}/_stagex_diverged/{ts}{dst[len(root.rstrip('/')):]}"
                res["dst"] = dst
            k = it["kind"]
            if k == "dir":
                if dt.mkdir_p(dst, it["mode"]):
                    res.update(status="verified", detail="directory created")
                else:
                    _fail(res, "mkdir failed")
            elif k == "symlink":
                dt.mkdir_p(dst.rsplit("/", 1)[0])
                if dt.exists(dst):
                    _fail(res, "destination appeared since planning; refusing to overwrite")
                elif dt.symlink(it["link"], dst) and dt.readlink(dst) == it["link"]:
                    res.update(status="verified", detail="link created and read back equal")
                else:
                    _fail(res, "symlink creation/readback failed")
            elif k == "file":
                _copy_file(st, dt, it, dst, item_timeout, res)
            elif k == "text-capture":
                _copy_text(st, dt, it, item_timeout, res)
            elif k == "git":
                _copy_git(st, dt, it, item_timeout, res)
            else:
                res.update(status="skipped", detail=f"kind {k} has no copy handler")
        except Exception as e:      # never let one item's bug look like success
            _fail(res, f"unexpected error: {type(e).__name__}: {e}")
        res["seconds"] = round(time.time() - t0, 1)
        results.append(res)
        log(f"[copy] {n}/{len(todo)} {res['status'].upper():<9} {it['kind']:<12} {it['src']}  {res.get('detail','')[:90]}")
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    body = {"plan_sha256": inputs[0]["sha256"], "approval_sha256": inputs[1]["sha256"], "diverged_dir_stamp": ts,
            "item_timeout_s": item_timeout, "aborted": aborted, "counts": counts, "results": results}
    return M.make("copy", host=pb["dest_host"], body=body, inputs=inputs)
