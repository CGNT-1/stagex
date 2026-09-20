"""Stage 4: verify. "Did anything change since I last checked?" - answered by re-doing the work.

Re-runs discovery on the SOURCE and planning against the DESTINATION after the copy, then diffs the
result against the original plan and the copy results. Nothing from the copy stage is taken on trust.

Verdict (three values, so "done" can never hide an unresolved item):
    COMPLETE     nothing blocking AND nothing open: every approved copy is hash-identical at the
                 destination, nothing drifted, nothing new at the source, no undecided/manual items.
    OPEN_ITEMS   nothing blocking, but items remain that need a human (diverged, manual, unproven
                 reproducible, unmapped, coverage gaps, unscanned mounts). Listed in `open`.
    INCOMPLETE   at least one blocking reason (failed/unattempted copy, drift, new source content).
"""
import os

from . import manifest as M
from . import discover as D
from . import plan as P
from .transport import make_transport


def _load_input(m, mpath, idx, stage):
    r = m["inputs"][idx]
    path = M._resolve(r["path"], os.path.dirname(os.path.abspath(mpath)))
    return path, M.require(path, stage, purpose="verify re-derives from the recorded chain")


def run(copy_path, workdir, hash_timeout=3600, log=print):
    cm = M.require(copy_path, "copy", purpose="verify checks a completed copy run")
    plan_path, plan = _load_input(cm, copy_path, 0, "plan")
    disc_path, disc = _load_input(plan, plan_path, 0, "discover")
    pb, cb = plan["body"], cm["body"]
    src_host = pb["source_host"]
    st = make_transport(src_host)
    os.makedirs(workdir, exist_ok=True)
    stamp = M.utc_stamp()

    log("[verify] re-running discovery on the source ...")
    fs = disc["body"]["categories"]["filesystem"]
    body = D.run(st, src_host, roots=disc["body"]["roots"], exclude=fs.get("exclude", []), log=log)
    dm = D.make_manifest(src_host, body)
    d2 = os.path.join(workdir, f"discover_{src_host}_{stamp}_verify.json")
    M.save(d2, dm)

    log("[verify] re-running planning against the destination ...")
    nb = P.build(dm, d2, pb["dest_host"], [f"{s}={d}" for s, d in pb["maps"]], meta_dir=pb["meta_dir"],
                 hash_timeout=hash_timeout, log=log)
    txt = P.summary_text(M.make("plan", host=src_host, body=nb))
    tp = os.path.join(workdir, f"plan_{stamp}_verify.txt")
    with open(tp, "w") as f:
        f.write(txt)
    nb["sidecars"] = [M.sidecar_ref(tp)]
    npm = M.make("plan", host=src_host, body=nb, inputs=[M.ref(d2, dm)])
    p2 = os.path.join(workdir, f"plan_{stamp}_verify.json")
    M.save(p2, npm)

    old = {i["id"]: i for i in pb["items"]}
    new = {i["id"]: i for i in nb["items"]}
    res = {r["id"]: r for r in cb["results"]}
    confirmed, blocking, open_items, notes = [], [], [], []

    for r in cb["results"]:
        if r["status"] == "failed":
            blocking.append({"id": r["id"], "src": r["src"], "why": f"copy FAILED: {r['detail']}"})
        elif r["status"] == "not_attempted":
            blocking.append({"id": r["id"], "src": r["src"], "why": f"copy NOT ATTEMPTED: {r['detail']}"})

    for iid, r in res.items():
        if r["status"] != "verified" or r["action"] == "side-by-side":
            continue
        n = new.get(iid)
        if n is None or n["tier"] == "identical":
            confirmed.append({"id": iid, "src": r["src"], "how": "re-planned after copy: now hash-identical"})
        else:
            blocking.append({"id": iid, "src": r["src"], "why": f"copy reported verified but re-plan now says '{n['tier']}': {n.get('reason')}"})

    for iid, o in old.items():
        if o["tier"] == "identical" and iid in new and new[iid]["tier"] != "identical":
            blocking.append({"id": iid, "src": o["src"], "why": f"DRIFT: was identical at plan time, now '{new[iid]['tier']}': {new[iid].get('reason')}"})
        elif o["tier"] == "identical":
            confirmed.append({"id": iid, "src": o["src"], "how": "identical at plan time and still identical"})
    for iid, n in new.items():
        if iid not in old and n["tier"] in ("missing", "diverged"):
            blocking.append({"id": iid, "src": n["src"], "why": f"NEW since the plan ({n['tier']}): the source changed after planning - re-plan and copy again"})
        elif iid not in old:
            notes.append(f"new item since plan ({n['tier']}): {n['src']}")
    for iid, o in old.items():
        n = new.get(iid)
        if n and o["tier"] in ("missing",) and o.get("src_sha256") and n.get("src_sha256") and o["src_sha256"] != n["src_sha256"]:
            blocking.append({"id": iid, "src": o["src"], "why": "source content changed since planning"})

    for n in new.values():
        rr = res.get(n["id"])
        if n["tier"] in ("diverged", "manual") or (n["tier"] == "reproducible" and not n.get("proven")) or n["tier"] in ("unmapped", "unsupported"):
            open_items.append({"id": n["id"], "tier": n["tier"], "kind": n["kind"], "src": n["src"], "why": n.get("reason") or n.get("suggest")})
    for c in nb["discover_coverage_errors"]:
        open_items.append({"id": "-", "tier": "coverage", "kind": c["category"], "src": c["category"], "why": c["problem"]})
    for m in nb["unscanned_mounts"]:
        open_items.append({"id": "-", "tier": "unscanned-mount", "kind": "mount", "src": m["mount"], "why": "find -xdev does not cross this mount"})

    # structural drift between the two discoveries (containers/services appearing or vanishing)
    def sig(cat_body, name):
        return sorted(json_key(i) for i in cat_body["categories"][name]["items"])
    for name in ("containers", "git", "databases"):
        a, b = sig(disc["body"], name), sig(dm["body"], name)
        if a != b:
            blocking.append({"id": "-", "src": name, "why": f"'{name}' inventory changed between discovery and now (something appeared, disappeared, or changed state)"})

    if blocking:
        verdict = "INCOMPLETE"
    elif open_items:
        verdict = "OPEN_ITEMS"
    else:
        verdict = "COMPLETE"
    vb = {"verdict": verdict, "blocking": blocking, "open": open_items, "confirmed_count": len(confirmed),
          "confirmed": confirmed, "notes": notes,
          "rediscovery": {"discover": d2, "plan": p2, "plan_summary": tp},
          "post_copy_counts": nb["counts"]}
    return M.make("verify", host=pb["dest_host"], body=vb,
                  inputs=[M.ref(copy_path, cm), M.ref(d2, dm), M.ref(p2, npm)])


def json_key(item):
    import json
    return json.dumps(item, sort_keys=True, default=str)
