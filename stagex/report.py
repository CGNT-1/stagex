"""Stage 5: report. A human-readable account of what is confirmed safe, what was skipped and why,
and what still needs a person. Deterministic: every line is derived from the manifests.

The only natural-language generation is the OPTIONAL --narrator-cmd hook: the finished deterministic
report is piped to that command and its stdout is appended under a heading that says it is
non-authoritative. The narrator can never alter the report body above it.
"""
import subprocess

from . import manifest as M

STAGE_ORDER = ["discover", "plan", "approval", "copy", "verify"]


def _fmt_bytes(n):
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


def collect(paths):
    """Load every manifest, verifying each one's chain. Returns list of (path, manifest)."""
    out = []
    for p in paths:
        m = M.load(p)
        M.verify_chain(m, p)     # raises StageRefusal if any recorded input drifted on disk
        out.append((p, m))
    return out


def build_text(loaded):
    by = {}
    for p, m in loaded:
        by.setdefault(m["stage"], []).append((p, m))
    latest = {s: sorted(v, key=lambda x: x[1]["created_utc"])[-1] for s, v in by.items()}
    L = []
    verify = latest.get("verify")
    verdict = "NOT VERIFIED"
    if verify and not verify[1]["skipped"]:
        verdict = verify[1]["body"]["verdict"]
    L.append("# STAGEX REPORT")
    L.append("")
    L.append(f"**Verdict: {verdict}**")
    if verdict == "OPEN_ITEMS":
        L.append("Every approved copy is confirmed, but items remain that need a human decision (see next sections). This is NOT 'done'.")
    if verdict == "NOT VERIFIED":
        L.append("No verify stage ran. Nothing below counts as confirmed at the destination until `stagex verify` has run.")
    L.append("")
    L.append("## Stage chain")
    for s in STAGE_ORDER:
        for p, m in sorted(by.get(s, []), key=lambda x: x[1]["created_utc"]):
            tag = f"SKIPPED - reason: {m['skip_reason']}" if m["skipped"] else "ran"
            L.append(f"- {s:<9} {m['created_utc']}  {tag}  ({p}, body sha256 {m['body_sha256'][:16]}...)")
        if s not in by:
            L.append(f"- {s:<9} NEVER RUN (no manifest supplied)")

    skipped = [(p, m) for p, m in loaded if m["skipped"]]
    L.append("")
    L.append("## Skipped stages (recorded decisions)")
    if skipped:
        for p, m in skipped:
            L.append(f"- **{m['stage']}** skipped on {m['created_utc']}: {m['skip_reason']}")
    else:
        L.append("- none")

    pl = latest.get("plan")
    pb = pl[1]["body"] if pl and not pl[1]["skipped"] else None
    cp = latest.get("copy")
    cb = cp[1]["body"] if cp and not cp[1]["skipped"] else None
    ap = latest.get("approval")
    vb = verify[1]["body"] if verify and not verify[1]["skipped"] else None

    L.append("")
    L.append("## Needs a human decision")
    need = 0
    if vb and vb["blocking"]:
        L.append("### Blocking (why the verdict is INCOMPLETE)")
        for b in vb["blocking"]:
            L.append(f"- [{b['id']}] {b['src']}: {b['why']}")
            need += 1
    if pb:
        div = [i for i in pb["items"] if i["tier"] == "diverged"]
        if div:
            L.append("### Diverged: same path, different content (never auto-resolved)")
            decisions = ap[1]["body"]["decisions"] if ap and not ap[1]["skipped"] else {}
            for i in div:
                d = decisions.get(i["id"], "NO DECISION RECORDED")
                L.append(f"- [{i['id']}] {i['src']}  decision: **{d}**")
                L.append(f"    {i.get('reason')}")
                if i.get("src_sha256"):
                    L.append(f"    src {i['src_sha256']}\n    dst {i.get('dst_sha256')}")
                need += 1
        man = [i for i in pb["items"] if i["tier"] == "manual"]
        if man:
            L.append("### Manual: not moved by this tool")
            for i in man:
                L.append(f"- [{i['id']}] {i['kind']}: {i['src']}\n    how: {i.get('suggest')}")
                need += 1
        unp = [i for i in pb["items"] if i["tier"] == "reproducible" and not i.get("proven")]
        if unp:
            L.append("### Reproducible but UNPROVEN (no lockfile beside them)")
            decisions = ap[1]["body"]["decisions"] if ap and not ap[1]["skipped"] else {}
            for i in unp:
                L.append(f"- [{i['id']}] {i['src']}  ({i.get('reproducible_kind')}, {i['detail']['files']} files)  decision: **{decisions.get(i['id'], 'NO DECISION RECORDED')}**")
                need += 1
        for i in pb["items"]:
            if i["tier"] in ("unmapped", "unsupported"):
                L.append(f"- [{i['id']}] {i['tier']}: {i['src']} - {i.get('reason')}")
                need += 1
        for c in pb["discover_coverage_errors"]:
            L.append(f"- COVERAGE GAP in '{c['category']}': {c['problem']}")
            need += 1
        for m in pb["unscanned_mounts"]:
            L.append(f"- MOUNT NOT SCANNED: {m['mount']} ({m['fstype']})")
            need += 1
    if vb:
        extra = [o for o in vb["open"] if o["tier"] in ("coverage", "unscanned-mount") and not pb]
        for o in extra:
            L.append(f"- {o['tier']}: {o['src']}: {o['why']}")
            need += 1
    if need == 0:
        L.append("- nothing outstanding")

    L.append("")
    L.append("## Confirmed safe")
    if vb:
        L.append(f"- {vb['confirmed_count']} item(s) confirmed by the post-copy re-plan (hash-identical at the destination, or identical before and after).")
    else:
        L.append("- nothing is *confirmed* without a verify stage.")
    if cb:
        ok = [r for r in cb["results"] if r["status"] == "verified"]
        L.append(f"- copy stage: {len(ok)} item(s) verified with the 3-way check (source-before = destination = source-after).")

    L.append("")
    L.append("## Copy results")
    if cb:
        L.append("counts: " + ", ".join(f"{k}={v}" for k, v in sorted(cb["counts"].items())))
        if cb.get("aborted"):
            L.append(f"- ABORTED: {cb['aborted']}")
        for r in cb["results"]:
            if r["status"] in ("failed", "not_attempted"):
                L.append(f"- {r['status'].upper()}: [{r['id']}] {r['src']}: {r['detail']}")
        sk = [r for r in cb["results"] if r["status"] == "skipped"]
        for r in sk:
            L.append(f"- skipped: [{r['id']}] {r['src']}: {r['detail']}")
    else:
        L.append("- no copy stage ran")

    L.append("")
    L.append("## Skipped and why (plan tiers)")
    if pb:
        c = pb["counts"]
        L.append(f"- identical (hash match, skipped): {c['identical']} item(s) + {c['identical_dirs_not_listed']} directories")
        for i in pb["items"]:
            if i["tier"] == "reproducible" and i.get("proven"):
                L.append(f"- reproducible, skipped: {i['src']} ({i['reproducible_kind']}); regenerate with `{i['recipe']['cmd']}` from {i['recipe'].get('manifest')}")
    else:
        L.append("- no plan available")
    L.append("")
    L.append("_Everything above is derived mechanically from the manifests listed in the stage chain._")
    return "\n".join(L) + "\n"


def narrate(text, cmd, timeout=180):
    r = subprocess.run(cmd, input=text.encode(), shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if r.returncode != 0:
        return f"(narrator command failed rc={r.returncode}: {r.stderr.decode('utf-8','replace')[:200]})"
    return r.stdout.decode("utf-8", "replace")
