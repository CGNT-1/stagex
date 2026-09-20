"""The JSON contract between stages.

Every stage writes one manifest. A manifest records:
  * which stage produced it and when,
  * the sha256 of every manifest/sidecar it consumed (its `inputs`),
  * a body whose own sha256 is stored, so tampering/corruption is detectable.

`require()` is what makes the pipeline structural: a stage cannot run unless its
required input exists on disk, is the right stage, is not a skipped stage, and
still hashes to what it did when it was written.
"""
import hashlib
import json
import os
import tempfile
import time

from . import __version__

SCHEMA = 1
TOOL = "stagex"


class ManifestError(Exception):
    """A manifest is corrupt, tampered with, or the wrong kind."""


class StageRefusal(ManifestError):
    """A stage refuses to run because a precondition is not met."""


def utc_stamp():
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


def utc_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path, bufsize=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(bufsize), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def body_hash(body):
    return sha256_bytes(_canonical(body).encode("ascii"))


def make(stage, *, host=None, body=None, inputs=None, skipped=False, skip_reason=None):
    m = {
        "stagex_schema": SCHEMA,
        "tool": TOOL,
        "tool_version": __version__,
        "stage": stage,
        "created_utc": utc_iso(),
        "host": host,
        "skipped": bool(skipped),
        "skip_reason": skip_reason,
        "inputs": list(inputs or []),
        "body": body if body is not None else {},
    }
    m["body_sha256"] = body_hash(m["body"])
    return m


def save(path, manifest):
    """Atomically write a manifest; returns the sha256 of the file as written."""
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".stagex-tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, sort_keys=True, ensure_ascii=True)
            f.write("\n")
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return sha256_file(path)


def load(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            m = json.load(f)
    except FileNotFoundError:
        raise ManifestError(f"manifest not found: {path}")
    except (ValueError, OSError) as e:
        raise ManifestError(f"manifest unreadable/corrupt: {path}: {e}")
    if not isinstance(m, dict) or m.get("tool") != TOOL or m.get("stagex_schema") != SCHEMA:
        raise ManifestError(f"not a stagex v{SCHEMA} manifest: {path}")
    if m.get("body_sha256") != body_hash(m.get("body", {})):
        raise ManifestError(f"manifest body hash mismatch (edited or corrupt): {path}")
    return m


def ref(path, manifest=None):
    """A reference to a consumed file: what a downstream stage records as an input."""
    ap = os.path.abspath(path)
    r = {"path": ap, "sha256": sha256_file(ap)}
    if manifest is not None:
        r["stage"] = manifest["stage"]
    return r


def sidecar_ref(path):
    ap = os.path.abspath(path)
    return {"path": ap, "sha256": sha256_file(ap)}


def _resolve(recorded_path, base_dir):
    if os.path.isfile(recorded_path):
        return recorded_path
    alt = os.path.join(base_dir, os.path.basename(recorded_path))
    return alt if os.path.isfile(alt) else recorded_path


def verify_chain(m, manifest_path):
    """Every input and sidecar this manifest recorded must still exist and hash the same."""
    base = os.path.dirname(os.path.abspath(manifest_path))
    problems = []
    refs = list(m.get("inputs", [])) + list(m.get("body", {}).get("sidecars", []))
    for r in refs:
        p = _resolve(r["path"], base)
        if not os.path.isfile(p):
            problems.append(f"missing on disk: {r['path']}")
        elif sha256_file(p) != r["sha256"]:
            problems.append(f"changed since it was consumed: {r['path']}")
    if problems:
        raise StageRefusal(
            f"{manifest_path}: upstream files are not what this manifest was built from -> "
            + "; ".join(problems))


def require(path, expect_stage, *, purpose="", forbid_skipped=True):
    """The gate. Returns the loaded manifest or raises StageRefusal."""
    if not path or not os.path.isfile(path):
        raise StageRefusal(
            f"REFUSING: required input does not exist on disk: {path!r}"
            + (f" (needed for: {purpose})" if purpose else ""))
    try:
        m = load(path)
    except ManifestError as e:
        raise StageRefusal(f"REFUSING: {e}")
    if m["stage"] != expect_stage:
        raise StageRefusal(
            f"REFUSING: {path} is a '{m['stage']}' manifest but a '{expect_stage}' manifest is required")
    if m["skipped"] and forbid_skipped:
        raise StageRefusal(
            f"REFUSING: the '{expect_stage}' stage was SKIPPED (reason recorded: {m['skip_reason']!r}); "
            f"a downstream stage cannot run on a skipped upstream stage")
    verify_chain(m, path)
    return m


def skip_manifest(stage, host, reason):
    if not reason or len(reason.strip()) < 8:
        raise StageRefusal(
            "REFUSING to skip a stage without a real --reason (at least 8 characters). "
            "A skip is a recorded decision, never a silent gap.")
    return make(stage, host=host, skipped=True, skip_reason=reason.strip(),
                body={"note": "stage skipped by explicit human decision"})
