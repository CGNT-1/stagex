# STAGEX v1

Staged, verified migration/backup tool. A checklist-enforcing script, not a model: each stage refuses to run
unless its required input exists on disk, unchanged, and no success is ever asserted except by an output file.
Python 3.9+, standard library only. Needs GNU coreutils/findutils on the hosts (and `git` for repo items).

License: MIT — see LICENSE.

    discover -> plan -> approve -> copy -> verify -> report

    python3 -m stagex --out RUN/ discover HOST --root /path [--root ...]      # HOST = local | ssh alias
    python3 -m stagex --out RUN/ plan RUN/discover_*.json DEST --map SRC=DEST [--map ...]
    python3 -m stagex --out RUN/ approve RUN/plan_*.json --copy-missing [--diverged side-by-side|skip] [--decide ID=ACTION] [--accept-unproven]
    python3 -m stagex --out RUN/ copy RUN/plan_*.json --approval RUN/approval_*.json [--timeout 1200] [--cutoff MIN] [--resume PREV_COPY.json]
    python3 -m stagex --out RUN/ verify RUN/copy_*.json
    python3 -m stagex --out RUN/ report RUN/*.json [--narrator-cmd CMD]

Any stage: `--skip-stage --reason "why"` (>= 8 chars) records the skip permanently; the report prints it.
Exit codes: 0 ok | 1 refusal/usage | 2 finished with failures or open items | 3 unexpected.

## What each stage guarantees
- **discover** - fixed order: containers, volumes/mounts, cron, systemd, ports, git, databases, *then* filesystem.
  A probe that cannot answer is a loud coverage error, never "none". Mounts that `find -xdev` skips are recorded.
- **plan** - classification by sha256 only (size is never consulted): `diverged` (loud, listed first), `missing`,
  `manual`, `reproducible` (skippable only with a lockfile/requirements beside it, else UNPROVEN), `unsupported`,
  `unmapped`, `identical`. Unhashable = diverged, never identical.
- **approve** - the human step. Copy will not run without an approval manifest bound to the plan's hash.
- **copy** - per item: hash source -> transfer to temp name -> hash destination -> hash source again; all equal or the
  item is FAILED and nothing is kept. Verified temp is renamed no-clobber. Overwrite does not exist in v1: approved
  diverged items land side-by-side under `<dest-root>/_stagex_diverged/<ts>/`. Per-item timeout; overall cutoff stops
  (prompting only on a TTY).
- **verify** - re-discovers the source and re-plans against the destination, diffs against the plan and copy results.
  Verdict: `COMPLETE` (nothing blocking, nothing open) | `OPEN_ITEMS` (copies confirmed, humans still owe decisions)
  | `INCOMPLETE` (failed copy, drift, or new source content since the plan).
- **report** - deterministic, derived from the manifests. `--narrator-cmd` output is appended as non-authoritative.

## Manifest chain
Every stage writes JSON with a body hash and the sha256 of each input it consumed. `require()` re-hashes the chain and
refuses on missing / wrong-stage / skipped / modified inputs.

## v1 limits (deliberate; each is listed in the plan as `manual`, never silently dropped)
Containers, docker volumes, systemd units, listening services, database servers and *live* SQLite (WAL/SHM present) are
inventoried but not moved. Git repos move as verified bundles (committed history; ref names+hashes checked before and after)
into `<meta-dir>/git/`; working-tree files move as ordinary files; restore with `git clone BUNDLE DIR`. Cron text is captured
as reference files, never installed. No ML, no autonomous plan->copy, no overwrite mode.

## CI status
CI runs on CircleCI (`.circleci/config.yml`): the test suite runs on every push and is currently passing. Latest builds: https://app.circleci.com/pipelines/github/CGNT-1/stagex

## Tests
    python3 -m unittest discover -s tests -v      # ~80s; traps: same-size-different-content, source changes mid-copy,
                                                  # corrupt transfer, unverifiable = failed, timeout, cutoff, no-clobber, drift
