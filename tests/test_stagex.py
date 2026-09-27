"""STAGEX tests. Every 'trap' from the night that motivated the tool has a test that fails if the tool regresses.

Run:  python3 -m unittest discover -s tests -v      (from ~/stagex)
Uses only the local machine (LocalTransport on temp dirs) plus fault-injecting subclasses.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from stagex import manifest as M, discover as D, plan as P, copy as C, verify as V, report as R, cli
from stagex.transport import LocalTransport, ItemTimeout

QUIET = lambda *a, **k: None


def w(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())


class Fixture(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="stagex_t.")
        self.S, self.D, self.O = (os.path.join(self.root, x) for x in ("src", "dst", "out"))
        os.makedirs(self.S); os.makedirs(self.D); os.makedirs(self.O)
        self.addCleanup(shutil.rmtree, self.root, True)

    # ---- stage helpers (API level, same calls the CLI makes)
    def discover(self, roots=None):
        body = D.run(LocalTransport(), "local", roots=roots or [self.S], log=QUIET)
        m = D.make_manifest("local", body)
        p = os.path.join(self.O, f"discover_{len(os.listdir(self.O))}.json")
        M.save(p, m)
        return p

    def plan(self, dpath=None, maps=None):
        dpath = dpath or self.discover()
        dm = M.require(dpath, "discover")
        body = P.build(dm, dpath, "local", maps or [f"{self.S}={self.D}"], log=QUIET)
        m = M.make("plan", host="local", body=body, inputs=[M.ref(dpath, dm)])
        p = os.path.join(self.O, f"plan_{len(os.listdir(self.O))}.json")
        M.save(p, m)
        return p, m

    def approve(self, plan_path, **kw):
        m = C.approve(plan_path, **kw)
        p = os.path.join(self.O, f"approval_{len(os.listdir(self.O))}.json")
        M.save(p, m)
        return p

    def copy(self, plan_path, appr_path, **kw):
        m = C.run(plan_path, appr_path, log=QUIET, **kw)
        p = os.path.join(self.O, f"copy_{len(os.listdir(self.O))}.json")
        M.save(p, m)
        return p, m

    def item(self, plan_m, src_suffix, kind=None):
        hits = [i for i in plan_m["body"]["items"] if i["src"] and i["src"].endswith(src_suffix) and (kind is None or i["kind"] == kind)]
        self.assertEqual(len(hits), 1, f"{src_suffix}: {hits}")
        return hits[0]


class TestManifestGate(Fixture):
    def test_missing_input_refused(self):
        with self.assertRaises(M.StageRefusal) as c:
            M.require(os.path.join(self.O, "nope.json"), "discover", purpose="x")
        self.assertIn("REFUSING", str(c.exception))

    def test_wrong_stage_refused(self):
        p = self.discover()
        with self.assertRaises(M.StageRefusal):
            M.require(p, "plan")

    def test_tampered_body_detected(self):
        p = self.discover()
        m = json.load(open(p))
        m["body"]["roots"] = ["/etc"]
        with open(p, "w") as f: json.dump(m, f)
        with self.assertRaises(M.StageRefusal):
            M.require(p, "discover")

    def test_upstream_changed_after_downstream_built(self):
        w(f"{self.S}/a", "1")
        dpath = self.discover()
        ppath, _ = self.plan(dpath)
        # rewrite discover (valid on its own, but no longer the file plan recorded)
        m = M.load(dpath); m["body"]["roots"] = list(m["body"]["roots"]) + ["/tmp"]; m["body_sha256"] = M.body_hash(m["body"])
        M.save(dpath, m)
        with self.assertRaises(M.StageRefusal) as c:
            M.require(ppath, "plan")
        self.assertIn("changed", str(c.exception).lower())

    def test_skip_needs_real_reason_and_blocks_downstream(self):
        with self.assertRaises(M.StageRefusal):
            M.skip_manifest("discover", "h", "no")
        sm = M.skip_manifest("discover", "h", "host is already destroyed")
        p = os.path.join(self.O, "skip.json"); M.save(p, sm)
        with self.assertRaises(M.StageRefusal) as c:
            M.require(p, "discover")
        self.assertIn("SKIPPED", str(c.exception))

    def test_cli_skip_flag_pair(self):
        rc = cli.main(["--out", self.O, "verify", "x.json", "--skip-stage", "--reason", "destination is offline tonight"])
        self.assertEqual(rc, 0)
        self.assertEqual(cli.main(["--out", self.O, "verify", "x.json", "--skip-stage"]), 1)      # no reason
        self.assertEqual(cli.main(["--out", self.O, "verify", "x.json", "--reason", "reason but no skip flag"]), 1)


class TestDiscover(Fixture):
    def test_order_and_states(self):
        body = D.run(LocalTransport(), "local", roots=[self.S], log=QUIET)
        self.assertEqual(list(body["categories"]), D.CATEGORY_ORDER)     # filesystem is LAST
        self.assertEqual(D.CATEGORY_ORDER[-1], "filesystem")
        for c in body["categories"].values():
            self.assertIn(c["status"], ("ok", "absent", "unavailable"))

    def test_unavailable_is_coverage_error_not_empty(self):
        class Broken(LocalTransport):
            def which(self, cmd):  # CI images may not ship iproute2; pretend ss exists so run() is reached
                return "/usr/bin/ss" if cmd == "ss" else super().which(cmd)

            def run(self, argv, **kw):
                if argv[:2] == ["ss", "-H"]:
                    from stagex.transport import Result
                    return Result(1, b"", b"permission denied")
                return super().run(argv, **kw)
        body = D.run(Broken(), "local", roots=[self.S], log=QUIET)
        self.assertEqual(body["categories"]["ports"]["status"], "unavailable")
        self.assertIn("ports", [c["category"] for c in body["coverage_errors"]])

    def test_git_remote_credentials_redacted(self):
        self.assertEqual(D._redact("https://user:ghp_SECRET@github.com/o/r.git"), "https://github.com/o/r.git")
        self.assertEqual(D._redact("git@github.com:o/r.git"), "git@github.com:o/r.git")

    def test_odd_filenames_survive(self):
        w(f"{self.S}/we ird\nname \"q\".txt", "x")
        body = D.run(LocalTransport(), "local", roots=[self.S], log=QUIET)
        self.assertTrue(any(e["p"].endswith('we ird\nname "q".txt') for e in body["categories"]["filesystem"]["items"]))

    def test_unscanned_mount_recorded(self):
        vols = D.d_volumes(LocalTransport())
        fake = [dict(m) for m in vols["items"]] + [{"target": self.S + "/mnt_x", "fstype": "ext4", "source": "/dev/sdz1", "options": "", "pseudo": False}]
        fs = D.d_filesystem(LocalTransport(), [self.S], [], fake)
        self.assertEqual([m["mount"] for m in fs["unscanned_mounts"]], [self.S + "/mnt_x"])


class TestPlan(Fixture):
    def test_same_size_different_content_is_diverged_not_identical(self):
        w(f"{self.S}/anvil.gguf", b"A" * 4096); w(f"{self.D}/anvil.gguf", b"B" * 4096)     # tonight's false positive
        w(f"{self.S}/same.txt", "same"); w(f"{self.D}/same.txt", "same")
        _, pm = self.plan()
        self.assertEqual(self.item(pm, "/anvil.gguf")["tier"], "diverged")
        self.assertIn("name+size", self.item(pm, "/anvil.gguf")["reason"])
        self.assertEqual(self.item(pm, "/same.txt")["tier"], "identical")

    def test_missing_symlink_and_type_mismatch(self):
        w(f"{self.S}/only_src.txt", "x")
        os.symlink("only_src.txt", f"{self.S}/ln")
        w(f"{self.S}/thing", "file at src"); os.makedirs(f"{self.D}/thing")
        _, pm = self.plan()
        self.assertEqual(self.item(pm, "/only_src.txt")["tier"], "missing")
        self.assertEqual(self.item(pm, "/ln", "symlink")["tier"], "missing")
        self.assertEqual(self.item(pm, "/thing")["tier"], "diverged")

    def test_unhashable_is_never_identical(self):
        w(f"{self.S}/f", "x"); w(f"{self.D}/f", "x")
        real = LocalTransport.sha256_many
        with mock.patch.object(LocalTransport, "sha256_many", lambda self_, paths, **k: {p: h for p, h in real(self_, paths, **k).items() if p.startswith(self.D)}):
            _, pm = self.plan()
        it = self.item(pm, "/f")
        self.assertEqual(it["tier"], "diverged")
        self.assertIn("UNVERIFIABLE", it["reason"])

    def test_reproducible_needs_a_recipe(self):
        w(f"{self.S}/p1/node_modules/a/i.js", "x"); w(f"{self.S}/p1/package-lock.json", "{}")
        w(f"{self.S}/p2/node_modules/a/i.js", "x"); w(f"{self.S}/p2/package.json", "{}")            # no lockfile
        w(f"{self.S}/v/pyvenv.cfg", "home=/usr"); w(f"{self.S}/v/lib/x.py", "x")                   # venv, nothing beside it
        _, pm = self.plan()
        by = {i["src"].split("/src/")[1]: i for i in pm["body"]["items"] if i["tier"] == "reproducible"}
        self.assertTrue(by["p1/node_modules"]["proven"])
        self.assertFalse(by["p2/node_modules"]["proven"])
        self.assertIn("UNPROVEN", by["p2/node_modules"]["reason"])
        self.assertFalse(by["v"]["proven"])
        # nothing inside them leaks into copy candidates
        self.assertFalse(any(i["src"].endswith("i.js") for i in pm["body"]["items"]))

    def test_unmapped_root_is_counted_not_dropped(self):
        other = os.path.join(self.root, "other"); w(f"{other}/z.txt", "z")
        dpath = self.discover(roots=[self.S, other])
        _, pm = self.plan(dpath)
        um = [i for i in pm["body"]["items"] if i["tier"] == "unmapped"]
        self.assertEqual(len(um), 1); self.assertEqual(um[0]["detail"]["n"], 2)

    def test_plan_refuses_without_map(self):
        dpath = self.discover()
        with self.assertRaises(M.StageRefusal):
            P.build(M.load(dpath), dpath, "local", [], log=QUIET)

    def test_sqlite_live_is_manual_never_file_copied(self):
        import sqlite3
        db = f"{self.S}/live.sqlite"; os.makedirs(self.S, exist_ok=True)
        c = sqlite3.connect(db); c.execute("pragma journal_mode=wal"); c.execute("create table t(x)"); c.execute("insert into t values (1)"); c.commit()
        try:
            _, pm = self.plan()
            it = self.item(pm, "/live.sqlite")
            self.assertEqual((it["kind"], it["tier"]), ("sqlite-live", "manual"))
            self.assertFalse(any(i["src"].endswith("-wal") for i in pm["body"]["items"]))
        finally:
            c.close()


class TestCopy(Fixture):
    def _basic(self):
        w(f"{self.S}/ok.txt", "payload " * 100)
        p, pm = self.plan()
        a = self.approve(p, copy_missing=True)
        return p, pm, a

    def test_refuses_without_valid_approval(self):
        p, pm, a = self._basic()
        with self.assertRaises(M.StageRefusal):
            C.run(p, os.path.join(self.O, "missing.json"), log=QUIET)
        # approval bound to a different plan
        w(f"{self.S}/more.txt", "m"); p2, _ = self.plan()
        with self.assertRaises(M.StageRefusal) as c:
            C.run(p2, a, log=QUIET)
        self.assertIn("different plan", str(c.exception))

    def test_happy_path_three_way(self):
        p, pm, a = self._basic()
        cp, cm = self.copy(p, a)
        r = [x for x in cm["body"]["results"] if x["src"].endswith("ok.txt")][0]
        self.assertEqual(r["status"], "verified")
        self.assertTrue(r["src_sha256_before"] == r["dst_sha256"] == r["src_sha256_after"])
        self.assertEqual(open(f"{self.D}/ok.txt").read(), "payload " * 100)

    def test_source_changes_during_copy_fails_and_keeps_nothing(self):
        p, pm, a = self._basic()
        class Mutating(LocalTransport):
            def transfer_to(s, src, dst, dst_path, timeout):
                super().transfer_to(src, dst, dst_path, timeout)
                open(src, "ab").write(b"changed while copying")
        with mock.patch.object(C, "make_transport", lambda h: Mutating()):
            cp, cm = self.copy(p, a)
        r = [x for x in cm["body"]["results"] if x["src"].endswith("ok.txt")][0]
        self.assertEqual(r["status"], "failed"); self.assertIn("SOURCE CHANGED", r["detail"])
        self.assertFalse(os.path.exists(f"{self.D}/ok.txt"))
        self.assertEqual([f for f in os.listdir(self.D) if "stagex-part" in f], [])

    def test_corruption_in_transit_fails(self):
        p, pm, a = self._basic()
        class Corrupt(LocalTransport):
            def transfer_to(s, src, dst, dst_path, timeout):
                super().transfer_to(src, dst, dst_path, timeout)
                open(dst_path, "r+b").write(b"XX")
        with mock.patch.object(C, "make_transport", lambda h: Corrupt()):
            cp, cm = self.copy(p, a)
        r = [x for x in cm["body"]["results"] if x["src"].endswith("ok.txt")][0]
        self.assertEqual(r["status"], "failed"); self.assertIn("MISMATCH", r["detail"])
        self.assertFalse(os.path.exists(f"{self.D}/ok.txt"))

    def test_unverifiable_is_failed_not_assumed(self):
        p, pm, a = self._basic()
        class NoHashAfter(LocalTransport):
            n = 0
            def sha256(s, path, timeout=3600):
                NoHashAfter.n += 1
                return None if NoHashAfter.n >= 2 else super().sha256(path, timeout)   # 2nd hash (dest) unreadable
        with mock.patch.object(C, "make_transport", lambda h: NoHashAfter()):
            cp, cm = self.copy(p, a)
        r = [x for x in cm["body"]["results"] if x["src"].endswith("ok.txt")][0]
        self.assertEqual(r["status"], "failed")
        self.assertFalse(os.path.exists(f"{self.D}/ok.txt"))

    def test_item_timeout_marks_failed(self):
        p, pm, a = self._basic()
        class Slow(LocalTransport):
            def transfer_to(s, *a, **k):
                raise ItemTimeout("simulated 20 minute cutoff")
        with mock.patch.object(C, "make_transport", lambda h: Slow()):
            cp, cm = self.copy(p, a, item_timeout=1)
        r = [x for x in cm["body"]["results"] if x["src"].endswith("ok.txt")][0]
        self.assertEqual(r["status"], "failed"); self.assertIn("TIMEOUT", r["detail"])

    def test_real_transport_timeout(self):
        t = LocalTransport()
        w(f"{self.S}/big", b"0" * 1024)
        with self.assertRaises(ItemTimeout):
            t.pipe_to(["sh", "-c", "sleep 30"], t, f"{self.D}/x", 1)

    def test_overall_cutoff_without_tty_aborts_rest(self):
        for i in range(3):
            w(f"{self.S}/f{i}.txt", "x")
        p, _ = self.plan(); a = self.approve(p, copy_missing=True)
        with mock.patch.object(C.sys, "stdin", None):  # no tty, regardless of how the suite is launched
            cp, cm = self.copy(p, a, cutoff_minutes=1e-9)
        self.assertIsNotNone(cm["body"]["aborted"])
        self.assertGreater(cm["body"]["counts"].get("not_attempted", 0), 0)

    def test_never_overwrites_appeared_destination(self):
        p, pm, a = self._basic()
        w(f"{self.D}/ok.txt", "somebody else's file")           # appears between plan and copy
        cp, cm = self.copy(p, a)
        r = [x for x in cm["body"]["results"] if x["src"].endswith("ok.txt")][0]
        self.assertEqual(r["status"], "failed"); self.assertIn("refusing to overwrite", r["detail"])
        self.assertEqual(open(f"{self.D}/ok.txt").read(), "somebody else's file")

    def test_diverged_undecided_skip_and_side_by_side(self):
        w(f"{self.S}/d.bin", b"S" * 64); w(f"{self.D}/d.bin", b"D" * 64)
        p, pm = self.plan()
        a0 = self.approve(p, copy_missing=True)                  # no decision on diverged
        cp, cm = self.copy(p, a0)
        r = [x for x in cm["body"]["results"] if x["src"].endswith("d.bin")][0]
        self.assertEqual(r["status"], "skipped"); self.assertEqual(open(f"{self.D}/d.bin", "rb").read(), b"D" * 64)
        a1 = self.approve(p, copy_missing=True, diverged="side-by-side")
        cp, cm = self.copy(p, a1)
        r = [x for x in cm["body"]["results"] if x["src"].endswith("d.bin")][0]
        self.assertEqual(r["status"], "verified")
        self.assertIn("_stagex_diverged", r["dst"])
        self.assertEqual(open(r["dst"], "rb").read(), b"S" * 64)
        self.assertEqual(open(f"{self.D}/d.bin", "rb").read(), b"D" * 64)      # original untouched

    def test_approve_validates_decisions(self):
        w(f"{self.S}/d.bin", b"S"); w(f"{self.D}/d.bin", b"D")
        p, pm = self.plan()
        with self.assertRaises(M.ManifestError):
            C.approve(p, decide=["nope=skip"])
        with self.assertRaises(M.ManifestError):
            C.approve(p, decide=[f"{self.item(pm, '/d.bin')['id']}=overwrite"])       # overwrite does not exist in v1

    def test_git_bundle_ref_triple(self):
        repo = f"{self.S}/repo"
        os.makedirs(repo)
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        for cmd in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "one"], ["tag", "v1"]):
            subprocess.run(["git", "-C", repo, *cmd], check=True, env=env)
        w(f"{repo}/untracked.txt", "u")
        p, pm = self.plan()
        g = self.item(pm, "/repo", "git")
        self.assertEqual(g["tier"], "missing"); self.assertIn("uncommitted", g["warn"])
        self.assertFalse(any(".git/" in (i["src"] or "") for i in pm["body"]["items"]))     # folded into git item
        a = self.approve(p, copy_missing=True)
        cp, cm = self.copy(p, a)
        r = [x for x in cm["body"]["results"] if x["kind"] == "git"][0]
        self.assertEqual(r["status"], "verified", r["detail"])
        self.assertTrue(os.path.isfile(g["dst"]))
        self.assertTrue(os.path.isfile(f"{self.D}/repo/untracked.txt"))


class TestVerify(Fixture):
    def _copied(self):
        w(f"{self.S}/a.txt", "a" * 50); w(f"{self.S}/sub/b.txt", "b" * 50)
        p, pm = self.plan(); a = self.approve(p, copy_missing=True)
        cp, cm = self.copy(p, a)
        return cp

    def test_verify_confirms_and_reports_open_items_honestly(self):
        cp = self._copied()
        vm = V.run(cp, self.O, log=QUIET)
        b = vm["body"]
        self.assertEqual(b["blocking"], [])
        self.assertGreaterEqual(b["confirmed_count"], 2)
        self.assertIn(b["verdict"], ("COMPLETE", "OPEN_ITEMS"))
        if b["open"]:
            self.assertEqual(b["verdict"], "OPEN_ITEMS")          # never COMPLETE with open items

    def test_verify_catches_destination_drift(self):
        cp = self._copied()
        w(f"{self.D}/a.txt", "z" * 50)                            # same size, different content, after the copy
        vm = V.run(cp, self.O, log=QUIET)
        self.assertEqual(vm["body"]["verdict"], "INCOMPLETE")
        self.assertTrue(any("re-plan now says" in x["why"] or "DRIFT" in x["why"] for x in vm["body"]["blocking"]))

    def test_verify_catches_new_source_content(self):
        cp = self._copied()
        w(f"{self.S}/appeared_later.txt", "new")
        vm = V.run(cp, self.O, log=QUIET)
        self.assertEqual(vm["body"]["verdict"], "INCOMPLETE")
        self.assertTrue(any("NEW since the plan" in x["why"] for x in vm["body"]["blocking"]))

    def test_failed_copy_makes_verdict_incomplete(self):
        w(f"{self.S}/a.txt", "a")
        p, pm = self.plan(); a = self.approve(p, copy_missing=True)
        class Slow(LocalTransport):
            def transfer_to(s, *a, **k):
                raise ItemTimeout("x")
        with mock.patch.object(C, "make_transport", lambda h: Slow()):
            cp, cm = self.copy(p, a)
        vm = V.run(cp, self.O, log=QUIET)
        self.assertEqual(vm["body"]["verdict"], "INCOMPLETE")


class TestReport(Fixture):
    def test_report_records_skips_and_states_never_run(self):
        w(f"{self.S}/a.txt", "a")
        dpath = self.discover()
        skip = M.skip_manifest("verify", "-", "destination unreachable until Monday")
        sp = os.path.join(self.O, "skip_verify.json"); M.save(sp, skip)
        text = R.build_text(R.collect([dpath, sp]))
        self.assertIn("destination unreachable until Monday", text)
        self.assertIn("**Verdict: NOT VERIFIED**", text)
        self.assertIn("NEVER RUN", text)

    def test_report_refuses_manifest_whose_inputs_drifted(self):
        w(f"{self.S}/a.txt", "a")
        dpath = self.discover(); ppath, _ = self.plan(dpath)
        m = M.load(dpath); m["body"]["roots"] = ["/tmp/other"]; m["body_sha256"] = M.body_hash(m["body"]); M.save(dpath, m)
        with self.assertRaises(M.StageRefusal):
            R.collect([ppath])

    def test_narrator_is_marked_non_authoritative(self):
        rc = cli.main(["--out", self.O, "report", self.discover(), "--narrator-cmd", "echo NARRATED"])
        self.assertEqual(rc, 2)
        rep = [f for f in os.listdir(self.O) if f.startswith("report_") and f.endswith(".md")][0]
        txt = open(os.path.join(self.O, rep)).read()  # noqa
        self.assertIn("NON-AUTHORITATIVE", txt); self.assertIn("NARRATED", txt)
        self.assertLess(txt.index("Verdict"), txt.index("NARRATED"))


if __name__ == "__main__":
    unittest.main()
