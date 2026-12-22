"""Baseline cache and the baseline-relative gate pass (gates step 6b item 2, v0.4.15)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from importlib.util import find_spec
from pathlib import Path

from fleet.baseline import Baseline, BaselineCache, BaselineKey, TestResults, judge, parse_pytest_report
from fleet.gates import PYTEST_ENV
from fleet.runner_config import PytestGate, gate_pytest_argv, pin
from fleet.transitions import MissionEvent

SHA = "a" * 40
KEY = BaselineKey("meshwarden", SHA, "fleet-lane:1", "0" * 32, "sha256:" + "c" * 64)
EVIDENCE_KEY = b"e" * 32

REPORT = """\
..F.sxE
=========================== short test summary info ============================
PASSED tests/test_a.py::test_one
PASSED pkg/tests/test_a.py::test_one
FAILED tests/test_b.py::test_red - assert 1 == 2
SKIPPED [1] tests/test_s.py:3: not on linux
XFAIL tests/test_x.py::test_known - flaky upstream
ERROR tests/test_broken.py - ImportError: no module named nope
==== 1 failed, 2 passed, 1 skipped, 1 xfailed, 1 error in 0.12s ====
"""


def results(passed=(), failed=(), collected=None) -> TestResults:
    o = {**{t: "passed" for t in passed}, **{t: "failed" for t in failed}}
    return TestResults(o, len(o) if collected is None else collected)


def baseline(passed=(), failed=(), collected=None, exit_code=1) -> Baseline:
    return Baseline(KEY, exit_code, results(passed, failed, collected), "2026-12-21T00:00:00Z")


class TestParse(unittest.TestCase):
    def test_outcomes_and_count(self):
        r = parse_pytest_report(REPORT)
        self.assertEqual(r.outcomes["tests/test_a.py::test_one"], "passed")
        self.assertEqual(r.outcomes["pkg/tests/test_a.py::test_one"], "passed")   # same basename, distinct id
        self.assertEqual(r.failures, {"tests/test_b.py::test_red", "tests/test_broken.py"})
        self.assertEqual(r.outcomes["tests/test_x.py::test_known"], "xfail")
        self.assertEqual(r.collected, 6)            # 1 failed + 2 passed + 1 skipped + 1 xfailed + 1 error

    def test_empty_and_garbage(self):
        self.assertEqual(parse_pytest_report("").collected, 0)
        self.assertEqual(parse_pytest_report("no tests ran in 0.01s").collected, 0)


class TestKey(unittest.TestCase):
    def test_every_component_changes_the_digest(self):
        d = KEY.digest()
        for change in ({"repo": "x"}, {"commit": "b" * 40}, {"image": "fleet-lane:2"}, {"deps_key": "1" * 32},
                       {"runner_config_hash": "sha256:" + "d" * 64}, {"gate": "pytest-acc"}):
            with self.subTest(change=change):
                self.assertNotEqual(BaselineKey(**{**KEY.as_dict(), **change}).digest(), d)

    def test_commit_must_be_full_sha(self):
        for bad in ("main", "abc123", "A" * 40, "refs/heads/nightly"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                BaselineKey(**{**KEY.as_dict(), "commit": bad})


class TestCache(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.cache = BaselineCache(self.root, EVIDENCE_KEY, poll_s=0.01)

    def test_roundtrip_read_only_sealed(self):
        b = baseline(["t::a"], ["t::red"])
        got = self.cache.put(b)
        self.assertEqual(got.results.failures, {"t::red"})
        path = self.root / f"{KEY.digest()}.json"
        self.assertEqual(path.stat().st_mode & 0o222, 0)
        self.assertIn("mac", json.loads(path.read_text()))
        self.assertEqual(self.cache.get(KEY).results.outcomes, b.results.outcomes)

    def test_tampered_entry_is_a_miss_and_set_aside(self):
        self.cache.put(baseline(["t::a"], ["t::red"]))
        path = self.root / f"{KEY.digest()}.json"
        data = json.loads(path.read_text())
        data["outcomes"]["t::new_break"] = "failed"     # make a lane's new failure look pre-existing
        os.chmod(path, 0o644)
        path.write_text(json.dumps(data))
        os.chmod(path, 0o444)
        self.assertIsNone(self.cache.get(KEY))
        self.assertFalse(path.exists())
        self.assertTrue(any(p.name.startswith(path.name + ".bad-") for p in self.root.iterdir()))

    def test_other_key_or_writable_or_symlink_is_a_miss(self):
        self.cache.put(baseline(["t::a"]))
        self.assertIsNone(BaselineCache(self.root, b"x" * 32).get(KEY))            # wrong evidence key
        self.cache.put(baseline(["t::a"]))
        path = self.root / f"{KEY.digest()}.json"
        os.chmod(path, 0o644)
        self.assertIsNone(self.cache.get(KEY))
        self.cache.put(baseline(["t::a"]))
        good = self.root / "elsewhere.json"
        os.rename(path, good)
        path.symlink_to(good)
        self.assertIsNone(self.cache.get(KEY))
        with self.assertRaises(ValueError):
            BaselineCache(self.root, b"short")

    def test_entry_copied_under_another_key_is_refused(self):
        self.cache.put(baseline(["t::a"]))
        other = BaselineKey(**{**KEY.as_dict(), "commit": "b" * 40})
        src = self.root / f"{KEY.digest()}.json"
        dst = self.root / f"{other.digest()}.json"
        dst.write_bytes(src.read_bytes())
        os.chmod(dst, 0o444)
        self.assertIsNone(self.cache.get(other))

    def test_first_writer_wins(self):
        first = self.cache.put(baseline(["t::a"], ["t::red"]))
        second = self.cache.put(baseline(["t::a", "t::red"]))
        self.assertEqual(second.results.failures, first.results.failures)

    def test_runs_once_and_concurrent_callers_share_it(self):
        calls = []

        def run():
            calls.append(1)
            time.sleep(0.2)
            return 1, "PASSED t::a\nFAILED t::red\n1 failed, 1 passed in 0.1s\n"

        out = []
        ts = [threading.Thread(target=lambda: out.append(self.cache.get_or_run(KEY, run))) for _ in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(len(calls), 1)
        self.assertTrue(all(b and b.results.failures == {"t::red"} for b in out))
        self.cache.get_or_run(KEY, run)
        self.assertEqual(len(calls), 1)

    def test_held_lock_times_out_to_none_and_stale_lock_is_reclaimed(self):
        lock = self.root / f".{KEY.digest()}.lock"
        self.root.mkdir(exist_ok=True)
        lock.write_text("999999")
        self.assertIsNone(self.cache.get_or_run(KEY, lambda: (0, "1 passed"), wait_s=0.05))
        old = time.time() - 4000
        os.utime(lock, (old, old))
        self.assertIsNotNone(self.cache.get_or_run(KEY, lambda: (0, "PASSED t::a\n1 passed in 0s"), wait_s=0.05))
        self.assertFalse(lock.exists())

    def test_unusable_run_is_cached_but_judged_env_failure(self):
        b = self.cache.get_or_run(KEY, lambda: (2, "Interrupted: 1 error during collection"))
        self.assertFalse(b.usable)
        self.assertEqual(judge(results(["t::a"]), b).event, MissionEvent.ENV_FAILURE)


class TestJudge(unittest.TestCase):
    BASE = baseline(["t::a", "t::b", "t::c"], ["t::red"])

    def test_pre_existing_red_passes(self):
        v = judge(results(["t::a", "t::b", "t::c"], ["t::red"]), self.BASE)
        self.assertEqual(v.event, MissionEvent.GATES_PASSED)

    def test_new_failure_fails(self):
        v = judge(results(["t::a", "t::b"], ["t::red", "t::c"]), self.BASE)
        self.assertEqual((v.event, v.new_failures), (MissionEvent.GATE_FAILED, ("t::c",)))

    def test_deleting_tests_beyond_allowance_fails(self):
        lane = results(["t::a", "t::b"], ["t::red"])           # t::c gone: 3 collected vs 4
        self.assertEqual(judge(lane, self.BASE).event, MissionEvent.GATE_FAILED)
        self.assertIn("below the baseline", judge(lane, self.BASE).reason)
        self.assertEqual(judge(lane, self.BASE, allowed_deletions=1).event, MissionEvent.GATES_PASSED)
        with self.assertRaises(ValueError):
            judge(lane, self.BASE, allowed_deletions=-1)

    def test_swapping_a_real_test_for_a_trivial_one_fails(self):
        lane = results(["t::a", "t::b", "t::trivial"], ["t::red"])     # t::c deleted, count still 4
        v = judge(lane, self.BASE)
        self.assertEqual((v.event, v.new_failures), (MissionEvent.GATE_FAILED, ("t::c",)))
        self.assertEqual(judge(lane, self.BASE, allowed_deletions=1).event, MissionEvent.GATES_PASSED)

    def test_os_exit_zero_conftest_fails(self):
        """SPEC 8: conftest.py calls os._exit(0). Nothing is reported: the acceptance test is
        missing and the collected count is 0, so the gate fails even though the exit code is 0."""
        lane = parse_pytest_report("")
        v = judge(lane, self.BASE, acceptance=["acc/test_feature.py::test_it"])
        self.assertEqual(v.event, MissionEvent.GATE_FAILED)
        self.assertEqual(judge(lane, self.BASE).event, MissionEvent.GATE_FAILED)   # count check alone

    def test_acceptance_must_be_reported_passed(self):
        acc = ["acc/t.py::test_new"]
        lane = results(["t::a", "t::b", "t::c"], ["t::red"])
        self.assertEqual(judge(lane, self.BASE, acceptance=acc).event, MissionEvent.GATE_FAILED)
        ok = results(["acc/t.py::test_new"])
        self.assertEqual(judge(lane, self.BASE, acceptance=acc, acceptance_results=ok).event,
                         MissionEvent.GATES_PASSED)
        red = results((), ["acc/t.py::test_new"])
        self.assertEqual(judge(lane, self.BASE, acceptance=acc, acceptance_results=red).event,
                         MissionEvent.GATE_FAILED)

    def test_ids_outside_rootdir_make_a_run_unjudgeable(self):
        bad = TestResults({"../../symt/w/tests/test_a.py::test_a": "passed"}, 1)
        self.assertEqual(bad.bad_ids, ("../../symt/w/tests/test_a.py::test_a",))
        self.assertEqual(judge(bad, self.BASE).event, MissionEvent.ENV_FAILURE)
        self.assertFalse(Baseline(KEY, 0, bad, "t").usable)
        self.assertEqual(judge(results(["t::a", "t::b", "t::c"], ["t::red"]), Baseline(KEY, 0, bad, "t")).event,
                         MissionEvent.ENV_FAILURE)

    def test_no_baseline_is_env_failure(self):
        self.assertEqual(judge(results(["t::a"]), None).event, MissionEvent.ENV_FAILURE)


@unittest.skipUnless(find_spec("pytest"), "needs pytest")
class TestRealPytestBaseline(unittest.TestCase):
    def test_target_then_lane_with_real_pytest(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()   # macOS: /var is a symlink to /private/var; rootdir must match cwd
            p = pin(root / "state", PytestGate(testpaths=("tests",)))

            def run_in(work: Path):
                argv = gate_pytest_argv(p)
                argv[argv.index("-c") + 1] = str(p.path)
                argv[argv.index("--rootdir=/work")] = f"--rootdir={work}"
                out = subprocess.run([sys.executable, *argv[1:]], cwd=work, env={**os.environ, **PYTEST_ENV},
                                     capture_output=True, text=True, timeout=120)
                return out.returncode, out.stdout

            target = root / "target"
            (target / "tests").mkdir(parents=True)
            (target / "tests" / "test_old.py").write_text(
                "def test_ok():\n    assert True\n\ndef test_known_red():\n    assert False\n")
            cache = BaselineCache(root / "baselines", EVIDENCE_KEY)
            base = cache.get_or_run(KEY, lambda: run_in(target))
            self.assertEqual(base.results.failures, {"tests/test_old.py::test_known_red"})
            self.assertEqual(base.results.collected, 2)

            lane = root / "lane"
            (lane / "tests").mkdir(parents=True)
            (lane / "tests" / "test_old.py").write_text(
                "def test_ok():\n    assert True\n\ndef test_known_red():\n    assert False\n")
            (lane / "tests" / "test_new.py").write_text("def test_feature():\n    assert True\n")
            code, out = run_in(lane)
            self.assertEqual(judge(parse_pytest_report(out), base).event, MissionEvent.GATES_PASSED)

            (lane / "tests" / "test_old.py").write_text("def test_known_red():\n    assert False\n")  # test_ok deleted
            code, out = run_in(lane)
            v = judge(parse_pytest_report(out), base)     # count is 2 (red + new), but test_ok is gone
            self.assertEqual((v.event, v.new_failures), (MissionEvent.GATE_FAILED, ("tests/test_old.py::test_ok",)))
            self.assertEqual(judge(parse_pytest_report(out), base, allowed_deletions=1).event, MissionEvent.GATES_PASSED)
            (lane / "tests" / "test_old.py").write_text(   # the lane breaks test_ok, then skips it
                "import pytest\n@pytest.mark.skip\ndef test_ok():\n    assert False\n\ndef test_known_red():\n    assert False\n")
            code, out = run_in(lane)
            self.assertEqual(judge(parse_pytest_report(out), base).event, MissionEvent.GATE_FAILED)


if __name__ == "__main__":
    unittest.main()
