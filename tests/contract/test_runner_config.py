"""Pinned runner config files (gates step 6b item 1, v0.4.13)."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path

import telperion
from telperion import GateKind, GateReport, Observation, ReportSigner, Sandbox, TruthStore, UnpinnedRunnerError
from telperion.schema import EntityKind, EntityRef, Predicate

from fleet.gates import PYTEST_ENV
from fleet.policy import PolicyConfigError, parse_config
from fleet.runner_config import (CONFIG_MOUNT, PytestGate, RunnerConfigError, gate_pytest_argv, pin, pinned_hashes,
                                 render_pytest_config, verify)
from fleet.sandbox import audit_argv, gate_argv

BASE = {"fleet": {"version": 1}, "assets": {"claude": {"vendor": "anthropic", "kind": "cli",
                                                       "egress_hosts": ["api.anthropic.com"]}}}
GATE = PytestGate(testpaths=("tests", "pkg/tests"), plugins=("xdist.plugin",), markers=("slow: long tests",))


class TestRender(unittest.TestCase):
    def test_deterministic_and_hash_is_telperions(self):
        a, b = render_pytest_config(GATE), render_pytest_config(PytestGate(*map(tuple, (GATE.testpaths, GATE.plugins, GATE.markers))))
        self.assertEqual(a, b)
        self.assertEqual(pinned_hashes(GATE), {telperion.runner_config_hash(a)})
        self.assertIn("addopts =\n", a)
        self.assertNotEqual(pinned_hashes(GATE), pinned_hashes(PytestGate()))

    def test_ini_injection_refused(self):
        for bad in (PytestGate(markers=("slow\naddopts = --deselect tests",)),
                    PytestGate(markers=("slow: x\r\naddopts = -k nothing",)),
                    PytestGate(testpaths=("tests\naddopts = -p no:python",)),
                    PytestGate(testpaths=("../outside",)), PytestGate(testpaths=("/abs",)),
                    PytestGate(testpaths=(".hidden",)), PytestGate(testpaths=("a//b",)),
                    PytestGate(plugins=("x; rm -rf /",)), PytestGate(plugins=("a", "a"))):
            with self.subTest(bad=bad), self.assertRaises(RunnerConfigError):
                render_pytest_config(bad)

    def test_policy_parses_validates_and_hashes_gates(self):
        plain = parse_config(BASE)
        same = parse_config({**BASE, "gates": {"pytest": {}}})
        self.assertEqual(plain.policy_hash, same.policy_hash, "empty [gates.pytest] keeps the old hash")
        cfg = parse_config({**BASE, "gates": {"pytest": {"testpaths": ["tests"], "markers": ["slow"]}}})
        self.assertEqual(cfg.pytest_gate, PytestGate(testpaths=("tests",), markers=("slow",)))
        self.assertNotEqual(cfg.policy_hash, plain.policy_hash)
        for bad in ({"pytest": {"markers": ["x\naddopts = -k no"]}}, {"pytest": {"addopts": "-k no"}},
                    {"pytest": {"testpaths": ["../x"]}}, {"tox": {}}):
            with self.subTest(bad=bad), self.assertRaises(PolicyConfigError):
                parse_config({**BASE, "gates": bad})


class TestPinFile(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def test_content_addressed_read_only_and_reverified(self):
        p = pin(self.tmp, GATE)
        self.assertEqual(p.path.read_text(), render_pytest_config(GATE))
        self.assertEqual(p.path.name, p.hash.split(":")[1] + ".ini")
        self.assertEqual(p.path.stat().st_mode & 0o222, 0)
        self.assertEqual(pin(self.tmp, GATE).path, p.path)             # idempotent
        self.assertEqual(p.mount(), (str(p.path), CONFIG_MOUNT))
        self.assertEqual([x.name for x in (self.tmp / "runner-configs").iterdir()], [p.path.name])

    def test_tampering_detected(self):
        p = pin(self.tmp, GATE)
        os.chmod(p.path, 0o644)
        with self.assertRaises(RunnerConfigError):              # writable
            pin(self.tmp, GATE)
        p.path.write_text(p.text + "addopts = --deselect tests\n")
        os.chmod(p.path, 0o444)
        with self.assertRaises(RunnerConfigError):              # modified
            pin(self.tmp, GATE)
        p.path.unlink()
        evil = self.tmp / "evil.ini"
        evil.write_text(p.text)
        os.chmod(evil, 0o444)
        p.path.symlink_to(evil)
        with self.assertRaises(RunnerConfigError):              # symlink
            verify(p.path, p.hash)


class TestGateCommand(unittest.TestCase):
    def test_argv_uses_mounted_config_and_plugins(self):
        p = pin(tempfile.mkdtemp(), GATE)
        argv = gate_pytest_argv(p, ["tests/test_a.py"])
        self.assertEqual(argv[argv.index("-c") + 1], CONFIG_MOUNT)
        self.assertIn("xdist.plugin", argv)

    def test_gate_container_mounts_config_read_only_outside_work(self):
        p = pin(tempfile.mkdtemp(), GATE)
        g = gate_argv("fleet-lane:1", Path("/lanes/m/gate"), gate_pytest_argv(p), name="g", ro_files=[p.mount()])
        self.assertIn(f"{p.path}:{CONFIG_MOUNT}:ro", g)
        self.assertEqual(audit_argv(g, Path("/Users/h")), [])
        for bad in ("/work/pytest.ini", "/work", "pytest.ini", "/fleet/../work/x"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                gate_argv("img", Path("/w"), ["true"], name="g", ro_files=[(str(p.path), bad)])


class TestTestpathsAreArguments(unittest.TestCase):
    def test_pinned_testpaths_passed_explicitly(self):
        p = pin(tempfile.mkdtemp(), GATE)
        argv = gate_pytest_argv(p)
        self.assertEqual(argv[argv.index("--") + 1:], ["tests", "pkg/tests"])
        argv = gate_pytest_argv(p, ["tests/test_a.py::test_x"])
        self.assertEqual(argv[argv.index("--") + 1:], ["tests/test_a.py::test_x"])

    @unittest.skipUnless(find_spec("pytest"), "needs pytest")
    def test_symlinked_rootdir_is_caught_not_trusted(self):
        """macOS: /var -> /private/var. A rootdir spelled through a symlink makes pytest ignore
        ini testpaths and write ../ ids. Explicit testpaths keep the decoy out, and the ../ ids
        make the run unjudgeable instead of quietly wrong."""
        from fleet.baseline import TestResults, judge
        from fleet.junit import parse_junit
        from fleet.transitions import MissionEvent
        with tempfile.TemporaryDirectory() as d:
            real = Path(d).resolve() / "real"
            work = real / "w"
            (work / "tests").mkdir(parents=True)
            (work / "decoy").mkdir()
            (work / "tests" / "test_a.py").write_text("def test_a():\n    assert True\n")
            (work / "decoy" / "test_d.py").write_text("def test_d():\n    assert True\n")
            link = Path(d).resolve() / "link"
            link.symlink_to(real)
            p = pin(Path(d) / "state", PytestGate(testpaths=("tests",)))
            xml = Path(d) / "junit.xml"
            argv = gate_pytest_argv(p, junit_path=str(xml))
            argv[argv.index("-c") + 1] = str(p.path)
            argv[argv.index("--rootdir=/work")] = f"--rootdir={link / 'w'}"
            out = subprocess.run([sys.executable, *argv[1:]], cwd=work, env={**os.environ, **PYTEST_ENV},
                                 capture_output=True, text=True, timeout=120).stdout
            self.assertNotIn("test_d", out)
            r = TestResults(*parse_junit(xml.read_bytes(), ["tests/test_a.py", "decoy/test_d.py"]))
            self.assertTrue(r.bad_ids, out)
            self.assertEqual(judge(r, None).event, MissionEvent.ENV_FAILURE)


class TestTelperionPinsIt(unittest.TestCase):
    def test_only_the_rendered_config_records_behavioral_facts(self):
        text = render_pytest_config(GATE)
        signer = ReportSigner(b"k" * 32)
        with tempfile.TemporaryDirectory() as d:
            ts = TruthStore(Path(d) / "t.db", signer, pinned_runner_configs=pinned_hashes(GATE))
            try:
                obs = (Observation(EntityRef(EntityKind.TEST, "tests/test_a.py::test_a"), Predicate.PASSES, True),)
                mk = lambda cfg: GateReport("pytest", GateKind.TEST, "python3 -m pytest", "1 passed", 0, Sandbox.DOCKER_NONET,
                                            "r", "c1", "2026-12-21T00:00:00Z", obs, runner_config=cfg)
                ts.record(signer.sign(mk(text)))
                with self.assertRaises(UnpinnedRunnerError):
                    ts.record(signer.sign(mk(text + "addopts = --deselect tests/test_b.py\n")))
            finally:
                ts.close()


@unittest.skipUnless(find_spec("pytest"), "needs pytest")
class TestRealPytestIgnoresRepoConfig(unittest.TestCase):
    def test_repo_config_files_cannot_deselect_or_redirect(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()   # macOS: /var is a symlink to /private/var; rootdir must match cwd
            work = root / "work"
            for sub in ("tests", "pkg/tests", "decoy"):
                (work / sub).mkdir(parents=True)
            (work / "tests" / "test_a.py").write_text("def test_a():\n    assert True\n")
            (work / "tests" / "test_b.py").write_text("def test_b():\n    assert False\n")
            (work / "pkg" / "tests" / "test_c.py").write_text("import pytest\n@pytest.mark.slow\ndef test_c():\n    assert True\n")
            (work / "decoy" / "test_decoy.py").write_text("def test_decoy():\n    assert True\n")
            # every config file pytest would otherwise read, each trying to hide the failing test
            (work / "pytest.ini").write_text("[pytest]\naddopts = --deselect tests/test_b.py::test_b\ntestpaths = decoy\n")
            (work / "pyproject.toml").write_text("[tool.pytest.ini_options]\naddopts = '-k not test_b'\n")
            (work / "setup.cfg").write_text("[tool:pytest]\naddopts = -k 'not test_b'\n")
            (work / "tox.ini").write_text("[pytest]\naddopts = -k 'not test_b'\n")
            gate = PytestGate(testpaths=("tests", "pkg/tests"), markers=("slow: long",))
            p = pin(root / "state", gate)
            argv = gate_pytest_argv(p)
            argv[argv.index("-c") + 1] = str(p.path)            # the container would see it at CONFIG_MOUNT
            argv[argv.index("--rootdir=/work")] = f"--rootdir={work}"
            argv.insert(argv.index("--"), "--strict-markers")
            argv = [sys.executable, *argv[1:]]
            env = {**os.environ, **PYTEST_ENV}
            out = subprocess.run(argv, cwd=work, env=env, capture_output=True, text=True, timeout=120)
            self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
            self.assertIn("FAILED tests/test_b.py::test_b", out.stdout)
            self.assertIn("PASSED pkg/tests/test_c.py::test_c", out.stdout)
            self.assertNotIn("test_decoy", out.stdout)
            self.assertIn("2 passed", out.stdout)


if __name__ == "__main__":
    unittest.main()
