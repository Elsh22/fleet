"""Fleet uses a released Telperion, never a working copy (Telperion ROADMAP rule 1, fleet v0.4.11).

Fleet seals its gate evidence with Telperion. If it imported a Telperion checkout, a lane editing
Telperion would be editing the code that judges its own work. These tests fail when:
- the installed telperion isn't a 0.1.x release;
- telperion is imported from anywhere but its installed distribution (a local path, an editable
  install, a sibling checkout on sys.path, a copy inside this repo);
- the `truths` shim stops being a pure alias, or stops warning;
- the pinned release can't read facts written by fleet's old `truths` (golden database).
"""
from __future__ import annotations

import dataclasses
import enum
import importlib
import importlib.metadata as md
import json
import re
import shutil
import sys
import tempfile
import tomllib
import unittest
import warnings
from pathlib import Path

import telperion

REPO_ROOT = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).parent / "fixtures" / "telperion_golden"
GOLDEN_KEY = b"golden-key-" + b"g" * 21
GOLDEN_PINNED = "[pytest]\naddopts =\n# fleet-owned golden runner config\n"
PIN = "0.1."


def _plain(x):
    if isinstance(x, enum.Enum):
        return x.value
    if dataclasses.is_dataclass(x):
        return {f.name: _plain(getattr(x, f.name)) for f in dataclasses.fields(x)}
    if isinstance(x, (list, tuple)):
        return [_plain(v) for v in x]
    if isinstance(x, dict):
        return {k: _plain(v) for k, v in x.items()}
    return x


class TestPinnedRelease(unittest.TestCase):
    def test_installed_version_is_pinned(self):
        v = md.version("telperion")
        # a final release only: no dev, pre (a/b/rc), post or local (+...) versions
        self.assertRegex(v, r"^0\.1\.\d+$", f"telperion {v} installed; fleet pins a final {PIN}x release")
        self.assertEqual(telperion.__version__, v)

    def test_imported_from_the_installed_distribution(self):
        dist = md.distribution("telperion")
        installed = Path(dist.locate_file("telperion/__init__.py")).resolve()
        imported = Path(telperion.__file__).resolve()
        self.assertEqual(imported, installed, f"telperion imported from {imported}, not its installed files")
        self.assertIn(imported.parent.parent.name, ("site-packages", "dist-packages"))
        if imported.is_relative_to(REPO_ROOT):  # a repo-local .venv is fine; a shadow copy in the tree is not
            self.assertTrue({"site-packages", "dist-packages"} & set(imported.relative_to(REPO_ROOT).parts),
                            f"a telperion copy inside the fleet repo is on sys.path: {imported}")
        self.assertFalse((REPO_ROOT / "telperion").exists(), "telperion/ in the fleet tree would shadow the release")

    def test_installed_from_an_index(self):
        """PEP 610: direct_url.json exists only for direct-URL installs (editable, local path, git,
        https archive). A plain install from an index has none, so require it to be absent."""
        raw = md.distribution("telperion").read_text("direct_url.json")
        self.assertIsNone(raw, f"telperion was installed from a direct URL, not an index: {raw}")

    def test_declared_pin(self):
        deps = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
        self.assertEqual([d.replace(" ", "") for d in deps], ["telperion==0.1.*"])

    def test_lockfile_is_exact_hashed_and_installed(self):
        """Fleet follows its own rule: dependencies come from a hashed lockfile (v0.4.12)."""
        text = (REPO_ROOT / "requirements.lock").read_text()
        reqs = [r for r in text.replace("\\\n", " ").splitlines() if r.strip() and not r.lstrip().startswith("#")]
        self.assertEqual(len(reqs), 1, "only telperion is locked")
        m = re.match(r"\s*telperion==(\S+)\s+(.*)$", reqs[0])
        self.assertIsNotNone(m, reqs[0])
        version, rest = m.groups()
        self.assertRegex(version, r"^0\.1\.\d+$", f"lock must pin an exact final {PIN}x release, got {version}")
        hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})\b", rest)
        self.assertGreaterEqual(len(hashes), 1)
        self.assertEqual(md.version("telperion"), version, "installed telperion differs from the lockfile")


class TestTruthsShim(unittest.TestCase):
    def test_shim_warns_and_is_a_pure_alias(self):
        for m in [m for m in sys.modules if m == "truths" or m.startswith("truths.")]:
            del sys.modules[m]
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            truths = importlib.import_module("truths")
        self.assertTrue(any(issubclass(x.category, DeprecationWarning) for x in w))
        import truths.api
        import truths.reports
        import truths.schema
        self.assertIs(truths.schema, telperion.schema)
        self.assertIs(truths.reports, telperion.reports)
        self.assertIs(truths.api, telperion.api)
        self.assertIs(truths.TruthStore, telperion.TruthStore)
        self.assertIs(sys.modules["truths.api"], telperion.api)

    def test_shim_holds_no_code(self):
        files = sorted(p.name for p in (REPO_ROOT / "truths").glob("*.py"))
        self.assertEqual(files, ["__init__.py"], "truths/ must stay a shim; code lives in telperion")


class TestGoldenWithPinnedRelease(unittest.TestCase):
    def test_reads_facts_written_by_old_truths(self):
        expected = json.loads((GOLDEN / "expected_v1.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "truths_v1.db"
            shutil.copy(GOLDEN / "truths_v1.db", db)
            ts = telperion.TruthStore(db, telperion.ReportSigner(GOLDEN_KEY),
                                      pinned_runner_configs={telperion.runner_config_hash(GOLDEN_PINNED)})
            try:
                for fid, fact in expected["facts"].items():
                    self.assertEqual(json.loads(json.dumps(_plain(ts.fact(fid)))), fact)
                    hist = [{k: e[k] for k in ("from_status", "to_status")} for e in ts.history(fid)]
                    self.assertEqual(hist, expected["history"][fid])
            finally:
                ts.close()


if __name__ == "__main__":
    unittest.main()
