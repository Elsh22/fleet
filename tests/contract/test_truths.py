"""Contract and attack tests for the pinned telperion release, as fleet uses it (was truths, SPEC v0.4.1 step 3)."""

from __future__ import annotations

import ast
import dataclasses
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fleet.analysis import run_codeowners_gate, run_python_graph_gate
from telperion import (
    EntityRef,
    ForgedEvidenceError,
    GateReport,
    Observation,
    ReportSigner,
    SignedReport,
    TruthStore,
    UnpinnedRunnerError,
    runner_config_hash,
)
from telperion.reports import ReportError
from telperion.schema import EntityKind, GateKind, Predicate, Sandbox, Status

REPO_ROOT = Path(__file__).resolve().parents[2]
KEY = b"k" * 32
PINNED = "[pytest]\naddopts =\n# fleet-owned; run as: pytest -c <this> -o addopts= -p no:cacheprovider\n"
T = "2026-12-20T15:00:00Z"


def path(p: str) -> EntityRef:
    return EntityRef(EntityKind.PATH, p)


def _ref(t: str) -> EntityRef:
    return EntityRef(EntityKind.TEST, t)


def report(*obs: Observation, gate="pytest", kind=GateKind.TEST, sandbox=Sandbox.DOCKER_NONET,
           commit="c1", output="ok", repo="meshwarden", runner_config=PINNED) -> GateReport:
    return GateReport(gate=gate, gate_kind=kind, command="pytest -q", output=output, exit_code=0, sandbox=sandbox,
                      repo=repo, commit=commit, ran_at=T, observations=tuple(obs), mission="T1", asset="codex",
                      runner_config=runner_config if kind is GateKind.TEST else None)


class TruthsBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.signer = ReportSigner(KEY)
        self.ts = TruthStore(Path(self.tmp.name) / "truths.db", self.signer,
                             pinned_runner_configs={runner_config_hash(PINNED)})

    def tearDown(self):
        self.ts.close()
        self.tmp.cleanup()

    def passes(self, t="tests/test_a.py::test_x", commit="c1", deps=("src/a.py",)):
        return Observation(_ref(t), Predicate.PASSES, commit, deps)


class TestBoundary(unittest.TestCase):
    def test_truths_never_imports_fleet(self):
        for f in sorted((REPO_ROOT / "truths").glob("*.py")):
            tree = ast.parse(f.read_text())
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                for n in names:
                    self.assertFalse(n == "fleet" or n.startswith("fleet."), f"{f.name} imports {n}")


class TestRecordOnlyFromSealedReports(TruthsBase):
    def test_sealed_report_becomes_facts_with_derived_evidence(self):
        r = report(self.passes())
        facts = self.ts.record(self.signer.sign(r))
        self.assertEqual(len(facts), 1)
        f = facts[0]
        self.assertEqual((f.status, f.evidence.gate, f.evidence.sandbox), (Status.VERIFIED, "pytest", Sandbox.DOCKER_NONET))
        self.assertEqual(f.evidence.output_hash, r.output_hash)
        self.assertTrue(f.evidence.output_hash.startswith("sha256:"))
        self.assertEqual(f.provenance, {"asset": "codex", "mission": "T1"})
        self.assertTrue(f.counts_toward_growth)

    def test_raw_values_and_unsigned_reports_rejected(self):
        for bogus in ({"subject": "x", "predicate": "passes"}, self.passes(), report(self.passes()), None, "fact"):
            with self.subTest(kind=type(bogus).__name__), self.assertRaises(ForgedEvidenceError):
                self.ts.record(bogus)  # type: ignore[arg-type]

    def test_wrong_key_rejected(self):
        other = ReportSigner(b"z" * 32)
        with self.assertRaises(ForgedEvidenceError):
            self.ts.record(other.sign(report(self.passes())))

    def test_tampered_report_after_signing_rejected(self):
        signed = self.signer.sign(report(self.passes()))
        for change in ({"output": "forged"}, {"commit": "c2"}, {"sandbox": Sandbox.UNSAFE},
                       {"observations": (self.passes(t="tests/test_b.py::test_y"),)}):
            with self.subTest(change=list(change)):
                forged = SignedReport(dataclasses.replace(signed.report, **change), signed.mac, signed.key_id)
                with self.assertRaises(ForgedEvidenceError):
                    self.ts.record(forged)

    def test_model_claims_cannot_be_dressed_as_gate_kinds(self):
        with self.assertRaises(ReportError):  # a parser can't claim a test passed
            report(self.passes(), gate="analysis.x", kind=GateKind.ANALYSIS, sandbox=Sandbox.STATIC)
        with self.assertRaises(ReportError):  # a test gate can't claim the import graph
            report(Observation(path("a.py"), Predicate.DEPENDS_ON, path("b.py")))
        with self.assertRaises(ReportError):  # executing gates can't call themselves static
            report(self.passes(), sandbox=Sandbox.STATIC)

    def test_unknown_predicate_rejected(self):
        with self.assertRaises(ValueError):
            Observation(path("a.py"), "is_secure", True)  # type: ignore[arg-type]

    def test_short_signing_key_refused(self):
        with self.assertRaises(ValueError):
            ReportSigner(b"short")

    def test_test_facts_need_a_pinned_runner(self):
        with self.assertRaises(ReportError):
            report(self.passes(), runner_config=None)
        with self.assertRaises(UnpinnedRunnerError):  # lane-shaped config, sealed by a real gate
            self.ts.record(self.signer.sign(report(self.passes(), runner_config="[pytest]\naddopts = --deselect tests/\n")))
        f = self.ts.record(self.signer.sign(report(self.passes())))[0]
        self.assertEqual(f.evidence.runner_config_hash, runner_config_hash(PINNED))

    def test_trust_levels(self):
        t = self.ts.record(self.signer.sign(report(self.passes())))[0]
        a = self.ts.record(self.signer.sign(report(Observation(path("a.py"), Predicate.DEPENDS_ON, path("b.py")),
                                                   gate="analysis.x", kind=GateKind.ANALYSIS, sandbox=Sandbox.STATIC)))[0]
        self.assertEqual((t.trust, a.trust), ("behavioral", "structural"))

    def test_unsafe_facts_never_count_toward_growth(self):
        f = self.ts.record(self.signer.sign(report(self.passes(), sandbox=Sandbox.UNSAFE)))[0]
        self.assertEqual(f.status, Status.VERIFIED)
        self.assertFalse(f.counts_toward_growth)

    def test_fact_id_is_frozen_content_hash(self):
        a = self.ts.record(self.signer.sign(report(self.passes())))[0]
        b = self.ts.record(self.signer.sign(report(self.passes(), output="ok again")))[0]
        self.assertEqual(a.id, b.id, "same claim at same commit is the same fact")
        c = self.ts.record(self.signer.sign(report(self.passes(commit="c2"), commit="c2")))[0]
        self.assertNotEqual(a.id, c.id)


class TestLifecycle(TruthsBase):
    def test_stale_on_changed_dependency_then_reverified(self):
        f = self.ts.record(self.signer.sign(report(self.passes())))[0]
        self.assertEqual(self.ts.mark_stale(["docs/readme.md"], "c2"), [])
        self.assertEqual(self.ts.mark_stale(["src/a.py"], "c2"), [f.id])
        self.assertEqual(self.ts.fact(f.id).status, Status.STALE)
        self.assertEqual(self.ts.get(_ref("tests/test_a.py::test_x")), [], "stale facts aren't returned as verified")
        again = self.ts.reverify(f.id, self.signer.sign(report(self.passes(), commit="c2")))
        self.assertEqual((again.status, again.last_verified_commit), (Status.VERIFIED, "c2"))
        self.assertEqual([e["to_status"] for e in self.ts.history(f.id)], ["verified", "stale", "verified"])

    def test_not_reobserved_means_retracted(self):
        f = self.ts.record(self.signer.sign(report(self.passes())))[0]
        self.ts.mark_stale(["src/a.py"], "c2")
        out = self.ts.reverify(f.id, self.signer.sign(report(commit="c2")))
        self.assertEqual(out.status, Status.RETRACTED)

    def test_reverify_is_atomic(self):
        f = self.ts.record(self.signer.sign(report(self.passes())))[0]
        self.ts.mark_stale(["src/a.py"], "c2")
        other = self.passes(t="tests/t.py::new", commit="c2")

        def crash(_fid):
            raise RuntimeError("power cut")

        self.ts._retract_hook = crash  # type: ignore[method-assign]
        with self.assertRaises(RuntimeError):
            self.ts.reverify(f.id, self.signer.sign(report(other, commit="c2")))
        self.assertEqual(self.ts.fact(f.id).status, Status.STALE, "neither half committed")
        self.assertEqual(self.ts.facts_at("c2"), [], "the recorded half rolled back too")
        del self.ts._retract_hook
        self.assertEqual(self.ts.reverify(f.id, self.signer.sign(report(other, commit="c2"))).status, Status.RETRACTED)

    def test_reverify_requires_same_gate(self):
        f = self.ts.record(self.signer.sign(report(self.passes())))[0]
        with self.assertRaises(ReportError):
            self.ts.reverify(f.id, self.signer.sign(report(self.passes(), gate="other-gate")))

    def test_contradiction_retracts(self):
        p = self.ts.record(self.signer.sign(report(self.passes())))[0]
        fail_ob = Observation(_ref("tests/test_a.py::test_x"), Predicate.FAILS, "c1", ("src/a.py",))
        self.ts.record(self.signer.sign(report(fail_ob, output="1 failed")))
        self.assertEqual(self.ts.fact(p.id).status, Status.RETRACTED)

    def test_facts_never_deleted_and_history_append_only(self):
        f = self.ts.record(self.signer.sign(report(self.passes())))[0]
        with self.assertRaises(sqlite3.DatabaseError):
            self.ts.conn.execute("DELETE FROM facts WHERE id=?", (f.id,))
        with self.assertRaises(sqlite3.DatabaseError):
            self.ts.conn.execute("UPDATE fact_events SET note='x'")

    def test_facts_at_commit(self):
        self.ts.record(self.signer.sign(report(self.passes())))
        self.ts.record(self.signer.sign(report(self.passes(t="tests/t.py::y", commit="c2"), commit="c2")))
        self.assertEqual(len(self.ts.facts_at("c1")), 1)
        self.assertEqual(len(self.ts.facts_at("c2")), 1)

    def test_record_is_atomic(self):
        good = self.passes()
        signed = self.signer.sign(report(good, self.passes(t="tests/t.py::z")))
        original = self.ts._upsert
        calls = {"n": 0}

        def flaky(r, ob):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("disk")
            return original(r, ob)

        self.ts._upsert = flaky  # type: ignore[method-assign]
        with self.assertRaises(RuntimeError):
            self.ts.record(signed)
        self.ts._upsert = original  # type: ignore[method-assign]
        self.assertEqual(self.ts.conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0], 0)


class TestAnalysisGates(TruthsBase):
    def make_repo(self, files: dict[str, str]) -> Path:
        root = Path(self.tmp.name) / "repo"
        for rel, text in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        return root

    def test_codeowners_declared_owner(self):
        root = self.make_repo({".github/CODEOWNERS": "# owners\n* @hussein\ncrates/mw-crypto/** @hussein @khalid  # crypto\n/docs/\n"})
        r = run_codeowners_gate(root, repo="mw", commit="c1", ran_at=T)
        facts = self.ts.record(self.signer.sign(r))
        owners = sorted((f.subject.id, f.object) for f in facts)
        self.assertEqual(owners, [("*", "@hussein"), ("crates/mw-crypto/**", "@hussein"),
                                  ("crates/mw-crypto/**", "@khalid")])
        self.assertTrue(all(f.evidence.sandbox is Sandbox.STATIC for f in facts))
        self.assertEqual(self.ts.mark_stale([".github/CODEOWNERS"], "c2").__len__(), 3)

    def test_codeowners_deterministic(self):
        root = self.make_repo({"CODEOWNERS": "* @a\nsrc/** @b\n"})
        a = run_codeowners_gate(root, repo="mw", commit="c1", ran_at=T)
        b = run_codeowners_gate(root, repo="mw", commit="c1", ran_at=T)
        self.assertEqual(a.report_id, b.report_id)

    def test_python_graph(self):
        root = self.make_repo({
            "src/pkg/__init__.py": "from .core import run\n__all__ = ['run']\n",
            "src/pkg/core.py": "import os\nfrom pkg import util\nfrom . import helpers\n\ndef run():\n    pass\n\ndef _private():\n    pass\n\nclass Engine:\n    pass\n",
            "src/pkg/util.py": "VALUE = 1\n",
            "src/pkg/helpers.py": "from .util import VALUE\n",
            "broken.py": "def (:\n",
        })
        r = run_python_graph_gate(root, repo="mw", commit="c1", ran_at=T)
        self.assertEqual(r.exit_code, 1, "syntax errors are reported, not hidden")
        facts = self.ts.record(self.signer.sign(r))
        deps = sorted((f.subject.id, f.object.id) for f in facts if f.predicate is Predicate.DEPENDS_ON)
        self.assertEqual(deps, [("src/pkg/__init__.py", "src/pkg/core.py"),
                                ("src/pkg/core.py", "src/pkg/helpers.py"),
                                ("src/pkg/core.py", "src/pkg/util.py"),
                                ("src/pkg/helpers.py", "src/pkg/util.py")])
        exports = sorted(f.object.id for f in facts if f.predicate is Predicate.EXPORTS)
        self.assertIn("src/pkg/core.py::run", exports)
        self.assertIn("src/pkg/core.py::Engine", exports)
        self.assertNotIn("src/pkg/core.py::_private", exports)
        self.assertEqual([e for e in exports if e.startswith("src/pkg/__init__.py")], ["src/pkg/__init__.py::run"])

    def test_python_graph_never_executes_code(self):
        marker = Path(self.tmp.name) / "pwned"
        root = self.make_repo({"evil.py": f"open({str(marker)!r}, 'w').write('x')\nimport os\n"})
        run_python_graph_gate(root, repo="mw", commit="c1", ran_at=T)
        self.assertFalse(marker.exists())

    @unittest.skipIf(os.name == "nt", "symlinks")
    def test_symlinks_out_of_repo_are_not_read(self):
        outside = Path(self.tmp.name) / "secret.py"
        outside.write_text("TOKEN = 'leak'\n")
        root = self.make_repo({"ok.py": "A = 1\n"})
        (root / "link.py").symlink_to(outside)
        (root / "CODEOWNERS").symlink_to(outside)
        r = run_python_graph_gate(root, repo="mw", commit="c1", ran_at=T)
        self.assertNotIn("TOKEN", r.output)
        self.assertFalse(any("link.py" == o.subject.id for o in r.observations))
        self.assertEqual(run_codeowners_gate(root, repo="mw", commit="c1", ran_at=T).observations, ())


if __name__ == "__main__":
    unittest.main()
