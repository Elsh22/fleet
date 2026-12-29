"""v0.4.6: model tiers, context pack, scout brief, explorer subagent, cost by tier,
plus the 6a follow-ups (skipped install scripts, dependency diff, pip path, baseline routing)."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from fleet import context as ctx
from fleet.deps import DepsCache, cache_key, dependency_diff, detect, packages_with_install_scripts
from fleet.gates import PYTEST_BASE, failure_disposition, injected_pytest_argv, pinned_pytest_argv
from fleet.policy import DEFAULT_FLEET_TOML, PolicyConfigError, _canonical, parse_config, resolve_models
from fleet.roles import Role
from fleet.sandbox import EXPLORER_AGENT_PATH, LaneSpec, audit_argv, explorer_agent_markdown, lane_argv, write_settings
from fleet.status import render
from fleet.store import GuardError, Store
from fleet.tiers import Phase, choose_model, should_scout, tier_for, validate_scout_brief
from fleet.transitions import RESUME_AT, MissionEvent as E, MissionState as S

REPO = Path(__file__).resolve().parents[2]
MODELS = '\n[assets.claude.models]\nscout = "haiku"\nbuild = "sonnet"\nstrong = "opus"\n'


def cfg(extra: str = "", base: str = DEFAULT_FLEET_TOML):
    return parse_config(tomllib.loads(base + extra))


# ---------- tiers ----------

class TestTierRouting(unittest.TestCase):
    def test_fixed_rules(self):
        self.assertEqual(tier_for(Phase.SCOUT), "scout")
        self.assertEqual(tier_for(Phase.INTAKE), "strong")
        self.assertEqual(tier_for(Phase.BUILD, 0), "build")
        self.assertEqual(tier_for(Phase.REVIEW), "strong")
        self.assertEqual(tier_for(Phase.REVIEW, review_tier="build"), "build")

    def test_attempt_two_uses_strong(self):
        c = cfg(MODELS)
        self.assertEqual(choose_model(c, "claude", Phase.BUILD, attempt=0).model, "sonnet")
        for attempt in (1, 2):
            ch = choose_model(c, "claude", Phase.BUILD, attempt=attempt)
            self.assertEqual((ch.tier, ch.model), ("strong", "opus"))

    def test_single_model_asset_works_for_every_phase(self):
        c = cfg('\n[assets.claude.models]\nbuild = "sonnet"\n')
        for phase in Phase:
            for attempt in (0, 1):
                self.assertEqual(choose_model(c, "claude", phase, attempt).model, "sonnet", (phase, attempt))

    def test_partial_models_borrow_nearest_tier(self):
        self.assertEqual(dict(resolve_models({"scout": "haiku", "strong": "opus"})),
                         {"scout": "haiku", "build": "opus", "strong": "opus"})
        self.assertEqual(resolve_models({}), ())

    def test_no_models_means_cli_default(self):
        self.assertIsNone(choose_model(cfg(), "claude", Phase.BUILD).model)

    def test_routing_config_and_errors(self):
        c = cfg('\n[routing]\nscout = false\nreview_tier = "build"\n')
        self.assertFalse(should_scout(c))
        self.assertEqual(choose_model(c, "claude", Phase.REVIEW).tier, "build")
        self.assertTrue(should_scout(cfg()))
        self.assertFalse(should_scout(cfg(), profile_scout=False))
        bad = ['\n[routing]\nreview_tier = "huge"\n', '\n[routing]\nscout = "yes"\n',
               '\n[routing]\nmodel = "x"\n', '\n[assets.claude.models]\nfast = "haiku"\n',
               '\n[assets.claude.models]\nbuild = "bad model\\nname"\n']
        for extra in bad:
            with self.assertRaises(PolicyConfigError, msg=extra):
                cfg(extra)

    def test_policy_hash_is_additive(self):
        plain = cfg()
        self.assertNotIn("models", _canonical(plain))
        self.assertNotIn("routing", _canonical(plain))
        self.assertNotEqual(plain.policy_hash, cfg(MODELS).policy_hash)
        self.assertNotEqual(plain.policy_hash, cfg('\n[routing]\nscout = false\n').policy_hash)


# ---------- context pack ----------

class Tree(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "src" / "up").mkdir(parents=True)
        (self.tmp / "src" / "up" / "uploader.py").write_text(
            "def upload_chunk(data):\n    return RetryPolicy().run(data)\n")
        (self.tmp / "src" / "up" / "retry.py").write_text("class RetryPolicy:\n    pass\n")
        (self.tmp / "docs").mkdir()
        (self.tmp / "docs" / "notes.md").write_text("upload_chunk mentioned outside scope\n")
        (self.tmp / "node_modules").mkdir()
        (self.tmp / "node_modules" / "x.js").write_text("upload_chunk\n")
        outside = Path(tempfile.mkdtemp()) / "secret.py"
        outside.write_text("upload_chunk = 'outside'\n")
        (self.tmp / "src" / "up" / "link.py").symlink_to(outside)


class TestContextPack(Tree):
    MISSION = "Add exponential backoff to `upload_chunk` using RetryPolicy, with tests."

    def test_identifiers(self):
        ids = ctx.mission_identifiers(self.MISSION + " Also touch config.retry_max and the uploader_queue.")
        for want in ("upload_chunk", "RetryPolicy", "retry_max", "uploader_queue"):
            self.assertIn(want, ids)
        self.assertNotIn("tests", ids)

    def test_scope_hits_and_skips(self):
        for use_rg in (True, False):
            with mock.patch("fleet.context.shutil.which", return_value="/usr/bin/rg" if use_rg else None):
                if use_rg and not __import__("shutil").which("rg"):
                    continue
                pack = ctx.build_context_pack(self.tmp, ["src/**"], self.MISSION)
            self.assertEqual(pack.files, ("src/up/retry.py", "src/up/uploader.py"), "symlink and out-of-scope skipped")
            paths = {h.path for h in pack.hits}
            self.assertEqual(paths, {"src/up/retry.py", "src/up/uploader.py"}, use_rg)
            self.assertIn("upload_chunk", pack.render())

    def test_zero_model_calls(self):
        calls = []
        real = subprocess.run

        def spy(argv, *a, **k):
            calls.append(argv[0])
            return real(argv, *a, **k)
        with mock.patch("fleet.context.subprocess.run", spy):
            ctx.build_context_pack(self.tmp, ["src/**"], self.MISSION)
        self.assertTrue(set(calls) <= {"rg"}, calls)
        out = subprocess.run([sys.executable, "-c",
                              "import sys, fleet.context as c; "
                              f"c.build_context_pack({str(self.tmp)!r}, ['src/**'], 'upload_chunk'); "
                              "print([m for m in sys.modules if m.startswith('fleet.adapters')])"],
                             cwd=REPO, capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout.strip(), "[]")

    def test_render_is_bounded(self):
        pack = ctx.build_context_pack(self.tmp, ["src/**"], self.MISSION)
        self.assertLessEqual(len(pack.render(max_chars=200)), 200)

    def test_uses_only_verified_truths(self):
        from telperion.api import TruthStore
        from telperion.reports import GateReport, ReportSigner
        from telperion.schema import EntityKind, EntityRef, Observation, Predicate
        signer = ReportSigner(b"k" * 32)
        ts = TruthStore(":memory:", signer)
        ob = Observation(EntityRef(EntityKind.PATH, "src/up/retry.py"), Predicate.EXPORTS,
                         EntityRef(EntityKind.SYMBOL, "src/up/retry.py::RetryPolicy"), ("src/up/retry.py",))
        rep = GateReport("python-graph", "analysis", "ast v1", "out", 0, "static", "r", "c1",
                         "2026-12-20T00:00:00Z", (ob,))
        ts.record(signer.sign(rep))
        pack = ctx.build_context_pack(self.tmp, ["src/**"], self.MISSION, truths=ts, repo="r")
        self.assertEqual(pack.exports, {"src/up/retry.py": ("RetryPolicy",)})
        ts.mark_stale(["src/up/retry.py"], "c2")
        self.assertEqual(ctx.build_context_pack(self.tmp, ["src/**"], self.MISSION, truths=ts, repo="r").exports, {})


# ---------- scout brief ----------

class TestScoutBrief(Tree):
    def brief(self, files, summary="Uploader calls RetryPolicy."):
        return "Sure!\n" + json.dumps({"summary": summary, "files": files})

    def test_good_brief(self):
        b, why = validate_scout_brief(self.brief([{"path": "src/up/uploader.py", "why": "has upload_chunk"}]),
                                      ["src/**"], self.tmp)
        self.assertEqual(why, "ok")
        self.assertEqual(b.files[0].path, "src/up/uploader.py")
        self.assertIn("checked to exist", b.render())

    def test_bad_briefs_are_dropped(self):
        cases = {
            "missing": [{"path": "src/up/nope.py", "why": "x"}],
            "out of scope": [{"path": "docs/notes.md", "why": "x"}],
            "escapes": [{"path": "../etc/passwd", "why": "x"}],
            "symlink out": [{"path": "src/up/link.py", "why": "x"}],
            "too many": [{"path": "src/up/uploader.py", "why": "x"}] * 31,
            "bad shape": [{"file": "src/up/uploader.py"}],
        }
        for label, files in cases.items():
            b, why = validate_scout_brief(self.brief(files), ["src/**"], self.tmp)
            self.assertIsNone(b, label)
            self.assertNotEqual(why, "ok")
        # one good file plus one invented file drops the whole brief
        b, _ = validate_scout_brief(self.brief([{"path": "src/up/uploader.py", "why": "x"},
                                                {"path": "src/up/ghost.py", "why": "x"}]), ["src/**"], self.tmp)
        self.assertIsNone(b)

    def test_never_raises(self):
        for junk in ("", "no json here", "{", '{"files": 3}', '{"summary": 1, "files": []}', "\x00" * 50,
                     '{"summary": "s", "files": [{"path": "a\\u0000b", "why": "x"}]}'):
            b, why = validate_scout_brief(junk, ["src/**"], self.tmp)
            self.assertIsNone(b, junk)


# ---------- explorer subagent ----------

class TestExplorer(unittest.TestCase):
    def spec(self, cli="claude", model="haiku"):
        tmp = Path(tempfile.mkdtemp())
        return LaneSpec("m-1", "img", cli, Role.BUILD, tmp / "w", tmp / "io", ("api.anthropic.com",),
                        Path("/Users/h"), tmp / "settings", explorer_model=model)

    def test_mounted_from_fleet_settings_and_passes_audit(self):
        s = self.spec()
        write_settings(s)
        argv = lane_argv(s, ["claude"])
        mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
        self.assertTrue(any(m.endswith(f"/home/fleet/{EXPLORER_AGENT_PATH}:ro") for m in mounts))
        self.assertEqual(audit_argv(argv, s.host_home, []), [])
        md = (s.settings_dir / "claude-explorer.md").read_text()
        self.assertIn("model: haiku", md)
        self.assertIn("tools: Read, Grep, Glob", md)

    def test_not_mounted_without_model_or_for_other_clis(self):
        for s in (self.spec(model=None), self.spec(cli="codex")):
            self.assertFalse(any(EXPLORER_AGENT_PATH in a for a in lane_argv(s, ["x"])))

    def test_model_name_cannot_inject_frontmatter(self):
        with self.assertRaises(ValueError):
            self.spec(model="haiku\ntools: Bash")
        self.assertEqual(explorer_agent_markdown("haiku").count("---"), 2)


# ---------- cost by tier ----------

class TestCostByTier(unittest.TestCase):
    def test_runner_tags_tier_and_ledger_keeps_it(self):
        from fleet.adapters.base import AdapterResult, Outcome
        from fleet.adapters.runner import _tag
        r = AdapterResult("claude", "anthropic", "2.1.353", "haiku", "reported", Outcome.OK, "answer", 0, 10)
        led = _tag(r, "scout").to_ledger()
        self.assertEqual(led["tier"], "scout")
        self.assertNotIn("text", led)

    def test_cost_per_merged_mission(self):
        st = Store(":memory:")
        for mid in ("T1", "T2"):
            st.create_mission(mid, title=mid, acceptance_cmd="pytest")
        with self.assertRaises(GuardError):
            st.record_adapter_run("T1", {"text": "leak", "tier": "build"}, phase="build")
        st.record_adapter_run("T1", {"tier": "scout", "cost_usd": 0.01, "input_tokens": 100}, phase="scout")
        st.record_adapter_run("T1", {"tier": "build", "cost_usd": 0.20, "output_tokens": 50}, phase="build")
        st.record_adapter_run("T2", {"tier": "build", "cost_usd": 0.50}, phase="build")
        st.conn.execute("UPDATE missions SET state='merged' WHERE id='T1'")  # only T1 merged
        st.record_adapter_run("T2", {"tier": "build", "cost_usd": None, "input_tokens": 400}, phase="build")  # codex
        c = st.cost_by_tier()
        self.assertEqual(c["merged_missions"], 1)
        self.assertAlmostEqual(c["tiers"]["build"]["cost_usd"], 0.70)
        # spend on the unmerged mission T2 still counts toward the price of a merge
        self.assertAlmostEqual(c["tiers"]["build"]["cost_per_merged_mission_usd"], 0.70)
        self.assertAlmostEqual(c["cost_per_merged_mission_usd"], 0.71)
        self.assertEqual((c["runs"], c["runs_with_cost"]), (4, 3))
        self.assertEqual(c["tokens_per_merged_mission"], 550)
        self.assertTrue(st.verify_ledger_chain())
        text = render(st)
        self.assertIn("scout", text)
        self.assertIn("reported no cost", text)
        empty = Store(":memory:").cost_by_tier()
        self.assertIsNone(empty["cost_per_merged_mission_usd"])

    def test_fresh_and_cached_input_shown_apart(self):
        st = Store(":memory:")
        st.create_mission("T1", title="T1", acceptance_cmd="pytest")
        # Claude-shaped: 88,012 read, 85,000 of it from cache; Codex-shaped: 900 read, 800 cached
        st.record_adapter_run("T1", {"tier": "build", "input_tokens": 88_012, "cached_input_tokens": 85_000,
                                     "output_tokens": 900}, phase="build")
        st.record_adapter_run("T1", {"tier": "scout", "input_tokens": 900, "cached_input_tokens": 800,
                                     "output_tokens": 50}, phase="scout")
        st.conn.execute("UPDATE missions SET state='merged' WHERE id='T1'")
        c = st.cost_by_tier()
        b = c["tiers"]["build"]
        self.assertEqual((b["fresh_input_per_merged_mission"], b["cached_input_per_merged_mission"],
                          b["output_per_merged_mission"]), (3_012, 85_000, 900))
        self.assertEqual((c["fresh_input_per_merged_mission"], c["cached_input_per_merged_mission"]), (3_112, 85_800))
        text = render(st)
        for col in ("FRESH IN", "CACHED IN", "OUT"):
            self.assertIn(col, text)
        self.assertNotIn("TOK/MERGED", text, "no single summed token column")
        build_line = next(line for line in text.splitlines() if line.strip().startswith("build"))
        self.assertIn("3012", build_line)
        self.assertIn("85000", build_line)


# ---------- boundary: gates, policy, merge never touch adapters ----------

GATE_MODULES = ("fleet.gates", "fleet.gate_run", "fleet.junit", "fleet.mission", "fleet.deps", "fleet.bundles", "fleet.policy", "fleet.store", "fleet.sandbox",
                "fleet.transitions", "fleet.secrets_scan", "fleet.analysis", "fleet.context", "fleet.tiers",
                "fleet.status", "telperion.api")


class TestBoundary(unittest.TestCase):
    def test_gate_and_merge_code_never_imports_adapters(self):
        code = ("import sys, importlib\n"
                f"for m in {GATE_MODULES!r}: importlib.import_module(m)\n"
                "print([m for m in sys.modules if m.startswith('fleet.adapters')])")
        out = subprocess.run([sys.executable, "-c", code], cwd=REPO, capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout.strip(), "[]")

    def test_no_adapter_import_statements(self):
        for mod in GATE_MODULES:
            # fleet.* from the repo tree (never an installed copy); telperion.api is installed, not in-repo
            path = REPO / (mod.replace(".", "/") + ".py") if mod.startswith("fleet.") else Path(importlib.util.find_spec(mod).origin)
            src = path.read_text()
            for node in ast.walk(ast.parse(src)):
                names = []
                if isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                elif isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                self.assertFalse([n for n in names if n.startswith("fleet.adapters")], mod)


# ---------- 6a follow-ups ----------

class TestSkippedInstallScripts(unittest.TestCase):
    def nm(self) -> Path:
        root = Path(tempfile.mkdtemp())
        def pkg(path, name, version, scripts=None, gyp=False):
            d = root / "node_modules" / path
            d.mkdir(parents=True)
            (d / "package.json").write_text(json.dumps({"name": name, "version": version, "scripts": scripts or {}}))
            if gyp:
                (d / "binding.gyp").write_text("{}")
        pkg("esbuild", "esbuild", "0.24.0", {"postinstall": "node install.js"})
        pkg("@prisma/engines", "@prisma/engines", "6.1.0", {"install": "node download"})
        pkg("left-pad", "left-pad", "1.3.0", {"test": "node t"})
        pkg("bcrypt", "bcrypt", "5.1.1", gyp=True)
        pkg("a/node_modules/sharp", "sharp", "0.33.5", {"preinstall": "x"})
        (root / "node_modules" / "src-only").mkdir()
        (root / "node_modules" / "src-only" / "package.json").write_text("not json")
        return root

    def test_detects_install_scripts(self):
        self.assertEqual(packages_with_install_scripts(self.nm()),
                         ["@prisma/engines@6.1.0", "bcrypt@5.1.1", "esbuild@0.24.0", "sharp@0.33.5"])

    def test_recorded_in_cache_manifest(self):
        root = self.nm()
        files = {"package.json": b"{}", "package-lock.json": b'{"lockfileVersion":3}'}
        for allow, want in ((False, 4), (True, 0)):
            (plan,) = detect(files, allow_builds=allow)
            cache = DepsCache(Path(tempfile.mkdtemp()))
            key = cache_key(plan, files, "img")
            st = cache.staging(key)
            os.rmdir(st)
            import shutil
            shutil.copytree(root, st, symlinks=True)
            cache.seal(key, st, plan, "img", "abc")
            self.assertEqual(len(cache.skipped_install_scripts(key)), want)


def lock(pkgs: dict) -> bytes:
    return json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "app"}, **pkgs}}).encode()


class TestDependencyDiff(unittest.TestCase):
    def test_npm(self):
        old = {"package-lock.json": lock({"node_modules/left-pad": {"version": "1.3.0"},
                                          "node_modules/chalk": {"version": "4.1.2"}})}
        new = {"package-lock.json": lock({"node_modules/left-pad": {"version": "1.3.1"},
                                          "node_modules/esbuild": {"version": "0.24.0", "hasInstallScript": True},
                                          "node_modules/a/node_modules/chalk": {"version": "5.0.0"}})}
        d = dependency_diff(old, new)
        lines = d.render().splitlines()
        self.assertIn("+ esbuild 0.24.0  [install script]", lines)
        self.assertIn("~ left-pad 1.3.0 -> 1.3.1", lines)
        self.assertIn("- chalk 4.1.2", lines)
        self.assertIn("+ chalk (in node_modules/a) 5.0.0", lines)
        self.assertEqual([c.name for c in d.flagged], ["esbuild"])
        self.assertTrue(lines[0].startswith("Dependencies: 2 added, 1 changed, 1 removed; 1 flagged"))

    def test_uv_and_requirements_and_unparsed(self):
        old = {"uv.lock": b'version = 1\n[[package]]\nname = "httpx"\nversion = "0.27.0"\nwheels = [{url = "u"}]\n',
               "requirements.txt": b"Requests==2.31.0 --hash=sha256:aa\n"}
        new = {"uv.lock": b'version = 1\n[[package]]\nname = "httpx"\nversion = "0.28.1"\nwheels = [{url = "u"}]\n'
                          b'[[package]]\nname = "lxml-src"\nversion = "5.0"\nsdist = {url = "s"}\n',
               "requirements.txt": b"requests==2.32.3 --hash=sha256:bb\n", "pnpm-lock.yaml": b"x"}
        text = dependency_diff(old, new).render()
        self.assertIn("~ httpx 0.27.0 -> 0.28.1", text)
        self.assertIn("+ lxml-src 5.0  [builds from source]", text)
        self.assertIn("~ requests 2.31.0 -> 2.32.3", text)
        self.assertIn("pnpm-lock.yaml changed", text)
        self.assertEqual(dependency_diff({}, {}).render(), "No dependency changes.")


class TestPipPath(unittest.TestCase):
    def test_no_deps_only_with_hashes(self):
        hashed = {"requirements.txt": b"pytest==8.3.4 --hash=sha256:" + b"a" * 64 + b"\n"}
        (p,) = detect(hashed)
        self.assertIn("--no-deps", p.command)
        self.assertIn("--require-hashes", p.command)
        (u,) = detect({"requirements.txt": b"pytest==8.3.4\n"}, allow_unhashed=True)
        self.assertNotIn("--no-deps", u.command)
        self.assertNotIn("--require-hashes", u.command)


class TestGateHelpers(unittest.TestCase):
    def test_pinned_runner_uses_python_m_pytest(self):
        self.assertIn("--rootdir=/work", pinned_pytest_argv("/fleet/pytest.ini"))
        self.assertIn("-p", pinned_pytest_argv("c.ini", plugins=["xdist.plugin"]))
        with self.assertRaises(ValueError):
            pinned_pytest_argv("c.ini", plugins=["x; rm -rf /"])
        argv = pinned_pytest_argv("/fleet/pytest.ini", ["tests/test_a.py"])
        self.assertEqual(tuple(argv[:3]), PYTEST_BASE)
        self.assertEqual(argv[argv.index("-c") + 1], "/fleet/pytest.ini")
        self.assertIn("addopts=", argv)
        self.assertNotIn("pytest", argv[0])

    @unittest.skipUnless(__import__("importlib").util.find_spec("pytest"), "needs pytest")
    def test_real_pytest_node_ids_are_unique_under_fleet_config(self):
        import os, re, subprocess, sys, tempfile
        from pathlib import Path
        from fleet.gates import PYTEST_ENV
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()   # macOS: /var is a symlink to /private/var; rootdir must match cwd
            (root / "fleet").mkdir()
            (root / "fleet" / "pytest.ini").write_text("[pytest]\n")
            work = root / "work"
            for sub, body in (("tests", "assert True"), ("other", "assert False")):
                (work / sub).mkdir(parents=True)
                (work / sub / "__init__.py").write_text("")
                (work / sub / "test_a.py").write_text(f"def test_a():\n    {body}\n")
            (work / "pytest.ini").write_text("[pytest]\naddopts = --deselect other/test_a.py::test_a\n")
            argv = [sys.executable, *pinned_pytest_argv(str(root / "fleet" / "pytest.ini"), ["tests", "other"],
                                                        rootdir=str(work))[1:]]
            env = {**{k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}, **PYTEST_ENV,
                   "PYTHONPATH": os.pathsep.join(sys.path)}
            out = subprocess.run(argv, cwd=work, env=env, capture_output=True, text=True, timeout=120).stdout
            ids = re.findall(r"^(PASSED|FAILED) (\S+)", out, re.M)
            self.assertEqual(sorted(ids), [("FAILED", "other/test_a.py::test_a"), ("PASSED", "tests/test_a.py::test_a")],
                             out)

    def test_injected_tests_skip_conftest_when_possible(self):
        self.assertIn("--noconftest", injected_pytest_argv("c.ini", ["t.py"], needs_repo_fixtures=False))
        self.assertNotIn("--noconftest", injected_pytest_argv("c.ini", ["t.py"], needs_repo_fixtures=True))

    def test_failure_disposition(self):
        self.assertIs(failure_disposition([], ["x"]).event, E.GATES_PASSED)
        v = failure_disposition(["a", "b"], ["a", "b", "c"])
        self.assertIs(v.event, E.GATES_PASSED, "pre-existing reds don't block the fleet")
        self.assertIn("pre-existing", v.reason)
        acc = failure_disposition(["t_accept"], ["t_accept"], acceptance_failures=["t_accept"])
        self.assertIs(acc.event, E.GATE_FAILED, "acceptance failures are never excused by the baseline")
        self.assertEqual(acc.new_failures, ("t_accept",))
        self.assertIs(failure_disposition(["a"], None).event, E.ENV_FAILURE)
        v = failure_disposition(["a", "new"], ["a"])
        self.assertEqual((v.event, v.new_failures), (E.GATE_FAILED, ("new",)))
        pkgs = ["esbuild@0.24.0", "@prisma/engines@6.1.0"]
        missing = "Error: Cannot find module '@esbuild/linux-x64'"
        v = failure_disposition(["new"], [], added_packages_with_install_scripts=pkgs, failure_output={"new": missing})
        self.assertIs(v.event, E.ENV_FAILURE)
        self.assertIn("esbuild", v.reason)

    def test_install_scripts_alone_dont_excuse_a_break(self):
        pkgs = ["esbuild@0.24.0"]
        # adding esbuild isn't enough: the failure has to point at it
        v = failure_disposition(["t"], [], added_packages_with_install_scripts=pkgs,
                                failure_output={"t": "AssertionError: expected 3, got 4"})
        self.assertIs(v.event, E.GATE_FAILED)
        v = failure_disposition(["t"], [], added_packages_with_install_scripts=pkgs)  # no output at all
        self.assertIs(v.event, E.GATE_FAILED)
        # one explained failure plus one real break stays the lane's
        v = failure_disposition(["a", "b"], [], added_packages_with_install_scripts=pkgs,
                                failure_output={"a": "Cannot find module 'esbuild'", "b": "assert 1 == 2"})
        self.assertIs(v.event, E.GATE_FAILED)
        self.assertIn("1 don't point", v.reason)
        # naming a package without a missing-module error isn't enough either
        v = failure_disposition(["t"], [], added_packages_with_install_scripts=pkgs,
                                failure_output={"t": "esbuild produced the wrong bundle size"})
        self.assertIs(v.event, E.GATE_FAILED)

    def test_points_at_skipped_script(self):
        from fleet.gates import points_at_skipped_script as f
        self.assertEqual(f("Error: Could not load the sharp module", ["sharp@0.33.5", "esbuild@0.24.0"]), ["sharp"])
        self.assertEqual(f("prisma engine binary not found", ["@prisma/engines@6.1.0"]), ["@prisma/engines"])
        self.assertEqual(f("ModuleNotFoundError: No module named 'requests'", ["esbuild@0.24.0"]), [])
        self.assertEqual(f("Cannot find module 'esbuild-wasm-extra'", ["esbuild@0.24.0"]), [], "whole words only")

    def test_env_failure_goes_to_human_without_burning_attempts(self):
        self.assertEqual(RESUME_AT[(S.CHECKING, E.ENV_FAILURE)], "checking")
        st = Store(":memory:")
        st.create_mission("T1", title="t", acceptance_cmd="pytest")
        st.transition("T1", E.CONFIRM)
        st.transition("T1", E.ASSIGN, asset="claude", lease_owner="w")
        st.transition("T1", E.SANDBOX_READY)
        st.transition("T1", E.BUILD_SUCCEEDED, bundle_ref="b1")
        r = st.transition("T1", E.ENV_FAILURE, reason="baseline also red")
        self.assertIs(r.to_state, S.BLOCKED_HUMAN)
        self.assertEqual(r.counters["attempts"], 0)
        st.transition("T1", E.HUMAN_RESOLVE)
        m = st.get("T1")
        self.assertEqual((m["state"], m["bundle_ref"]), (S.CHECKING, "b1"))


if __name__ == "__main__":
    unittest.main()
