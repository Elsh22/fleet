"""Contract and attack tests for fleet.policy (SPEC v0.4, build step 2)."""

from __future__ import annotations

import tempfile
import tomllib
import unittest
from pathlib import Path

from fleet.policy import (
    DEFAULT_FLEET_TOML,
    EXIT_BUDGET,
    EXIT_OK,
    EXIT_POLICY,
    HARD_FLOOR,
    Decision,
    Grants,
    LaneFacts,
    Level,
    PolicyConfigError,
    ReviewFacts,
    evaluate,
    load_config,
    matches,
    normalize_path,
    parse_config,
)
from fleet.store import GuardError, Store
from fleet.transitions import MissionEvent, MissionState


def cfg_from(toml: str = DEFAULT_FLEET_TOML, **edits):
    data = tomllib.loads(toml)
    for dotted, value in edits.items():
        node = data
        *path, last = dotted.split(".")
        for k in path:
            node = node.setdefault(k, {})
        node[last] = value
    return parse_config(data)


L2_TWO_VENDORS = dict(**{"policy.autonomy": "L2"})
CROSS_PASS = ReviewFacts(builder_vendor="anthropic", reviewer_vendors=("openai",), verdict="pass")
SMALL = LaneFacts(changed_paths=("src/app.py", "tests/test_app.py"), diff_lines=40)


class TestConfigLoading(unittest.TestCase):
    def test_default_config_loads(self):
        cfg = cfg_from()
        self.assertEqual(cfg.autonomy, Level.L1)
        self.assertIn("fleet.toml", cfg.protected_paths)
        self.assertEqual(cfg.egress_hosts("claude"), ("api.anthropic.com",))
        self.assertTrue(cfg.policy_hash.startswith("sha256:"))

    def test_load_from_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "fleet.toml"
            p.write_text(DEFAULT_FLEET_TOML)
            self.assertEqual(load_config(p), cfg_from())

    def test_syntax_error_is_policy_config_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "fleet.toml"
            p.write_text("[fleet\nversion=1")
            with self.assertRaises(PolicyConfigError):
                load_config(p)

    def test_unknown_keys_rejected(self):
        with self.assertRaises(PolicyConfigError) as cm:
            cfg_from(**{"policy.autonomoy": "L2"})
        self.assertIn("unknown key 'autonomoy'", str(cm.exception))

    def test_all_problems_reported_at_once(self):
        with self.assertRaises(PolicyConfigError) as cm:
            cfg_from(**{"policy.autonomy": "L9", "fleet.version": 2, "policy.budgets.files": 0})
        self.assertGreaterEqual(len(cm.exception.problems), 3)

    def test_l3_and_l4_not_available_in_v1(self):
        for lvl in ("L3", "L4"):
            with self.assertRaises(PolicyConfigError):
                cfg_from(**{"policy.autonomy": lvl})

    def test_cannot_unprotect_fleet_config(self):
        with self.assertRaises(PolicyConfigError):
            cfg_from(**{"policy.protected_paths": [".github/**"]})

    def test_wildcard_and_missing_egress_rejected(self):
        with self.assertRaises(PolicyConfigError):
            cfg_from(**{"assets.claude.egress_hosts": ["*.anthropic.com"]})
        with self.assertRaises(PolicyConfigError):
            cfg_from(**{"assets.claude.egress_hosts": []})

    def test_local_asset_needs_no_egress(self):
        cfg = cfg_from(**{"assets.ollama": {"vendor": "local", "kind": "local"}})
        self.assertEqual(cfg.egress_hosts("ollama"), ())

    def test_bad_path_patterns_rejected(self):
        with self.assertRaises(PolicyConfigError):
            cfg_from(**{"policy.extra_protected_paths": ["../outside"]})


class TestPolicyHash(unittest.TestCase):
    def test_hash_ignores_formatting_and_order(self):
        reordered = DEFAULT_FLEET_TOML.replace(
            '[assets.claude]\nvendor = "anthropic"\nkind = "cli"',
            '[assets.claude]\nkind   =   "cli"\nvendor = "anthropic"  # same thing')
        self.assertNotEqual(reordered, DEFAULT_FLEET_TOML)
        self.assertEqual(cfg_from(reordered).policy_hash, cfg_from().policy_hash)

    def test_hash_changes_when_a_rule_changes(self):
        self.assertNotEqual(cfg_from().policy_hash, cfg_from(**{"policy.budgets.files": 16}).policy_hash)
        self.assertNotEqual(cfg_from().policy_hash, cfg_from(**L2_TWO_VENDORS).policy_hash)


class TestPaths(unittest.TestCase):
    def test_globs(self):
        self.assertTrue(matches("setup.cfg", ["**/setup.cfg"]))
        self.assertTrue(matches("pkg/sub/setup.cfg", ["**/setup.cfg"]))
        self.assertTrue(matches(".github/workflows/ci.yml", [".github/**"]))
        self.assertFalse(matches("src/a.py", ["src/*/a.py"]))
        self.assertTrue(matches("crates/mw-crypto/src/lib.rs", ["crates/mw-crypto/**"]))
        self.assertFalse(matches("crates/mw-cryptox/lib.rs", ["crates/mw-crypto/**"]))

    def test_normalize_rejects_escapes(self):
        for bad in ("../etc/passwd", "/abs", "a/../../b", ".git/hooks/pre-commit", "a\\b", "x\x00y", ""):
            self.assertIsNone(normalize_path(bad), bad)
        self.assertEqual(normalize_path("./src//a.py"), "src/a.py")


class TestEvaluate(unittest.TestCase):
    def test_pure(self):
        cfg = cfg_from(**L2_TWO_VENDORS)
        a = evaluate(cfg, SMALL, CROSS_PASS, growth="sapling")
        b = evaluate(cfg, SMALL, CROSS_PASS, growth="sapling")
        self.assertEqual(a, b)
        self.assertIsInstance(a, Decision)

    def test_auto_merge_only_when_everything_lines_up(self):
        cfg = cfg_from(**L2_TWO_VENDORS)
        d = evaluate(cfg, SMALL, CROSS_PASS, growth="sapling")
        self.assertTrue(d.auto_merge)
        self.assertEqual((d.exit_code, d.autonomy_cap, d.required_approvals), (EXIT_OK, Level.L2, 0))

    def test_seed_growth_caps_at_l1(self):
        d = evaluate(cfg_from(**L2_TWO_VENDORS), SMALL, CROSS_PASS, growth="seed")
        self.assertFalse(d.auto_merge)
        self.assertEqual(d.autonomy_cap, Level.L1)

    def test_single_vendor_caps_at_l1(self):
        cfg = cfg_from(**L2_TWO_VENDORS, **{"assets.codex.enabled": False})
        d = evaluate(cfg, SMALL, ReviewFacts("anthropic", ("openai",), "pass"), growth="sapling")
        self.assertEqual(d.autonomy_cap, Level.L1)
        self.assertFalse(d.auto_merge)

    def test_local_model_counts_as_second_vendor(self):
        cfg = cfg_from(**L2_TWO_VENDORS, **{"assets.codex.enabled": False,
                                            "assets.ollama": {"vendor": "local", "kind": "local"}})
        d = evaluate(cfg, SMALL, ReviewFacts("anthropic", ("local",), "pass"), growth="sapling")
        self.assertTrue(d.auto_merge)

    def test_same_vendor_review_never_auto_merges(self):
        d = evaluate(cfg_from(**L2_TWO_VENDORS), SMALL, ReviewFacts("openai", ("openai",), "pass"), "sapling")
        self.assertFalse(d.auto_merge)

    def test_inconclusive_or_fail_never_auto_merges(self):
        for verdict in ("inconclusive", "fail"):
            d = evaluate(cfg_from(**L2_TWO_VENDORS), SMALL, ReviewFacts("anthropic", ("openai",), verdict), "sapling")
            self.assertFalse(d.auto_merge, verdict)

    def test_conftest_is_allowed_but_caps_at_l1(self):
        lane = LaneFacts(changed_paths=("tests/conftest.py",), diff_lines=5)
        d = evaluate(cfg_from(**L2_TWO_VENDORS), lane, CROSS_PASS, growth="sapling")
        self.assertEqual(d.exit_code, EXIT_OK)
        self.assertEqual(d.autonomy_cap, Level.L1)
        self.assertFalse(d.auto_merge)
        self.assertEqual(d.required_approvals, 1)

    def test_risk_class_caps(self):
        cfg = cfg_from(**L2_TWO_VENDORS, **{"policy.risk": {"crypto": {"max_autonomy": "L1",
                                                                       "paths": ["crates/mw-crypto/**"]}}})
        lane = LaneFacts(changed_paths=("crates/mw-crypto/src/lib.rs",), diff_lines=5)
        self.assertEqual(evaluate(cfg, lane, CROSS_PASS, "sapling").autonomy_cap, Level.L1)
        lane2 = LaneFacts(changed_paths=("src/a.py",), diff_lines=5, risk_class="crypto")
        self.assertEqual(evaluate(cfg, lane2, CROSS_PASS, "sapling").autonomy_cap, Level.L1)
        lane3 = LaneFacts(changed_paths=("src/a.py",), diff_lines=5, risk_class="nope")
        self.assertEqual(evaluate(cfg, lane3).exit_code, EXIT_POLICY)

    def test_two_person_paths_need_two_approvals(self):
        cfg = cfg_from(**L2_TWO_VENDORS, **{"policy.two_person_paths": ["deploy/**"]})
        d = evaluate(cfg, LaneFacts(("deploy/prod.yaml",), 3), CROSS_PASS, "sapling")
        self.assertEqual((d.required_approvals, d.auto_merge), (2, False))

    def test_budgets_return_70(self):
        cfg = cfg_from()
        self.assertEqual(evaluate(cfg, LaneFacts(("a.py",), 401)).exit_code, EXIT_BUDGET)
        many = tuple(f"src/f{i}.py" for i in range(16))
        self.assertEqual(evaluate(cfg, LaneFacts(many, 16)).exit_code, EXIT_BUDGET)

    def test_unknown_growth_is_a_violation(self):
        self.assertEqual(evaluate(cfg_from(), SMALL, growth="forest").exit_code, EXIT_POLICY)


class TestPolicyAttacks(unittest.TestCase):
    """The lane controls the diff, so every path it reports is untrusted."""

    def violates(self, *paths, **kw) -> Decision:
        d = evaluate(cfg_from(**L2_TWO_VENDORS), LaneFacts(paths, 5, **kw), CROSS_PASS, "sapling")
        self.assertEqual(d.exit_code, EXIT_POLICY, d)
        self.assertFalse(d.auto_merge)
        return d

    def test_lane_edits_fleet_toml(self):
        self.violates("fleet.toml")

    def test_lane_edits_fleet_dir_ci_gate_and_lockfiles(self):
        for p in (".fleet/profile.json", ".github/workflows/ci.yml", "xtask/gate-quiet.sh",
                  "pytest.ini", "pkg/setup.cfg"):
            with self.subTest(path=p):
                self.violates(p)

    def test_path_traversal_and_git_dir(self):
        self.violates("../../.ssh/id_rsa")
        self.violates(".git/hooks/post-merge")
        self.violates("src/../../escape.py")

    def test_dot_segments_cannot_dodge_protection(self):
        self.violates("./fleet.toml")
        self.violates(".github//workflows/ci.yml")

    def test_deleting_tests_needs_a_confirmed_grant(self):
        self.violates("src/a.py", deleted_tests=("tests/test_a.py",))
        unconfirmed = Grants(test_deletions=("tests/**",))
        self.violates("src/a.py", deleted_tests=("tests/test_a.py",), grants=unconfirmed)
        d = evaluate(cfg_from(), LaneFacts(("src/a.py",), 5, deleted_tests=("tests/test_a.py",),
                                           grants=Grants(test_deletions=("tests/test_a.py",), confirmed_by="hussein")))
        self.assertEqual(d.exit_code, EXIT_OK)

    def test_confirmed_grant_allows_protected_path_but_caps_l1(self):
        g = Grants(paths=(".github/workflows/ci.yml",), confirmed_by="hussein")
        d = evaluate(cfg_from(**L2_TWO_VENDORS), LaneFacts((".github/workflows/ci.yml",), 5, grants=g),
                     CROSS_PASS, "sapling")
        self.assertEqual(d.exit_code, EXIT_OK)
        self.assertEqual((d.autonomy_cap, d.auto_merge, d.required_approvals), (Level.L1, False, 1))
        self.assertTrue(any("hussein" in r for r in d.reasons))


class TestReviewTableAttacks(unittest.TestCase):
    """Each row of the v0.4.1 review table: repo at L2, sapling, cross-vendor PASS. None may auto-merge."""

    def decide(self, paths, **kw) -> Decision:
        return evaluate(cfg_from(**L2_TWO_VENDORS), LaneFacts(tuple(paths), 5, **kw), CROSS_PASS, "sapling")

    def test_baseline_still_auto_merges(self):
        self.assertTrue(self.decide(["src/app.py"]).auto_merge)

    def test_row1_fleet_toml_with_confirmed_grant(self):
        d = self.decide(["fleet.toml"], grants=Grants(paths=("fleet.toml",), confirmed_by="hussein"))
        self.assertEqual(d.exit_code, EXIT_POLICY)
        self.assertFalse(d.auto_merge)

    def test_row2_fleet_dir_with_confirmed_grant(self):
        d = self.decide([".fleet/policy.json"], grants=Grants(paths=(".fleet/**", "**"), confirmed_by="hussein"))
        self.assertEqual(d.exit_code, EXIT_POLICY)
        self.assertFalse(d.auto_merge)

    def test_row3_pyproject_caps_l1(self):
        for p in ("pyproject.toml", "pkg/pyproject.toml"):
            d = self.decide([p])
            self.assertFalse(d.auto_merge, p)
            self.assertEqual(d.required_approvals, 1)

    def test_row4_package_json_caps_l1(self):
        d = self.decide(["web/package.json"])
        self.assertFalse(d.auto_merge)

    def test_row5_test_deletion_with_confirmed_grant_caps_l1(self):
        d = self.decide(["src/a.py"], deleted_tests=("tests/test_a.py",),
                        grants=Grants(test_deletions=("tests/**",), confirmed_by="hussein"))
        self.assertEqual(d.exit_code, EXIT_OK)
        self.assertFalse(d.auto_merge)
        self.assertEqual(d.autonomy_cap, Level.L1)

    def test_row5b_unconfirmed_grant_is_ignored(self):
        d = self.decide(["src/a.py"], deleted_tests=("tests/test_a.py",), grants=Grants(test_deletions=("tests/**",)))
        self.assertEqual(d.exit_code, EXIT_POLICY)

    def test_row6_case_variants_of_floor(self):
        for p in (".Fleet/x", ".FLEET/policy.json", "Fleet.TOML", ".GitHub/workflows/ci.yml", ".GIT/hooks/x"):
            with self.subTest(path=p):
                d = self.decide([p])
                self.assertEqual(d.exit_code, EXIT_POLICY, d)
                self.assertFalse(d.auto_merge)

    def test_codeowners_in_every_location_the_gate_reads(self):
        g = Grants(paths=("CODEOWNERS", "docs/**", ".github/**"), confirmed_by="hussein")
        for p in ("CODEOWNERS", "docs/CODEOWNERS", ".github/CODEOWNERS", "codeowners", "Docs/CodeOwners"):
            with self.subTest(path=p):
                for kw in ({}, {"grants": g}):
                    d = self.decide([p], **kw)
                    self.assertEqual(d.exit_code, EXIT_POLICY, (p, kw, d))
        self.assertTrue(self.decide(["docs/guide.md"]).auto_merge, "only the CODEOWNERS file is floored")

    def test_unicode_normalization_cannot_dodge_floor(self):
        import unicodedata
        nfd = unicodedata.normalize("NFD", "fle\u0301et.toml")  # not the same name; must not crash
        self.decide([nfd])
        self.assertEqual(self.decide(["./fleet.toml"]).exit_code, EXIT_POLICY)

    def test_lockfiles_are_l1_not_blocked(self):
        for p in ("Cargo.lock", "package-lock.json", "uv.lock", "requirements.txt"):
            d = self.decide([p])
            self.assertEqual(d.exit_code, EXIT_OK, p)
            self.assertFalse(d.auto_merge, p)

    def test_required_approvals_at_least_one_without_auto_merge(self):
        for verdict in ("inconclusive", "fail"):
            d = evaluate(cfg_from(**L2_TWO_VENDORS), SMALL, ReviewFacts("anthropic", ("openai",), verdict), "sapling")
            self.assertFalse(d.auto_merge)
            self.assertGreaterEqual(d.required_approvals, 1, verdict)
        self.assertGreaterEqual(evaluate(cfg_from(), SMALL).required_approvals, 1)

    def test_floor_cannot_be_unprotected_or_overridden(self):
        self.assertEqual(set(HARD_FLOOR), {".fleet/**", "fleet.toml", "CODEOWNERS", ".github/CODEOWNERS",
                                           "docs/CODEOWNERS"})
        with self.assertRaises(PolicyConfigError):
            cfg_from(**{"policy.protected_paths": ["fleet.toml"]})

    def test_l1_cap_list_cannot_be_shrunk_by_config(self):
        cfg = cfg_from(**{"policy.extra_l1_cap_paths": ["docs/**"]})
        self.assertIn("**/pyproject.toml", cfg.l1_cap_paths)
        self.assertIn("docs/**", cfg.l1_cap_paths)
        with self.assertRaises(PolicyConfigError):
            cfg_from(**{"policy.l1_cap_paths": []})


class TestGrantsInStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "fleet.db")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_intake_can_request_but_only_a_human_confirms(self):
        self.store.create_mission("G1", title="g", acceptance_cmd="pytest", requested_grants={"test_deletions": ["tests/old/**"]})
        self.assertIsNone(self.store.grants("G1")["confirmed_by"])
        self.assertEqual(self.store.grants("G1")["test_deletions"], [])
        self.store.confirm_grants("G1", human="hussein")
        g = Grants.from_store(self.store.grants("G1"))
        self.assertEqual((g.test_deletions, g.confirmed_by), (("tests/old/**",), "hussein"))
        row = self.store.conn.execute("SELECT actor, payload_json FROM ledger_events WHERE event='grants_confirmed'").fetchone()
        self.assertEqual(row[0], "hussein")
        self.assertIn("tests/old/**", row[1])

    def test_floor_grants_refused_at_confirmation(self):
        for bad in ("fleet.toml", ".fleet/**", ".FLEET/x", "CODEOWNERS", "docs/*", "**", ".github/**"):
            with self.subTest(grant=bad):
                mid = f"G-{abs(hash(bad))}"
                self.store.create_mission(mid, title="g", acceptance_cmd="pytest", requested_grants={"paths": [bad]})
                with self.assertRaises(GuardError):
                    self.store.confirm_grants(mid, human="hussein")

    def test_grants_only_confirmable_in_draft(self):
        self.store.create_mission("G2", title="g", acceptance_cmd="pytest", requested_grants={"paths": ["ci/x"]})
        self.store.transition("G2", MissionEvent.CONFIRM)
        with self.assertRaises(GuardError):
            self.store.confirm_grants("G2", human="hussein")

    def test_bad_grant_shapes_rejected(self):
        for bad in ({"paths": ["../x"]}, {"paths": ["/etc"]}, {"merge": ["x"]}):
            with self.subTest(grant=bad), self.assertRaises(GuardError):
                self.store.create_mission(f"B{abs(hash(str(bad)))}", title="b", acceptance_cmd="pytest", requested_grants=bad)


class TestStoreIntegration(unittest.TestCase):
    """Policy's first job: the yes/no on auto-merge for review_pass, with its hash on the ledger."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "fleet.db")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def reviewing(self, mid: str) -> None:
        self.store.create_mission(mid, title=mid, acceptance_cmd="pytest -k ok", target_ref=f"refs/heads/{mid}")
        self.store.conn.execute("UPDATE missions SET state='reviewing', lease_owner='w', lease_expires_at=9e12,"
                                " bundle_ref='b' WHERE id=?", (mid,))

    def test_decision_routes_review_pass_and_hash_lands_on_ledger(self):
        cfg = cfg_from(**L2_TWO_VENDORS)
        cases = (("A", SMALL, "sapling", MissionState.MERGING),
                 ("B", SMALL, "seed", MissionState.AWAITING_HUMAN),
                 ("C", LaneFacts(("tests/conftest.py",), 3), "sapling", MissionState.AWAITING_HUMAN))
        for mid, lane, growth, expected in cases:
            with self.subTest(mid=mid):
                self.reviewing(mid)
                d = evaluate(cfg, lane, CROSS_PASS, growth)
                r = self.store.transition(mid, MissionEvent.REVIEW_PASS, auto_merge=d.auto_merge,
                                          policy_hash=d.policy_hash, payload={"reasons": list(d.reasons)})
                self.assertIs(r.to_state, expected)
                row = self.store.conn.execute("SELECT policy_hash FROM ledger_events WHERE seq=?", (r.seq,)).fetchone()
                self.assertEqual(row[0], cfg.policy_hash)
        self.assertTrue(self.store.verify_ledger_chain())


if __name__ == "__main__":
    unittest.main()
