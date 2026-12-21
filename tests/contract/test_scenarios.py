"""End-to-end scenario and liveness tests (SPEC v0.4).

test_store.py proves which moves are legal. These tests play missions all the
way through and assert they finish, without redoing finished work.
"""

from __future__ import annotations

import json
import random
import tempfile
import unittest
from pathlib import Path

from fleet.store import GuardError, Store
from fleet.transitions import (
    RESUME_AT,
    TERMINAL_STATES,
    TRANSITIONS,
    MissionEvent,
    MissionState,
)

S = MissionState
E = MissionEvent


class FakeClock:
    def __init__(self, t: float = 1_800_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


class Driver:
    """A minimal happy-path supervisor + human used only by these tests."""

    def __init__(self, store: Store):
        self.store = store
        self.targets: dict[str, str] = {}  # fake git: target_ref -> sha
        self.builds = 0

    def target_sha(self, ref: str) -> str:
        return self.targets.setdefault(ref, "sha-0")

    def step(self, mid: str) -> bool:
        """Advance one mission by one step. Returns False when there is nothing to do."""
        st = self.store
        m = st.get(mid)
        state = m["state"]
        if state in TERMINAL_STATES or state is S.BLOCKED_UPSTREAM:
            return False
        if state in (S.CHECKING, S.REVIEWING, S.MERGING) and not m["lease_owner"]:
            self.assert_claimable(mid)
            st.acquire_lease(mid, "w")
            return True
        if state is S.DRAFT:
            st.transition(mid, E.CONFIRM)
        elif state is S.READY:
            st.transition(mid, E.ASSIGN, asset="codex", lease_owner="w")
        elif state is S.ASSIGNED:
            st.transition(mid, E.SANDBOX_READY)
        elif state is S.BUILDING:
            self.builds += 1
            st.transition(mid, E.BUILD_SUCCEEDED, bundle_ref=f"refs/fleet/lanes/{mid}/{self.builds}")
        elif state is S.CHECKING:
            st.transition(mid, E.GATES_PASSED)
        elif state is S.REVIEWING:
            st.transition(mid, E.REVIEW_PASS, auto_merge=True)
        elif state is S.AWAITING_HUMAN:
            st.transition(mid, E.APPROVE, lease_owner="w")
        elif state is S.MERGING:
            ref = m["target_ref"]
            intent = st.get_merge_intent(mid)
            if intent is None:
                old = self.target_sha(ref)
                intent = st.set_merge_intent(mid, old_sha=old, new_sha=f"{old}+{mid}", bundle_hash="bh")
            self.targets[ref] = intent.new_sha  # git update-ref <ref> <new> <old>
            st.transition(mid, E.MERGE_SUCCEEDED)
        elif state is S.BLOCKED_HUMAN:
            for need in m["needs"]:
                if st.get(need)["state"] in (S.ABANDONED, S.CANCELLED):
                    st.transition(mid, E.DROP_NEED, need_id=need, actor="human")
                    return True
            st.transition(mid, E.HUMAN_RESOLVE, actor="human")
        return True

    def assert_claimable(self, mid: str) -> None:
        ids = {r["id"] for r in self.store.unowned_in_progress()}
        assert mid in ids, f"{mid} is unowned mid-pipeline but not discoverable"

    def run(self, mids: list[str], max_steps: int = 200) -> None:
        for _ in range(max_steps):
            progressed = False
            for mid in mids:
                progressed |= self.step(mid)
            if not progressed:
                return
        raise AssertionError("did not finish within max_steps")


class ScenarioBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = FakeClock()
        self.store = Store(Path(self.tmp.name) / "fleet.db", clock=self.clock)
        self.driver = Driver(self.store)
        self.n = 0

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def mission(self, needs=(), target_ref="refs/heads/nightly") -> str:
        self.n += 1
        mid = f"M{self.n}"
        self.store.create_mission(mid, title=mid, acceptance_cmd="pytest -k ok", target_ref=target_ref, needs=needs)
        return mid

    def events_for(self, mid: str) -> list[str]:
        return [r[0] for r in self.store.conn.execute(
            "SELECT event FROM ledger_events WHERE mission_id=? ORDER BY seq", (mid,))]

    def advance_to(self, mid: str, state: MissionState, max_steps: int = 20) -> None:
        for _ in range(max_steps):
            if self.store.get(mid)["state"] is state:
                return
            self.driver.step(mid)
        self.fail(f"{mid} never reached {state.value}")


class TestRegressions(ScenarioBase):
    def test_bug1_resolve_refuses_when_a_need_failed(self):
        up = self.mission()
        down = self.mission(needs=[up])
        self.store.transition(down, E.CONFIRM)
        self.store.transition(up, E.CANCEL)
        self.assertIs(self.store.get(down)["state"], S.BLOCKED_HUMAN)
        with self.assertRaises(GuardError):
            self.store.transition(down, E.HUMAN_RESOLVE)
        self.assertIs(self.store.get(down)["state"], S.BLOCKED_HUMAN)
        self.store.transition(down, E.DROP_NEED, need_id=up, actor="human")
        self.assertEqual(self.store.get(down)["needs"], [])
        dropped = self.store.conn.execute(
            "SELECT payload_json FROM ledger_events WHERE mission_id=? AND event='drop_need'", (down,)).fetchone()
        self.assertEqual(json.loads(dropped[0])["dropped_need"], up)
        self.assertIs(self.store.transition(down, E.HUMAN_RESOLVE).to_state, S.READY)

    def test_bug1_resolve_waits_when_other_needs_unmerged(self):
        a, b = self.mission(), self.mission()
        down = self.mission(needs=[a, b])
        self.store.transition(down, E.CONFIRM)
        self.store.transition(a, E.CANCEL)
        self.store.transition(down, E.DROP_NEED, need_id=a)
        self.assertIs(self.store.transition(down, E.HUMAN_RESOLVE).to_state, S.BLOCKED_UPSTREAM)
        self.driver.run([b, down])
        self.assertIs(self.store.get(down)["state"], S.MERGED)

    def test_drop_need_rejects_unknown_need(self):
        up = self.mission()
        down = self.mission(needs=[up])
        self.store.transition(down, E.CONFIRM)
        self.store.transition(up, E.CANCEL)
        with self.assertRaises(GuardError):
            self.store.transition(down, E.DROP_NEED, need_id="nope")

    def test_bug2_no_sandbox_resume_keeps_the_build(self):
        mid = self.mission()
        self.advance_to(mid, S.CHECKING)
        bundle = self.store.get(mid)["bundle_ref"]
        self.store.transition(mid, E.NO_SANDBOX)
        r = self.store.transition(mid, E.HUMAN_RESOLVE, actor="human")
        self.assertIs(r.to_state, S.CHECKING)
        self.assertEqual(self.store.get(mid)["bundle_ref"], bundle)
        self.driver.run([mid])
        self.assertIs(self.store.get(mid)["state"], S.MERGED)
        self.assertEqual(self.events_for(mid).count("build_succeeded"), 1, "build was redone")

    def test_merge_infra_overflow_resumes_at_checking(self):
        mid = self.mission()
        self.advance_to(mid, S.MERGING)
        for _ in range(2):
            self.store.transition(mid, E.INFRA_ERROR)
            self.store.conn.execute("UPDATE missions SET state='merging', lease_owner='w', lease_expires_at=? "
                                    "WHERE id=?", (self.clock() + 600, mid))  # simulate re-entry
        self.assertIs(self.store.transition(mid, E.INFRA_ERROR).to_state, S.BLOCKED_HUMAN)
        self.assertIs(self.store.transition(mid, E.HUMAN_RESOLVE).to_state, S.CHECKING)
        self.driver.run([mid])
        self.assertEqual(self.events_for(mid).count("build_succeeded"), 1)

    def test_bug3_crash_in_checking_is_discoverable_and_finishes(self):
        mid = self.mission()
        self.advance_to(mid, S.CHECKING)
        self.clock.advance(601)
        self.store.recover_expired_leases()
        self.assertIs(self.store.get(mid)["state"], S.CHECKING)
        self.assertEqual(self.store.recover_expired_leases(), [], "second pass finds nothing to expire")
        self.assertIn(mid, {r["id"] for r in self.store.unowned_in_progress()})
        self.driver.run([mid])
        self.assertIs(self.store.get(mid)["state"], S.MERGED)
        self.assertEqual(self.events_for(mid).count("build_succeeded"), 1)

    def test_crash_in_reviewing_and_merging_finish(self):
        for target_state, sha in ((S.REVIEWING, None), (S.MERGING, "old")):
            with self.subTest(state=target_state.value):
                mid = self.mission(target_ref=f"refs/heads/n-{target_state.value}")
                self.advance_to(mid, target_state)
                if target_state is S.MERGING:
                    self.store.set_merge_intent(mid, old_sha="sha-0", new_sha="sha-0+x", bundle_hash="bh")
                self.clock.advance(601)
                self.store.recover_expired_leases(target_sha_of=self.driver.target_sha)
                self.assertIn(mid, {r["id"] for r in self.store.unowned_in_progress()})
                self.driver.run([mid])
                self.assertIs(self.store.get(mid)["state"], S.MERGED)

    def test_every_edge_into_blocked_human_has_a_resume_target(self):
        for (src, ev), rule in TRANSITIONS.items():
            if src is not S.BLOCKED_HUMAN and S.BLOCKED_HUMAN in rule.destinations():
                self.assertIn((src, ev), RESUME_AT, f"{src.value}+{ev.value} has no resume target")
        for route in RESUME_AT.values():
            self.assertIn(route, TRANSITIONS[(S.BLOCKED_HUMAN, E.HUMAN_RESOLVE)].routes)


class TestLiveness(ScenarioBase):
    """Random faults, a happy-path driver: every mission must finish, with work never skipped."""

    HAPPY_ONLY = {E.CANCEL, E.CONFIRM, E.UPSTREAM_MERGED, E.UPSTREAM_FAILED, E.MERGE_SUCCEEDED,
                  E.HUMAN_RESOLVE, E.DROP_NEED, E.APPROVE}

    def fault_events(self, state: MissionState) -> list[MissionEvent]:
        return [ev for (src, ev) in TRANSITIONS if src is state and ev not in self.HAPPY_ONLY]

    def inject(self, rng: random.Random, mid: str) -> None:
        m = self.store.get(mid)
        state = m["state"]
        if state in (S.CHECKING, S.REVIEWING, S.MERGING) and not m["lease_owner"]:
            return
        events = self.fault_events(state)
        if not events:
            return
        ev = rng.choice(events)
        kw = dict(asset="claude", lease_owner="w", bundle_ref=f"refs/fleet/lanes/{mid}/f",
                  auto_merge=rng.random() < 0.5, target_sha=self.driver.target_sha(m["target_ref"]))
        if ev is E.BUILD_SUCCEEDED:
            self.driver.builds += 1
        self.store.transition(mid, ev, **kw)

    def test_random_faults_always_terminate(self):
        self.tearDown()
        for seed in range(40):
            with self.subTest(seed=seed):
                self.setUp()
                rng = random.Random(seed)
                a = self.mission()
                b = self.mission(needs=[a])
                c = self.mission(needs=[a, b], target_ref="refs/heads/other")
                mids = [a, b, c]
                for _ in range(2000):
                    live = [x for x in mids if self.store.get(x)["state"] not in TERMINAL_STATES]
                    if not live:
                        break
                    mid = rng.choice(live)
                    if rng.random() < 0.3:
                        self.inject(rng, mid)
                    elif not self.driver.step(mid):
                        # blocked_upstream: work on another mission
                        continue
                else:
                    self.fail(f"seed {seed}: missions did not terminate: "
                              f"{[(x, self.store.get(x)['state'].value) for x in mids]}")
                self.assertTrue(self.store.verify_ledger_chain())
                for x in mids:
                    if self.store.get(x)["state"] is S.MERGED:
                        ev = self.events_for(x)
                        last_build = max(i for i, e in enumerate(ev) if e == "build_succeeded")
                        self.assertIn("gates_passed", ev[last_build:], f"{x} merged without gating its last build")
                        for need in self.store.get(x)["needs"]:
                            self.assertIs(self.store.get(need)["state"], S.MERGED,
                                          f"{x} merged before its Need {need}")
                self.tearDown()
        self.setUp()  # leave fixtures for the outer tearDown


if __name__ == "__main__":
    unittest.main()
