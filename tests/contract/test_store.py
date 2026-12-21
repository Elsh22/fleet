"""Contract tests for fleet.transitions and fleet.store (SPEC v0.4, build step 1).

Run: python3 -m unittest discover -s tests/contract -v
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import time
import unittest
from collections import deque
from pathlib import Path
from unittest import mock

from fleet.store import (
    GuardError,
    IllegalTransitionError,
    LedgerChainError,
    MergeLockBusy,
    Store,
)
from fleet.transitions import (
    COUNTER_MAX,
    IMPOSSIBLE_REASONS,
    LEASED_STATES,
    NON_TERMINAL_STATES,
    TERMINAL_STATES,
    TRANSITIONS,
    Counter,
    MissionEvent,
    MissionState,
    render_spec,
)

S = MissionState
E = MissionEvent
REPO_ROOT = Path(__file__).resolve().parents[2]


class FakeClock:
    def __init__(self, t: float = 1_800_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


class StoreTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = FakeClock()
        self.store = Store(Path(self.tmp.name) / "fleet.db", clock=self.clock)
        self._n = 0

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    # -- fixtures --

    def new_mission(self, *, needs=(), target_ref=None) -> str:
        self._n += 1
        mid = f"T{self._n:03d}"
        self.store.create_mission(mid, title=f"mission {mid}", acceptance_cmd="pytest tests/test_x.py::test_ok",
                                  target_ref=target_ref or f"refs/heads/nightly-{mid}", needs=needs)
        return mid

    def force(self, mid: str, state: MissionState, **cols) -> None:
        """Test-only fixture: place a mission in a state with valid prerequisites (bypasses the table)."""
        base = {"state": state.value}
        if state in LEASED_STATES:
            base.update(lease_owner="w0", lease_expires_at=self.clock() + 600, assigned_asset="claude",
                        bundle_ref="refs/fleet/lanes/x")
        base.update(cols)
        sets = ", ".join(f"{k} = ?" for k in base)
        self.store.conn.execute(f"UPDATE missions SET {sets} WHERE id = ?", (*base.values(), mid))

    def state(self, mid: str) -> MissionState:
        return self.store.get(mid)["state"]

    def mission_row(self, mid: str) -> dict:
        return dict(self.store.conn.execute("SELECT * FROM missions WHERE id=?", (mid,)).fetchone())

    def drive(self, mid: str, *events: MissionEvent, **kw) -> None:
        for ev in events:
            self.store.transition(mid, ev, **kw)


VALID_KW = dict(asset="claude", bundle_ref="refs/fleet/lanes/x", lease_owner="w1",
                auto_merge=True, target_sha="sha-new")


class TestCompletenessMatrix(StoreTestCase):
    """I3: every (state, event) pair is an edge or an explicit impossible entry."""

    def test_partition_is_exact(self):
        all_pairs = {(s, e) for s in S for e in E}
        edges, impossible = set(TRANSITIONS), set(IMPOSSIBLE_REASONS)
        self.assertEqual(edges & impossible, set(), "a pair is both an edge and impossible")
        self.assertEqual(edges | impossible, all_pairs, "some pair is unclassified")
        for pair, reason in IMPOSSIBLE_REASONS.items():
            self.assertTrue(reason.strip(), pair)

    def test_terminal_states_have_no_edges(self):  # I2
        for (src, _ev) in TRANSITIONS:
            self.assertNotIn(src, TERMINAL_STATES)

    def _prepare(self, src: MissionState, ev: MissionEvent) -> str:
        if (src, ev) == (S.BLOCKED_UPSTREAM, E.UPSTREAM_MERGED):
            up = self.new_mission()
            self.force(up, S.MERGED)
            mid = self.new_mission(needs=[up])
        elif (src, ev) == (S.BLOCKED_UPSTREAM, E.UPSTREAM_FAILED):
            up = self.new_mission()
            self.force(up, S.ABANDONED)
            mid = self.new_mission(needs=[up])
        elif (src, ev) == (S.BLOCKED_HUMAN, E.DROP_NEED):
            up = self.new_mission()
            mid = self.new_mission(needs=[up])
        else:
            mid = self.new_mission()
        self.force(mid, src)
        if src is S.MERGING and ev in (E.MERGE_SUCCEEDED, E.LEASE_EXPIRED):
            self.store.set_merge_intent(mid, old_sha="sha-old", new_sha="sha-new", bundle_hash="bh")
        return mid

    def _need_of(self, mid: str):
        needs = self.store.get(mid)["needs"]
        return needs[0] if needs else None

    def test_every_edge_succeeds_with_valid_guards(self):
        for (src, ev), rule in TRANSITIONS.items():
            with self.subTest(state=src.value, event=ev.value):
                mid = self._prepare(src, ev)
                before = self.store.ledger_count()
                res = self.store.transition(mid, ev, **VALID_KW, need_id=self._need_of(mid))
                self.assertEqual(res.from_state, src)
                self.assertIn(res.to_state, rule.destinations())
                self.assertEqual(self.state(mid), res.to_state)
                self.assertGreater(self.store.ledger_count(), before)

    def test_every_impossible_pair_raises_without_mutation(self):
        for (src, ev) in IMPOSSIBLE_REASONS:
            with self.subTest(state=src.value, event=ev.value):
                mid = self.new_mission()
                self.force(mid, src)
                row_before = self.mission_row(mid)
                ledger_before = self.store.ledger_count()
                with self.assertRaises(IllegalTransitionError):
                    self.store.transition(mid, ev, **VALID_KW)
                self.assertEqual(self.mission_row(mid), row_before)
                self.assertEqual(self.store.ledger_count(), ledger_before)


class TestGraph(unittest.TestCase):
    """I4: reachability over the table."""

    @staticmethod
    def edges() -> dict[MissionState, set[MissionState]]:
        g: dict[MissionState, set[MissionState]] = {s: set() for s in S}
        for (src, _ev), rule in TRANSITIONS.items():
            g[src] |= rule.destinations()
        return g

    def test_all_states_reachable_from_draft(self):
        g, seen, q = self.edges(), {S.DRAFT}, deque([S.DRAFT])
        while q:
            for nxt in g[q.popleft()]:
                if nxt not in seen:
                    seen.add(nxt)
                    q.append(nxt)
        self.assertEqual(seen, set(S))

    def test_every_non_terminal_reaches_terminal(self):
        g = self.edges()
        for start in NON_TERMINAL_STATES:
            seen, q = {start}, deque([start])
            while q:
                for nxt in g[q.popleft()]:
                    if nxt not in seen:
                        seen.add(nxt)
                        q.append(nxt)
            self.assertTrue(seen & TERMINAL_STATES, start)

    def test_state_counts(self):
        self.assertEqual(len(S), 13)
        self.assertEqual(len(TERMINAL_STATES), 3)
        for gone in ("rate_limited", "failed_attempt", "failed_infra", "stale_base"):
            self.assertNotIn(gone, {s.value for s in S})


class TestCounters(StoreTestCase):
    """I5: counters change only on their events; overflow at new_count >= max; resets."""

    COUNTER_EVENTS = {
        Counter.ATTEMPTS: {(S.BUILDING, E.BUILD_FAILED), (S.CHECKING, E.GATE_FAILED),
                           (S.REVIEWING, E.REVIEW_FAIL), (S.MERGING, E.MERGE_REGATE_FAILED),
                           (S.AWAITING_HUMAN, E.HUMAN_REJECT)},
        Counter.BOUNCES: {(S.MERGING, E.MERGE_CONFLICT)},
        Counter.INFRA_FAILURES: {(S.ASSIGNED, E.INFRA_ERROR), (S.BUILDING, E.INFRA_ERROR),
                                 (S.CHECKING, E.INFRA_ERROR), (S.MERGING, E.INFRA_ERROR)},
        Counter.REVIEW_ROTATIONS: {(S.REVIEWING, E.REVIEWER_ERROR)},
    }

    def test_table_counter_assignment_matches_spec(self):
        for counter, pairs in self.COUNTER_EVENTS.items():
            in_table = {k for k, r in TRANSITIONS.items() if r.counter is counter}
            self.assertEqual(in_table, pairs, counter)
        self.assertEqual(COUNTER_MAX, {Counter.ATTEMPTS: 2, Counter.BOUNCES: 3,
                                       Counter.INFRA_FAILURES: 3, Counter.REVIEW_ROTATIONS: 3})

    def test_only_designated_events_touch_counters(self):
        designated = {p: c for c, ps in self.COUNTER_EVENTS.items() for p in ps}
        for (src, ev) in TRANSITIONS:
            with self.subTest(state=src.value, event=ev.value):
                needs = [self.new_mission()] if (src, ev) == (S.BLOCKED_HUMAN, E.DROP_NEED) else []
                mid = self.new_mission(needs=needs)
                self.force(mid, src, attempts=0, bounces=1, infra_failures=1, review_rotations=1)
                if src is S.MERGING and ev in (E.MERGE_SUCCEEDED, E.LEASE_EXPIRED):
                    self.store.set_merge_intent(mid, old_sha="sha-old", new_sha="sha-new", bundle_hash="bh")
                if (src, ev) in ((S.BLOCKED_UPSTREAM, E.UPSTREAM_MERGED),):
                    pass  # no needs -> route 'met'
                res = self.store.transition(mid, ev, **VALID_KW, need_id=(needs or [None])[0])
                expected = {"attempts": 0, "bounces": 1, "infra_failures": 1, "review_rotations": 1}
                c = designated.get((src, ev))
                if c is not None:
                    expected[c.value] += 1
                rule = TRANSITIONS[(src, ev)]
                for r in rule.resets:
                    expected[r.value] = 0
                if res.to_state is S.REVIEWING and src is not S.REVIEWING:
                    expected["review_rotations"] = 0
                self.assertEqual(res.counters, expected)

    def test_attempts_overflow_to_abandoned(self):
        mid = self.new_mission()
        self.force(mid, S.BUILDING)
        r1 = self.store.transition(mid, E.BUILD_FAILED)
        self.assertEqual((r1.to_state, r1.counters["attempts"]), (S.READY, 1))
        self.force(mid, S.CHECKING)
        r2 = self.store.transition(mid, E.GATE_FAILED)
        self.assertEqual((r2.to_state, r2.counters["attempts"]), (S.ABANDONED, 2))

    def test_human_reject_counts_as_attempt(self):
        mid = self.new_mission()
        self.force(mid, S.AWAITING_HUMAN, attempts=1)
        self.assertEqual(self.store.transition(mid, E.HUMAN_REJECT).to_state, S.ABANDONED)

    def test_bounces_overflow_to_blocked_human(self):
        mid = self.new_mission()
        for i in range(1, 4):
            self.force(mid, S.MERGING)
            r = self.store.transition(mid, E.MERGE_CONFLICT)
            self.assertEqual(r.counters["bounces"], i)
            self.assertEqual(r.to_state, S.READY if i < 3 else S.BLOCKED_HUMAN)
        self.assertEqual(self.mission_row(mid)["attempts"], 0)

    def test_infra_overflow_to_blocked_human(self):
        mid = self.new_mission()
        for i, src in enumerate((S.ASSIGNED, S.CHECKING, S.MERGING), start=1):
            self.force(mid, src)
            r = self.store.transition(mid, E.INFRA_ERROR)
            self.assertEqual(r.to_state, S.READY if i < 3 else S.BLOCKED_HUMAN)
        self.assertEqual(self.mission_row(mid)["attempts"], 0)

    def test_review_rotations_overflow_and_reset(self):
        mid = self.new_mission()
        self.force(mid, S.CHECKING, review_rotations=2)
        r = self.store.transition(mid, E.GATES_PASSED)
        self.assertEqual((r.to_state, r.counters["review_rotations"]), (S.REVIEWING, 0))
        self.assertEqual(self.store.transition(mid, E.REVIEWER_ERROR).to_state, S.REVIEWING)
        self.assertEqual(self.store.transition(mid, E.REVIEWER_ERROR).to_state, S.REVIEWING)
        r = self.store.transition(mid, E.REVIEWER_ERROR)
        self.assertEqual((r.to_state, r.counters["review_rotations"]), (S.AWAITING_HUMAN, 3))
        self.assertEqual(self.mission_row(mid)["bundle_ref"], "refs/fleet/lanes/x", "build kept")

    def test_human_resolve_resets_infra_and_bounces_not_attempts(self):
        mid = self.new_mission()
        self.force(mid, S.BLOCKED_HUMAN, attempts=1, bounces=3, infra_failures=3)
        r = self.store.transition(mid, E.HUMAN_RESOLVE)
        self.assertEqual(r.to_state, S.READY)
        self.assertEqual((r.counters["attempts"], r.counters["bounces"], r.counters["infra_failures"]), (1, 0, 0))

    def test_rate_limited_touches_no_counter(self):
        mid = self.new_mission()
        self.force(mid, S.BUILDING)
        r = self.store.transition(mid, E.RATE_LIMITED)
        self.assertEqual(r.to_state, S.READY)
        self.assertEqual(sum(r.counters.values()), 0)


class TestGuardsAndRouting(StoreTestCase):
    def test_needs_must_exist_so_dag_is_acyclic(self):  # I7
        with self.assertRaises(GuardError):
            self.store.create_mission("X", title="x", acceptance_cmd="true", needs=["nope"])
        with self.assertRaises(GuardError):
            self.store.create_mission("Y", title="y", acceptance_cmd="true", needs=["Y"])
        with self.assertRaises(GuardError):
            self.store.create_mission("Z", title="z", acceptance_cmd="  ")

    def test_confirm_routes_on_needs(self):
        up = self.new_mission()
        down = self.new_mission(needs=[up])
        self.assertEqual(self.store.transition(down, E.CONFIRM).to_state, S.BLOCKED_UPSTREAM)
        self.force(up, S.MERGING)
        self.store.set_merge_intent(up, old_sha="a", new_sha="b", bundle_hash="h")
        self.store.transition(up, E.MERGE_SUCCEEDED)
        self.assertEqual(self.state(down), S.READY, "cascade upstream_merged")

    def test_upstream_waits_for_all_needs(self):
        a, b = self.new_mission(), self.new_mission()
        down = self.new_mission(needs=[a, b])
        self.store.transition(down, E.CONFIRM)
        self.force(a, S.MERGING)
        self.store.set_merge_intent(a, old_sha="1", new_sha="2", bundle_hash="h")
        self.store.transition(a, E.MERGE_SUCCEEDED)
        self.assertEqual(self.state(down), S.BLOCKED_UPSTREAM)

    def test_cascade_on_upstream_failure(self):
        up = self.new_mission()
        down = self.new_mission(needs=[up])
        self.store.transition(down, E.CONFIRM)
        self.store.transition(up, E.CANCEL)
        self.assertEqual(self.state(down), S.BLOCKED_HUMAN)
        self.store.verify_ledger_chain()

    def test_review_pass_requires_policy_decision(self):
        mid = self.new_mission()
        self.force(mid, S.REVIEWING)
        with self.assertRaises(GuardError):
            self.store.transition(mid, E.REVIEW_PASS)
        self.assertEqual(self.store.transition(mid, E.REVIEW_PASS, auto_merge=False).to_state, S.AWAITING_HUMAN)

    def test_inconclusive_goes_to_human_at_any_level(self):
        mid = self.new_mission()
        self.force(mid, S.REVIEWING)
        self.assertEqual(self.store.transition(mid, E.REVIEW_INCONCLUSIVE).to_state, S.AWAITING_HUMAN)

    def test_assign_requires_asset_and_lease(self):
        mid = self.new_mission()
        self.force(mid, S.READY)
        with self.assertRaises(GuardError):
            self.store.transition(mid, E.ASSIGN, lease_owner="w1")
        with self.assertRaises(GuardError):
            self.store.transition(mid, E.ASSIGN, asset="codex")
        r = self.store.transition(mid, E.ASSIGN, asset="codex", lease_owner="w1")
        self.assertEqual(self.mission_row(mid)["assigned_asset"], "codex")
        self.assertEqual(r.to_state, S.ASSIGNED)

    def test_build_succeeded_requires_bundle(self):
        mid = self.new_mission()
        self.force(mid, S.BUILDING, bundle_ref=None)
        with self.assertRaises(GuardError):
            self.store.transition(mid, E.BUILD_SUCCEEDED)

    def test_merge_lock_one_per_target(self):
        a = self.new_mission(target_ref="refs/heads/nightly")
        b = self.new_mission(target_ref="refs/heads/nightly")
        self.force(a, S.MERGING)
        self.force(b, S.AWAITING_HUMAN)
        with self.assertRaises(MergeLockBusy):
            self.store.transition(b, E.APPROVE, lease_owner="merger")
        self.assertEqual(self.state(b), S.AWAITING_HUMAN)
        self.store.transition(a, E.MERGE_CONFLICT)  # releases lock
        self.assertEqual(self.store.transition(b, E.APPROVE, lease_owner="merger").to_state, S.MERGING)

    def test_merge_succeeded_requires_intent_and_clears_it(self):
        mid = self.new_mission()
        self.force(mid, S.MERGING)
        with self.assertRaises(GuardError):
            self.store.transition(mid, E.MERGE_SUCCEEDED)
        self.store.set_merge_intent(mid, old_sha="o", new_sha="n", bundle_hash="h")
        self.store.transition(mid, E.MERGE_SUCCEEDED)
        self.assertIsNone(self.store.get_merge_intent(mid))

    def test_cancel_in_merging_deferred_while_intent_exists(self):
        mid = self.new_mission()
        self.force(mid, S.MERGING)
        self.store.set_merge_intent(mid, old_sha="o", new_sha="n", bundle_hash="h")
        with self.assertRaises(GuardError):
            self.store.transition(mid, E.CANCEL)
        self.assertTrue(self.store.clear_merge_intent(mid))
        self.assertEqual(self.store.transition(mid, E.CANCEL).to_state, S.CANCELLED)

    def test_set_merge_intent_only_while_merging(self):
        mid = self.new_mission()
        with self.assertRaises(GuardError):
            self.store.set_merge_intent(mid, old_sha="o", new_sha="n", bundle_hash="h")


class TestCrashRecovery(StoreTestCase):
    def expire(self, mid: str, state: MissionState) -> None:
        self.force(mid, state, lease_owner="dead", lease_expires_at=self.clock() - 1)

    def test_assigned_and_building_return_to_ready(self):
        for st in (S.ASSIGNED, S.BUILDING):
            with self.subTest(state=st.value):
                mid = self.new_mission()
                self.expire(mid, st)
                self.store.recover_expired_leases()
                row = self.mission_row(mid)
                self.assertEqual(S(row["state"]), S.READY)
                self.assertEqual(row["attempts"], 0)
                self.assertIsNone(row["lease_owner"])

    def test_checking_and_reviewing_rerun_on_existing_bundle(self):
        for st in (S.CHECKING, S.REVIEWING):
            with self.subTest(state=st.value):
                mid = self.new_mission()
                self.expire(mid, st)
                self.store.recover_expired_leases()
                row = self.mission_row(mid)
                self.assertEqual(S(row["state"]), st)
                self.assertEqual(row["bundle_ref"], "refs/fleet/lanes/x")
                self.assertIsNone(row["lease_owner"])
                self.assertEqual(row["attempts"], 0)

    def test_unexpired_leases_untouched(self):
        mid = self.new_mission()
        self.force(mid, S.BUILDING)
        self.assertEqual(self.store.recover_expired_leases(), [])
        self.assertEqual(self.state(mid), S.BUILDING)

    def _merging_with_intent(self) -> str:
        mid = self.new_mission()
        self.expire(mid, S.MERGING)
        self.store.set_merge_intent(mid, old_sha="sha-old", new_sha="sha-new", bundle_hash="bh")
        return mid

    def test_merging_target_equals_new_is_merged(self):
        mid = self._merging_with_intent()
        self.store.recover_expired_leases(target_sha_of=lambda ref: "sha-new")
        self.assertEqual(self.state(mid), S.MERGED)
        self.assertIsNone(self.store.get_merge_intent(mid))

    def test_merging_target_equals_old_retries_cas(self):
        mid = self._merging_with_intent()
        self.store.recover_expired_leases(target_sha_of=lambda ref: "sha-old")
        self.assertEqual(self.state(mid), S.MERGING)
        self.assertIsNotNone(self.store.get_merge_intent(mid), "intent kept for the retry")
        self.assertTrue(self.store.acquire_lease(mid, "merger-2"))

    def test_merging_target_moved_goes_to_checking(self):
        mid = self._merging_with_intent()
        self.store.recover_expired_leases(target_sha_of=lambda ref: "sha-someone-else")
        self.assertEqual(self.state(mid), S.CHECKING)
        self.assertIsNone(self.store.get_merge_intent(mid))

    def test_merging_without_intent_stays_merging(self):
        mid = self.new_mission()
        self.expire(mid, S.MERGING)
        self.store.recover_expired_leases()
        self.assertEqual(self.state(mid), S.MERGING)

    def test_merging_recovery_requires_target_lookup(self):
        self._merging_with_intent()
        with self.assertRaises(GuardError):
            self.store.recover_expired_leases()

    def test_lease_renewal_and_acquire(self):
        mid = self.new_mission()
        self.force(mid, S.BUILDING, lease_owner="w1", lease_expires_at=self.clock() + 10)
        self.assertTrue(self.store.renew_lease(mid, "w1", 600))
        self.assertFalse(self.store.renew_lease(mid, "w2", 600))
        self.assertFalse(self.store.acquire_lease(mid, "w2"))
        self.clock.advance(601)
        self.assertTrue(self.store.acquire_lease(mid, "w2"))


class TestAtomicityAndLedger(StoreTestCase):
    def test_ledger_failure_rolls_back_mission_update(self):  # I1
        mid = self.new_mission()
        self.force(mid, S.BUILDING)
        row_before, count_before = self.mission_row(mid), self.store.ledger_count()
        with mock.patch.object(Store, "_append_event", side_effect=sqlite3.OperationalError("disk full")):
            with self.assertRaises(sqlite3.OperationalError):
                self.store.transition(mid, E.BUILD_FAILED)
        self.assertEqual(self.mission_row(mid), row_before)
        self.assertEqual(self.store.ledger_count(), count_before)
        self.store.verify_ledger_chain()

    def test_cascade_is_atomic_with_its_cause(self):
        up = self.new_mission()
        down = self.new_mission(needs=[up])
        self.store.transition(down, E.CONFIRM)
        real = Store._append_event
        calls = {"n": 0}

        def flaky(self_, conn, **kw):
            calls["n"] += 1
            if calls["n"] == 2:  # the cascade's event
                raise sqlite3.OperationalError("boom")
            return real(self_, conn, **kw)

        with mock.patch.object(Store, "_append_event", flaky):
            with self.assertRaises(sqlite3.OperationalError):
                self.store.transition(up, E.CANCEL)
        self.assertEqual(self.state(up), S.DRAFT)
        self.assertEqual(self.state(down), S.BLOCKED_UPSTREAM)

    def test_chain_verifies_after_normal_use(self):  # I6
        mid = self.new_mission()
        self.drive(mid, E.CONFIRM)
        self.store.transition(mid, E.ASSIGN, asset="codex", lease_owner="w1")
        self.drive(mid, E.SANDBOX_READY)
        self.store.transition(mid, E.BUILD_SUCCEEDED, bundle_ref="refs/fleet/lanes/T001")
        self.drive(mid, E.GATES_PASSED)
        self.store.transition(mid, E.REVIEW_PASS, auto_merge=True)
        self.store.set_merge_intent(mid, old_sha="a", new_sha="b", bundle_hash="h")
        self.store.transition(mid, E.MERGE_SUCCEEDED)
        self.assertEqual(self.state(mid), S.MERGED)
        self.assertTrue(self.store.verify_ledger_chain())

    def test_ledger_is_append_only(self):
        self.new_mission()
        with self.assertRaises(sqlite3.DatabaseError):
            self.store.conn.execute("UPDATE ledger_events SET reason='x' WHERE seq=1")
        with self.assertRaises(sqlite3.DatabaseError):
            self.store.conn.execute("DELETE FROM ledger_events WHERE seq=1")

    def test_tampering_any_field_breaks_chain(self):
        mid = self.new_mission()
        self.drive(mid, E.CONFIRM)
        self.store.transition(mid, E.CANCEL)
        conn = self.store.conn
        fields = ["timestamp", "mission_id", "event", "from_state", "to_state", "reason",
                  "policy_hash", "actor", "payload_json", "prev_hash", "event_hash"]
        for f in fields:
            with self.subTest(field=f):
                conn.execute("DROP TRIGGER IF EXISTS ledger_no_update")
                original = conn.execute(f"SELECT {f} FROM ledger_events WHERE seq=2").fetchone()[0]
                conn.execute(f"UPDATE ledger_events SET {f} = ? WHERE seq=2", (f"{original}-tampered",))
                with self.assertRaises(LedgerChainError):
                    self.store.verify_ledger_chain()
                conn.execute(f"UPDATE ledger_events SET {f} = ? WHERE seq=2", (original,))
                self.assertTrue(self.store.verify_ledger_chain())

    def test_deleted_event_breaks_chain(self):
        mid = self.new_mission()
        self.drive(mid, E.CONFIRM)
        self.store.transition(mid, E.CANCEL)
        self.store.conn.execute("DROP TRIGGER ledger_no_delete")
        self.store.conn.execute("DELETE FROM ledger_events WHERE seq=2")
        with self.assertRaises(LedgerChainError):
            self.store.verify_ledger_chain()

    def test_events_carry_policy_hash_and_edge(self):
        mid = self.new_mission()
        self.store.transition(mid, E.CONFIRM, policy_hash="p123")
        row = self.store.conn.execute("SELECT * FROM ledger_events ORDER BY seq DESC LIMIT 1").fetchone()
        self.assertEqual(row["policy_hash"], "p123")
        self.assertEqual(json.loads(row["payload_json"])["edge"], "E01")


class TestScale(StoreTestCase):
    def test_status_under_one_second_at_500_missions(self):
        for _ in range(500):
            self.new_mission()
        t0 = time.perf_counter()
        rows = self.store.list_status()
        elapsed = time.perf_counter() - t0
        self.assertEqual(len(rows), 500)
        self.assertLess(elapsed, 1.0)


class TestSpecSync(unittest.TestCase):
    def test_spec_contains_rendered_table(self):
        spec = REPO_ROOT / "SPEC.md"
        if not spec.exists():
            self.skipTest("SPEC.md not present")
        self.assertIn(render_spec(), spec.read_text(), "SPEC.md section 5 is stale: re-render it")


if __name__ == "__main__":
    unittest.main()
