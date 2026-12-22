"""Fleet mission store (SPEC v0.4, build step 1).

One SQLite database holds missions, merge intents, and the hash-chained
ledger. Every state change goes through ``Store.transition``, which runs in a
single ``BEGIN IMMEDIATE`` transaction: validate, update the mission, append
the ledger event. If any step fails, nothing changes.

Standard library only. No model or network calls.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from fleet.transitions import (
    CLAIMABLE_UNOWNED_STATES,
    COUNTER_MAX,
    IMPOSSIBLE_REASONS,
    RESUME_AT,
    LEASED_STATES,
    TERMINAL_STATES,
    TRANSITIONS,
    Counter,
    MissionEvent,
    MissionState,
    Resolver,
    TransitionRule,
)

S = MissionState
E = MissionEvent

GENESIS_HASH = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS missions (
    id                TEXT PRIMARY KEY,
    title             TEXT NOT NULL,
    state             TEXT NOT NULL,
    target_ref        TEXT NOT NULL,
    attempts          INTEGER NOT NULL DEFAULT 0,
    bounces           INTEGER NOT NULL DEFAULT 0,
    infra_failures    INTEGER NOT NULL DEFAULT 0,
    review_rotations  INTEGER NOT NULL DEFAULT 0,
    needs_json        TEXT NOT NULL DEFAULT '[]',
    scope_paths_json  TEXT NOT NULL DEFAULT '[]',
    acceptance_cmd    TEXT NOT NULL,
    assigned_asset    TEXT,
    bundle_ref        TEXT,
    head_commit       TEXT,
    lease_owner       TEXT,
    lease_expires_at  REAL,
    last_reason       TEXT,
    resume_route      TEXT,
    requested_grants_json TEXT NOT NULL DEFAULT '{"paths":[],"test_deletions":[]}',
    grants_json       TEXT NOT NULL DEFAULT '{"paths":[],"test_deletions":[]}',
    grants_confirmed_by TEXT,
    created_at        REAL NOT NULL,
    updated_at        REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS missions_state ON missions(state);
CREATE INDEX IF NOT EXISTS missions_lease ON missions(lease_expires_at) WHERE lease_expires_at IS NOT NULL;
-- Merge lock: at most one mission merging per target ref.
CREATE UNIQUE INDEX IF NOT EXISTS one_merge_per_target ON missions(target_ref) WHERE state = 'merging';

CREATE TABLE IF NOT EXISTS merge_intents (
    mission_id   TEXT PRIMARY KEY REFERENCES missions(id),
    target_ref   TEXT NOT NULL,
    old_sha      TEXT NOT NULL,
    new_sha      TEXT NOT NULL,
    bundle_hash  TEXT NOT NULL,
    created_at   REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_events (
    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp     TEXT NOT NULL,
    mission_id    TEXT,
    event         TEXT NOT NULL,
    from_state    TEXT,
    to_state      TEXT,
    reason        TEXT,
    policy_hash   TEXT NOT NULL,
    actor         TEXT NOT NULL,
    payload_json  TEXT NOT NULL,
    prev_hash     TEXT NOT NULL,
    event_hash    TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS ledger_no_update BEFORE UPDATE ON ledger_events
BEGIN SELECT RAISE(ABORT, 'ledger_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS ledger_no_delete BEFORE DELETE ON ledger_events
BEGIN SELECT RAISE(ABORT, 'ledger_events is append-only'); END;
"""

_COUNTER_COLUMNS = {c: c.value for c in Counter}
_HASHED_FIELDS = (
    "seq", "timestamp", "mission_id", "event", "from_state", "to_state",
    "reason", "policy_hash", "actor", "payload_json", "prev_hash",
)


# ---------- Errors ----------

class StoreError(Exception):
    """Base class for store errors."""


class IllegalTransitionError(StoreError):
    """(state, event) is not an edge in TRANSITIONS."""

    def __init__(self, state: MissionState, event: MissionEvent):
        self.state, self.event = state, event
        super().__init__(f"illegal transition {state.value} + {event.value}: "
                         f"{IMPOSSIBLE_REASONS.get((state, event), 'not in table')}")


class GuardError(StoreError):
    """The edge exists but its preconditions are not met."""


class MergeLockBusy(GuardError):
    """Another mission already holds the merge lock for this target."""


class UnknownMissionError(StoreError):
    pass


class LedgerChainError(StoreError):
    pass


# ---------- Results ----------

@dataclass(frozen=True)
class TransitionResult:
    mission_id: str
    event: MissionEvent
    from_state: MissionState
    to_state: MissionState
    edge_id: str
    counters: dict[str, int]
    seq: int


@dataclass(frozen=True)
class MergeIntent:
    mission_id: str
    target_ref: str
    old_sha: str
    new_sha: str
    bundle_hash: str
    created_at: float


def _clean_grants(grants: dict[str, Iterable[str]] | None) -> dict[str, list[str]]:
    grants = grants or {}
    unknown = set(grants) - {"paths", "test_deletions"}
    if unknown:
        raise GuardError(f"unknown grant kinds: {sorted(unknown)}")
    out = {}
    for k in ("paths", "test_deletions"):
        vals = list(dict.fromkeys(grants.get(k, ())))
        if not all(isinstance(v, str) and v and not v.startswith("/") and ".." not in v.split("/") for v in vals):
            raise GuardError(f"grant {k} must be repo-relative patterns")
        out[k] = vals
    return out


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts)) + f".{int((ts % 1) * 1e6):06d}Z"


def _event_hash(row: dict[str, Any]) -> str:
    canonical = json.dumps({k: row[k] for k in _HASHED_FIELDS}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Store:
    def __init__(self, path: str | Path = "fleet.db", *, clock: Callable[[], float] = time.time):
        self.path = str(path)
        self.clock = clock
        self.conn = sqlite3.connect(self.path, isolation_level=None, timeout=5.0)
        self.conn.row_factory = sqlite3.Row
        if self.path != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)

    def close(self) -> None:
        self.conn.close()

    # ---------- transaction helper ----------

    def _txn(self):
        store = self

        class _Txn:
            def __enter__(self_inner):
                store.conn.execute("BEGIN IMMEDIATE")
                return store.conn

            def __exit__(self_inner, exc_type, exc, tb):
                if exc_type is None:
                    store.conn.execute("COMMIT")
                else:
                    store.conn.execute("ROLLBACK")
                return False

        return _Txn()

    # ---------- ledger ----------

    def _append_event(
        self,
        conn: sqlite3.Connection,
        *,
        mission_id: str | None,
        event: str,
        from_state: str | None,
        to_state: str | None,
        reason: str | None,
        policy_hash: str | None,
        actor: str,
        payload: dict[str, Any] | None,
        now: float,
    ) -> int:
        last = conn.execute("SELECT seq, event_hash FROM ledger_events ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = last["event_hash"] if last else GENESIS_HASH
        seq = (last["seq"] + 1) if last else 1
        row = {
            "seq": seq,
            "timestamp": _iso(now),
            "mission_id": mission_id,
            "event": event,
            "from_state": from_state,
            "to_state": to_state,
            "reason": reason,
            "policy_hash": policy_hash or "none",
            "actor": actor,
            "payload_json": json.dumps(payload or {}, sort_keys=True, separators=(",", ":")),
            "prev_hash": prev_hash,
        }
        row["event_hash"] = _event_hash(row)
        conn.execute(
            "INSERT INTO ledger_events (seq, timestamp, mission_id, event, from_state, to_state, reason,"
            " policy_hash, actor, payload_json, prev_hash, event_hash)"
            " VALUES (:seq, :timestamp, :mission_id, :event, :from_state, :to_state, :reason,"
            " :policy_hash, :actor, :payload_json, :prev_hash, :event_hash)",
            row,
        )
        return seq

    def verify_ledger_chain(self) -> bool:
        """Recompute every hash. Raises LedgerChainError on the first break."""
        prev = GENESIS_HASH
        expected_seq = 1
        for r in self.conn.execute("SELECT * FROM ledger_events ORDER BY seq"):
            row = dict(r)
            if row["seq"] != expected_seq:
                raise LedgerChainError(f"gap at seq {expected_seq} (found {row['seq']})")
            if row["prev_hash"] != prev:
                raise LedgerChainError(f"prev_hash mismatch at seq {row['seq']}")
            if _event_hash(row) != row["event_hash"]:
                raise LedgerChainError(f"event_hash mismatch at seq {row['seq']}")
            prev = row["event_hash"]
            expected_seq += 1
        return True

    def ledger_count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM ledger_events").fetchone()[0]

    # ---------- missions ----------

    def create_mission(
        self,
        mission_id: str,
        *,
        title: str,
        acceptance_cmd: str,
        target_ref: str = "refs/heads/nightly",
        needs: Iterable[str] = (),
        scope_paths: Iterable[str] = (),
        requested_grants: dict[str, Iterable[str]] | None = None,
        actor: str = "intake",
        policy_hash: str | None = None,
    ) -> None:
        """Insert a mission in `draft`. Needs must already exist, so the DAG is acyclic by construction."""
        needs = list(dict.fromkeys(needs))
        if not acceptance_cmd.strip():
            raise GuardError("acceptance_cmd is required")
        if mission_id in needs:
            raise GuardError("a mission cannot need itself")
        req = _clean_grants(requested_grants)
        now = self.clock()
        with self._txn() as conn:
            if needs:
                q = ",".join("?" * len(needs))
                found = {r[0] for r in conn.execute(f"SELECT id FROM missions WHERE id IN ({q})", needs)}
                missing = [n for n in needs if n not in found]
                if missing:
                    raise GuardError(f"unknown Needs: {missing}")
            try:
                conn.execute(
                    "INSERT INTO missions (id, title, state, target_ref, needs_json, scope_paths_json,"
                    " acceptance_cmd, requested_grants_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (mission_id, title, S.DRAFT.value, target_ref, json.dumps(needs),
                     json.dumps(list(scope_paths)), acceptance_cmd, json.dumps(req), now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise GuardError(f"mission {mission_id} already exists") from exc
            self._append_event(conn, mission_id=mission_id, event="created", from_state=None,
                               to_state=S.DRAFT.value, reason=None, policy_hash=policy_hash,
                               actor=actor, payload={"needs": needs, "target_ref": target_ref,
                                                     "requested_grants": req}, now=now)

    def confirm_grants(self, mission_id: str, *, human: str, policy_hash: str | None = None) -> dict[str, Any]:
        """A human confirms the grants intake requested. Only in `draft`; logged with who confirmed.

        Grants are the only way a lane may touch protected paths or delete tests, so a model
        (intake) can ask for them but never confirm them. The CLI calls this with the OS user.
        """
        from fleet.policy import HARD_FLOOR, matches  # local import: policy never imports store

        if not human or not human.strip():
            raise GuardError("confirm_grants needs the confirming human's identity")
        now = self.clock()
        with self._txn() as conn:
            m = conn.execute("SELECT state, requested_grants_json FROM missions WHERE id=?", (mission_id,)).fetchone()
            if m is None:
                raise UnknownMissionError(mission_id)
            if S(m["state"]) is not S.DRAFT:
                raise GuardError("grants can only be confirmed while the mission is a draft")
            req = json.loads(m["requested_grants_json"])
            probes = [p for f in HARD_FLOOR for p in (f.replace("**", "x"), f)]
            floor = [g for g in req["paths"]
                     if matches(g, HARD_FLOOR) or any(matches(p, [g]) for p in probes)]
            if floor:
                raise GuardError(f"never grantable: {floor}")
            conn.execute("UPDATE missions SET grants_json=?, grants_confirmed_by=?, updated_at=? WHERE id=?",
                         (json.dumps(req), human, now, mission_id))
            self._append_event(conn, mission_id=mission_id, event="grants_confirmed", from_state="draft",
                               to_state="draft", reason=None, policy_hash=policy_hash, actor=human,
                               payload={"grants": req}, now=now)
            return req

    def grants(self, mission_id: str) -> dict[str, Any]:
        """Confirmed grants plus who confirmed them (None if unconfirmed)."""
        row = self.conn.execute("SELECT grants_json, grants_confirmed_by FROM missions WHERE id=?",
                                (mission_id,)).fetchone()
        if row is None:
            raise UnknownMissionError(mission_id)
        return {**json.loads(row["grants_json"]), "confirmed_by": row["grants_confirmed_by"]}

    def get(self, mission_id: str) -> dict[str, Any]:
        row = self.conn.execute("SELECT * FROM missions WHERE id = ?", (mission_id,)).fetchone()
        if row is None:
            raise UnknownMissionError(mission_id)
        d = dict(row)
        d["state"] = S(d["state"])
        d["needs"] = json.loads(d.pop("needs_json"))
        d["scope_paths"] = json.loads(d.pop("scope_paths_json"))
        return d

    def list_status(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT id, title, state, attempts, bounces, infra_failures, review_rotations,"
            " assigned_asset, lease_owner, last_reason, updated_at FROM missions ORDER BY created_at, id"
        ).fetchall()
        return [dict(r) for r in rows]

    # ---------- resolvers ----------

    def _needs_route(self, conn: sqlite3.Connection, needs: list[str]) -> str:
        if not needs:
            return "met"
        q = ",".join("?" * len(needs))
        states = [S(r[0]) for r in conn.execute(f"SELECT state FROM missions WHERE id IN ({q})", needs)]
        if any(s in (S.ABANDONED, S.CANCELLED) for s in states):
            return "failed"
        if len(states) == len(needs) and all(s is S.MERGED for s in states):
            return "met"
        return "unmet"

    def _intent(self, conn: sqlite3.Connection, mission_id: str) -> MergeIntent | None:
        r = conn.execute("SELECT * FROM merge_intents WHERE mission_id = ?", (mission_id,)).fetchone()
        return MergeIntent(**dict(r)) if r else None

    def _resolve(
        self,
        conn: sqlite3.Connection,
        rule: TransitionRule,
        mission: sqlite3.Row,
        *,
        auto_merge: bool | None,
        target_sha: str | None,
    ) -> tuple[MissionState, str]:
        if rule.resolver is Resolver.NEEDS:
            route = self._needs_route(conn, json.loads(mission["needs_json"]))
        elif rule.resolver is Resolver.AUTONOMY:
            if auto_merge is None:
                raise GuardError("review_pass requires auto_merge=True|False from policy")
            route = "auto" if auto_merge else "human"
        elif rule.resolver is Resolver.RESUME:
            needs = json.loads(mission["needs_json"])
            needs_route = self._needs_route(conn, needs)
            if needs_route == "failed":
                raise GuardError(
                    "a Need is abandoned or cancelled; drop it with drop_need or cancel this mission")
            if needs_route == "unmet":
                route = "unmet"
            else:
                route = mission["resume_route"] or "ready"
                if route == "checking" and not mission["bundle_ref"]:
                    route = "ready"
        elif rule.resolver is Resolver.MERGE_INTENT:
            intent = self._intent(conn, mission["id"])
            if intent is None:
                route = "none"
            else:
                if target_sha is None:
                    raise GuardError("merge recovery requires the current target_sha")
                route = "new" if target_sha == intent.new_sha else "old" if target_sha == intent.old_sha else "other"
        else:  # pragma: no cover - table is closed
            raise GuardError(f"unknown resolver {rule.resolver}")
        return rule.routes[route], route

    # ---------- transitions ----------

    def transition(
        self,
        mission_id: str,
        event: MissionEvent,
        *,
        reason: str | None = None,
        actor: str = "supervisor",
        policy_hash: str | None = None,
        payload: dict[str, Any] | None = None,
        asset: str | None = None,
        bundle_ref: str | None = None,
        head_commit: str | None = None,
        lease_owner: str | None = None,
        lease_ttl_s: float = 600.0,
        auto_merge: bool | None = None,
        target_sha: str | None = None,
        need_id: str | None = None,
    ) -> TransitionResult:
        event = MissionEvent(event)
        now = self.clock()
        with self._txn() as conn:
            result = self._apply(
                conn, mission_id, event, now=now, reason=reason, actor=actor, policy_hash=policy_hash,
                payload=payload, asset=asset, bundle_ref=bundle_ref, head_commit=head_commit,
                lease_owner=lease_owner, lease_ttl_s=lease_ttl_s, auto_merge=auto_merge,
                target_sha=target_sha, need_id=need_id,
            )
            if result.to_state in TERMINAL_STATES or result.to_state is S.MERGED:
                self._cascade(conn, result, now=now, actor=actor, policy_hash=policy_hash)
            return result

    def _apply(
        self,
        conn: sqlite3.Connection,
        mission_id: str,
        event: MissionEvent,
        *,
        now: float,
        reason: str | None,
        actor: str,
        policy_hash: str | None,
        payload: dict[str, Any] | None,
        asset: str | None = None,
        bundle_ref: str | None = None,
        head_commit: str | None = None,
        lease_owner: str | None = None,
        lease_ttl_s: float = 600.0,
        auto_merge: bool | None = None,
        target_sha: str | None = None,
        need_id: str | None = None,
    ) -> TransitionResult:
        m = conn.execute("SELECT * FROM missions WHERE id = ?", (mission_id,)).fetchone()
        if m is None:
            raise UnknownMissionError(mission_id)
        src = S(m["state"])
        rule = TRANSITIONS.get((src, event))
        if rule is None:
            raise IllegalTransitionError(src, event)

        # Destination
        route = None
        if rule.resolver is not None:
            dst, route = self._resolve(conn, rule, m, auto_merge=auto_merge, target_sha=target_sha)
        else:
            dst = rule.to
        assert dst is not None

        # Counters
        counters = {c.value: m[c.value] for c in Counter}
        if rule.counter is not None:
            counters[rule.counter.value] += 1
            if counters[rule.counter.value] >= COUNTER_MAX[rule.counter]:
                dst = rule.overflow_to  # type: ignore[assignment]
        for c in rule.resets:
            counters[c.value] = 0
        if dst is S.REVIEWING and src is not S.REVIEWING:
            counters[Counter.REVIEW_ROTATIONS.value] = 0

        # Guards
        updates: dict[str, Any] = {}
        intent = self._intent(conn, mission_id)
        if event is E.ASSIGN:
            if not asset:
                raise GuardError("assign requires an asset")
            updates["assigned_asset"] = asset
        if event is E.BUILD_SUCCEEDED:
            if not bundle_ref:
                raise GuardError("build_succeeded requires a verified bundle_ref")
            updates["bundle_ref"] = bundle_ref
            if head_commit:
                updates["head_commit"] = head_commit
        if event is E.MERGE_SUCCEEDED and intent is None:
            raise GuardError("merge_succeeded requires a merge_intent (write-ahead)")
        if event is E.CANCEL and src is S.MERGING and intent is not None:
            raise GuardError("cancel deferred: merge_intent exists; resolve the CAS first")
        if event is E.DROP_NEED:
            needs = json.loads(m["needs_json"])
            if not need_id or need_id not in needs:
                raise GuardError(f"drop_need requires a current Need id (have {needs})")
            updates["needs_json"] = json.dumps([n for n in needs if n != need_id])
            payload = {**(payload or {}), "dropped_need": need_id}

        # Where human_resolve will send this mission later.
        if dst is S.BLOCKED_HUMAN and src is not S.BLOCKED_HUMAN:
            updates["resume_route"] = RESUME_AT[(src, event)]
        elif src is S.BLOCKED_HUMAN and dst is not S.BLOCKED_HUMAN:
            updates["resume_route"] = None

        # Leases
        if event is E.LEASE_EXPIRED:
            updates["lease_owner"] = None
            updates["lease_expires_at"] = None
        elif dst in LEASED_STATES:
            if src not in LEASED_STATES or lease_owner:
                owner = lease_owner or m["lease_owner"]
                if owner:
                    updates["lease_owner"] = owner
                    updates["lease_expires_at"] = now + lease_ttl_s
                elif rule.lease_optional:
                    updates["lease_owner"] = None  # unowned: a worker claims it
                    updates["lease_expires_at"] = None
                else:
                    raise GuardError(f"entering {dst.value} requires a lease_owner")
        else:
            updates["lease_owner"] = None
            updates["lease_expires_at"] = None

        # Leaving merging (anything but a self-edge) clears the intent.
        if src is S.MERGING and dst is not S.MERGING and intent is not None:
            conn.execute("DELETE FROM merge_intents WHERE mission_id = ?", (mission_id,))

        last_reason = reason or event.value
        updates.update(counters)
        updates.update({"state": dst.value, "last_reason": last_reason, "updated_at": now})
        cols = ", ".join(f"{k} = :{k}" for k in updates)
        try:
            conn.execute(f"UPDATE missions SET {cols} WHERE id = :id", {**updates, "id": mission_id})
        except sqlite3.IntegrityError as exc:
            if "one_merge_per_target" in str(exc) or "missions.target_ref" in str(exc):
                raise MergeLockBusy(f"another mission is merging into {m['target_ref']}") from exc
            raise

        ev_payload = dict(payload or {})
        ev_payload.update({"edge": rule.edge_id, "counters": counters})
        if route is not None:
            ev_payload["route"] = route
        if asset:
            ev_payload["asset"] = asset
        seq = self._append_event(conn, mission_id=mission_id, event=event.value, from_state=src.value,
                                 to_state=dst.value, reason=last_reason, policy_hash=policy_hash,
                                 actor=actor, payload=ev_payload, now=now)
        return TransitionResult(mission_id, event, src, dst, rule.edge_id, counters, seq)

    def _cascade(self, conn, result: TransitionResult, *, now: float, actor: str, policy_hash: str | None) -> None:
        """Notify direct dependents waiting in blocked_upstream, in the same transaction."""
        event = E.UPSTREAM_MERGED if result.to_state is S.MERGED else E.UPSTREAM_FAILED
        rows = conn.execute(
            "SELECT id FROM missions WHERE state = ? AND EXISTS"
            " (SELECT 1 FROM json_each(missions.needs_json) WHERE value = ?)",
            (S.BLOCKED_UPSTREAM.value, result.mission_id),
        ).fetchall()
        for r in rows:
            self._apply(conn, r["id"], event, now=now, reason=f"upstream {result.mission_id} {result.to_state.value}",
                        actor=actor, policy_hash=policy_hash, payload={"upstream": result.mission_id})

    # ---------- adapter runs and cost by tier ----------

    def record_adapter_run(self, mission_id: str, result: dict[str, Any], *, phase: str,
                           actor: str = "supervisor", policy_hash: str | None = None) -> int:
        """Log one model call (AdapterResult.to_ledger(): no answer text, just its hash) with its
        phase and tier. Not a transition: the mission's state is unchanged."""
        if "text" in result:
            raise GuardError("ledger payloads carry text_hash, never the answer text (use to_ledger())")
        now = self.clock()
        with self._txn() as conn:
            m = conn.execute("SELECT state FROM missions WHERE id = ?", (mission_id,)).fetchone()
            if m is None:
                raise UnknownMissionError(mission_id)
            payload = {**result, "phase": phase}
            return self._append_event(conn, mission_id=mission_id, event="adapter_run", from_state=m["state"],
                                      to_state=m["state"], reason=f"{phase}/{result.get('tier')}",
                                      policy_hash=policy_hash, actor=actor, payload=payload, now=now)

    def cost_by_tier(self) -> dict[str, Any]:
        """Spend per model tier, divided by merged missions. Every run counts, including runs on
        abandoned, cancelled and still-open missions: that spend is the real price of a merge.
        Tokens sit next to dollars because Codex and Gemini report no cost, and Claude's cost is a
        client-side estimate even on a subscription. `runs_with_cost` says how much of the dollar
        figure is real coverage (v0.4.8)."""
        merged = self.conn.execute("SELECT COUNT(*) FROM missions WHERE state = ?", (S.MERGED.value,)).fetchone()[0]
        tiers: dict[str, dict[str, Any]] = {}
        for r in self.conn.execute("SELECT payload_json FROM ledger_events WHERE event = 'adapter_run'"):
            p = json.loads(r["payload_json"])
            t = tiers.setdefault(p.get("tier") or "untiered", {"runs": 0, "runs_with_cost": 0, "cost_usd": 0.0,
                                                                "input_tokens": 0, "output_tokens": 0,
                                                                "cached_input_tokens": 0})
            t["runs"] += 1
            if isinstance(p.get("cost_usd"), (int, float)):
                t["runs_with_cost"] += 1
                t["cost_usd"] += p["cost_usd"]
            t["input_tokens"] += p.get("input_tokens") or 0
            t["output_tokens"] += p.get("output_tokens") or 0
            t["cached_input_tokens"] += p.get("cached_input_tokens") or 0

        def per(x: float) -> float | None:
            return round(x / merged, 6) if merged else None
        for t in tiers.values():
            t["cost_usd"] = round(t["cost_usd"], 6)
            t["cost_per_merged_mission_usd"] = per(t["cost_usd"])
            t["tokens_per_merged_mission"] = per(t["input_tokens"] + t["output_tokens"])
            # Kept apart (v0.4.10): cached input is billed at a fraction of fresh input, and Claude
            # agent loops are mostly cache reads, so one summed number overstates Claude's usage.
            t["fresh_input_tokens"] = max(t["input_tokens"] - t["cached_input_tokens"], 0)
            t["fresh_input_per_merged_mission"] = per(t["fresh_input_tokens"])
            t["cached_input_per_merged_mission"] = per(t["cached_input_tokens"])
            t["output_per_merged_mission"] = per(t["output_tokens"])
        runs = sum(t["runs"] for t in tiers.values())
        costed = sum(t["runs_with_cost"] for t in tiers.values())
        return {"merged_missions": merged, "tiers": tiers, "runs": runs, "runs_with_cost": costed,
                "cost_per_merged_mission_usd": per(sum(t["cost_usd"] for t in tiers.values())),
                "tokens_per_merged_mission": per(sum(t["input_tokens"] + t["output_tokens"] for t in tiers.values())),
                "fresh_input_per_merged_mission": per(sum(t["fresh_input_tokens"] for t in tiers.values())),
                "cached_input_per_merged_mission": per(sum(t["cached_input_tokens"] for t in tiers.values())),
                "output_per_merged_mission": per(sum(t["output_tokens"] for t in tiers.values()))}

    # ---------- merge intents ----------

    def set_merge_intent(self, mission_id: str, *, old_sha: str, new_sha: str, bundle_hash: str,
                         actor: str = "merger", policy_hash: str | None = None) -> MergeIntent:
        """Write-ahead record, written before `git update-ref <target> <new> <old>`."""
        now = self.clock()
        with self._txn() as conn:
            m = conn.execute("SELECT state, target_ref FROM missions WHERE id = ?", (mission_id,)).fetchone()
            if m is None:
                raise UnknownMissionError(mission_id)
            if S(m["state"]) is not S.MERGING:
                raise GuardError("merge_intent only while merging")
            conn.execute(
                "INSERT INTO merge_intents (mission_id, target_ref, old_sha, new_sha, bundle_hash, created_at)"
                " VALUES (?,?,?,?,?,?) ON CONFLICT(mission_id) DO UPDATE SET old_sha=excluded.old_sha,"
                " new_sha=excluded.new_sha, bundle_hash=excluded.bundle_hash, created_at=excluded.created_at",
                (mission_id, m["target_ref"], old_sha, new_sha, bundle_hash, now),
            )
            self._append_event(conn, mission_id=mission_id, event="merge_intent_set", from_state="merging",
                               to_state="merging", reason=None, policy_hash=policy_hash, actor=actor,
                               payload={"old_sha": old_sha, "new_sha": new_sha, "bundle_hash": bundle_hash},
                               now=now)
            return MergeIntent(mission_id, m["target_ref"], old_sha, new_sha, bundle_hash, now)

    def clear_merge_intent(self, mission_id: str, *, actor: str = "merger", policy_hash: str | None = None) -> bool:
        now = self.clock()
        with self._txn() as conn:
            cur = conn.execute("DELETE FROM merge_intents WHERE mission_id = ?", (mission_id,))
            if cur.rowcount:
                state = conn.execute("SELECT state FROM missions WHERE id = ?", (mission_id,)).fetchone()
                st = state["state"] if state else None
                self._append_event(conn, mission_id=mission_id, event="merge_intent_cleared", from_state=st,
                                   to_state=st, reason=None, policy_hash=policy_hash, actor=actor,
                                   payload={}, now=now)
            return bool(cur.rowcount)

    def get_merge_intent(self, mission_id: str) -> MergeIntent | None:
        return self._intent(self.conn, mission_id)

    # ---------- leases ----------

    def acquire_lease(self, mission_id: str, owner: str, ttl_s: float = 600.0) -> bool:
        """Take a free or expired lease on a mission in a leased state. Logged."""
        now = self.clock()
        with self._txn() as conn:
            m = conn.execute("SELECT state, lease_owner, lease_expires_at FROM missions WHERE id = ?",
                             (mission_id,)).fetchone()
            if m is None:
                raise UnknownMissionError(mission_id)
            if S(m["state"]) not in LEASED_STATES:
                raise GuardError(f"no lease in state {m['state']}")
            if m["lease_owner"] and m["lease_expires_at"] and m["lease_expires_at"] > now and m["lease_owner"] != owner:
                return False
            conn.execute("UPDATE missions SET lease_owner=?, lease_expires_at=?, updated_at=? WHERE id=?",
                         (owner, now + ttl_s, now, mission_id))
            self._append_event(conn, mission_id=mission_id, event="lease_acquired", from_state=m["state"],
                               to_state=m["state"], reason=None, policy_hash=None, actor=owner,
                               payload={"ttl_s": ttl_s}, now=now)
            return True

    def renew_lease(self, mission_id: str, owner: str, ttl_s: float = 600.0) -> bool:
        """Heartbeat. Not logged (would flood the ledger); only the owner may renew."""
        now = self.clock()
        cur = self.conn.execute(
            "UPDATE missions SET lease_expires_at=? WHERE id=? AND lease_owner=? AND lease_expires_at > ?",
            (now + ttl_s, mission_id, owner, now),
        )
        return cur.rowcount == 1

    def unowned_in_progress(self) -> list[dict[str, Any]]:
        """Missions mid-pipeline with no live lease (after a crash or a human resume).

        The supervisor claims each with ``acquire_lease`` and continues the step
        the mission is in, using the existing bundle or merge_intent.
        """
        now = self.clock()
        q = ",".join("?" * len(CLAIMABLE_UNOWNED_STATES))
        rows = self.conn.execute(
            f"SELECT id, state, bundle_ref, target_ref FROM missions WHERE state IN ({q})"
            " AND (lease_owner IS NULL OR lease_expires_at IS NULL OR lease_expires_at <= ?)"
            " ORDER BY updated_at, id",
            [s.value for s in CLAIMABLE_UNOWNED_STATES] + [now],
        ).fetchall()
        return [dict(r) for r in rows]

    def recover_expired_leases(
        self,
        *,
        target_sha_of: Callable[[str], str] | None = None,
        actor: str = "supervisor",
    ) -> list[TransitionResult]:
        """Apply lease_expired to every mission whose lease has lapsed.

        ``target_sha_of(target_ref)`` returns the current SHA of a target ref;
        it is required to resolve a merging mission that has a merge_intent.
        """
        now = self.clock()
        q = ",".join("?" * len(LEASED_STATES))
        expired = self.conn.execute(
            f"SELECT id, state, target_ref FROM missions WHERE state IN ({q})"
            " AND lease_expires_at IS NOT NULL AND lease_expires_at <= ? ORDER BY id",
            [s.value for s in LEASED_STATES] + [now],
        ).fetchall()
        results = []
        for r in expired:
            target_sha = None
            if S(r["state"]) is S.MERGING and self.get_merge_intent(r["id"]) is not None:
                if target_sha_of is None:
                    raise GuardError("target_sha_of is required to recover a merging mission")
                target_sha = target_sha_of(r["target_ref"])
            results.append(self.transition(r["id"], E.LEASE_EXPIRED, actor=actor,
                                           reason="lease expired", target_sha=target_sha))
        return results
