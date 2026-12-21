"""TruthStore: the v1 truths API over its own SQLite file.

record() takes a SignedReport, never a Fact: a fact exists only if a gate produced it
and the gate runner's key sealed the report. Facts are never deleted; they move
verified -> stale -> verified | retracted, and every move is logged in fact_events.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Iterable

from truths.reports import ReportError, ReportSigner, SignedReport
from truths.schema import (
    SCHEMA_VERSION,
    EntityKind,
    EntityRef,
    Evidence,
    Fact,
    GateKind,
    Predicate,
    Sandbox,
    Status,
    fact_id,
    fact_key,
    object_from_json,
    object_to_json,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    report_id   TEXT PRIMARY KEY,
    runner_config_hash TEXT,
    gate        TEXT NOT NULL,
    repo        TEXT NOT NULL,
    commit_sha  TEXT NOT NULL,
    key_id      TEXT NOT NULL,
    mac         TEXT NOT NULL,
    canonical   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS facts (
    id                   TEXT PRIMARY KEY,
    key                  TEXT NOT NULL UNIQUE,
    schema_version       TEXT NOT NULL,
    repo                 TEXT NOT NULL,
    subject_kind         TEXT NOT NULL,
    subject_id           TEXT NOT NULL,
    predicate            TEXT NOT NULL,
    object_json          TEXT NOT NULL,
    commit_sha           TEXT NOT NULL,
    last_verified_commit TEXT NOT NULL,
    depends_on_json      TEXT NOT NULL,
    gate                 TEXT NOT NULL,
    gate_kind            TEXT NOT NULL,
    command_hash         TEXT NOT NULL,
    output_hash          TEXT NOT NULL,
    sandbox              TEXT NOT NULL,
    ran_at               TEXT NOT NULL,
    runner_config_hash   TEXT,
    report_id            TEXT NOT NULL REFERENCES reports(report_id),
    provenance_json      TEXT NOT NULL,
    status               TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    verified_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS facts_subject ON facts(repo, subject_kind, subject_id, predicate);
CREATE INDEX IF NOT EXISTS facts_commit ON facts(last_verified_commit);
CREATE TABLE IF NOT EXISTS fact_paths (
    fact_id TEXT NOT NULL REFERENCES facts(id),
    path    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS fact_paths_path ON fact_paths(path);
CREATE TABLE IF NOT EXISTS fact_events (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    fact_id     TEXT NOT NULL,
    from_status TEXT,
    to_status   TEXT NOT NULL,
    report_id   TEXT,
    commit_sha  TEXT,
    note        TEXT
);
CREATE TRIGGER IF NOT EXISTS facts_no_delete BEFORE DELETE ON facts
BEGIN SELECT RAISE(ABORT, 'facts are never deleted'); END;
CREATE TRIGGER IF NOT EXISTS fact_events_append_only BEFORE UPDATE ON fact_events
BEGIN SELECT RAISE(ABORT, 'fact_events is append-only'); END;
"""

CONTRADICTS = {Predicate.PASSES: Predicate.FAILS, Predicate.FAILS: Predicate.PASSES}


class TruthsError(Exception):
    pass


class ForgedEvidenceError(TruthsError):
    """record() was given something that is not a SignedReport sealed by the gate key."""


class UnpinnedRunnerError(TruthsError):
    """A test gate ran with a runner config fleet didn't pin, so repo config could shape its output."""


class TruthStore:
    def __init__(self, path: str | Path, verifier: ReportSigner, pinned_runner_configs: Iterable[str] = ()):
        self.verifier = verifier
        self.pinned_runner_configs = frozenset(pinned_runner_configs)
        self.conn = sqlite3.connect(str(path), isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        if str(path) != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)

    def close(self) -> None:
        self.conn.close()

    # ---------- write path: only signed gate reports ----------

    def _check(self, signed: object) -> SignedReport:
        if not isinstance(signed, SignedReport):
            raise ForgedEvidenceError(f"record() takes a SignedReport from a gate, not {type(signed).__name__}")
        if not self.verifier.verify(signed):
            raise ForgedEvidenceError("gate report seal does not verify")
        r = signed.report
        if r.gate_kind is GateKind.TEST and r.runner_config_hash not in self.pinned_runner_configs:
            raise UnpinnedRunnerError(f"test gate {r.gate} ran with an unpinned runner config")
        return signed

    def record(self, signed: SignedReport) -> list[Fact]:
        """Turn every observation in a sealed gate report into a verified fact (upsert by claim)."""
        signed = self._check(signed)
        with self._txn():
            out = self._record_locked(signed)
        return [self.fact(f) for f in out]

    def _txn(self):
        conn = self.conn

        class _T:
            def __enter__(self_inner):
                conn.execute("BEGIN IMMEDIATE")

            def __exit__(self_inner, exc_type, exc, tb):
                conn.execute("ROLLBACK" if exc_type else "COMMIT")
                return False
        return _T()

    def _record_locked(self, signed: SignedReport) -> list[str]:
        r = signed.report
        self.conn.execute(
            "INSERT OR IGNORE INTO reports (report_id, runner_config_hash, gate, repo, commit_sha, key_id, mac,"
            " canonical) VALUES (?,?,?,?,?,?,?,?)",
            (r.report_id, r.runner_config_hash, r.gate, r.repo, r.commit, signed.key_id, signed.mac,
             r.canonical().decode()))
        return [self._upsert(r, ob) for ob in r.observations]

    def _upsert(self, r, ob) -> str:
        key = fact_key(r.repo, ob.subject, ob.predicate, ob.object)
        prov = {k: v for k, v in (("mission", r.mission), ("asset", r.asset)) if v}
        row = self.conn.execute("SELECT id, status FROM facts WHERE key=?", (key,)).fetchone()
        evidence = (r.gate, r.gate_kind.value, r.command_hash, r.output_hash, r.sandbox.value, r.ran_at,
                    r.runner_config_hash, r.report_id)
        if row is None:
            fid = fact_id(ob.subject, ob.predicate, ob.object, r.commit)
            self.conn.execute(
                "INSERT INTO facts (id, key, schema_version, repo, subject_kind, subject_id, predicate, object_json,"
                " commit_sha, last_verified_commit, depends_on_json, gate, gate_kind, command_hash, output_hash,"
                " sandbox, ran_at, runner_config_hash, report_id, provenance_json, status, created_at, verified_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fid, key, SCHEMA_VERSION, r.repo, ob.subject.kind.value, ob.subject.id, ob.predicate.value,
                 json.dumps(object_to_json(ob.object), sort_keys=True), r.commit, r.commit,
                 json.dumps(list(ob.depends_on_paths)), *evidence, json.dumps(prov, sort_keys=True),
                 Status.VERIFIED.value, r.ran_at, r.ran_at))
            prev = None
        else:
            fid, prev = row["id"], row["status"]
            self.conn.execute(
                "UPDATE facts SET last_verified_commit=?, depends_on_json=?, gate=?, gate_kind=?, command_hash=?,"
                " output_hash=?, sandbox=?, ran_at=?, runner_config_hash=?, report_id=?, provenance_json=?, status=?,"
                " verified_at=?"
                " WHERE id=?",
                (r.commit, json.dumps(list(ob.depends_on_paths)), *evidence, json.dumps(prov, sort_keys=True),
                 Status.VERIFIED.value, r.ran_at, fid))
            self.conn.execute("DELETE FROM fact_paths WHERE fact_id=?", (fid,))
        paths = set(ob.depends_on_paths)
        if ob.subject.kind is EntityKind.PATH:
            paths.add(ob.subject.id)
        self.conn.executemany("INSERT INTO fact_paths (fact_id, path) VALUES (?,?)", [(fid, p) for p in sorted(paths)])
        self._event(fid, prev, Status.VERIFIED, r.report_id, r.commit, "observed")
        # A test that now passes retracts the same gate's "fails" for the same commit, and vice versa.
        opposite = CONTRADICTS.get(ob.predicate)
        if opposite is not None:
            okey = fact_key(r.repo, ob.subject, opposite, ob.object)
            orow = self.conn.execute("SELECT id, status FROM facts WHERE key=? AND status!=?",
                                     (okey, Status.RETRACTED.value)).fetchone()
            if orow:
                self._set_status(orow["id"], orow["status"], Status.RETRACTED, r.report_id, r.commit,
                                 f"contradicted by {ob.predicate.value}")
        return fid

    def _event(self, fid, frm, to: Status, report_id, commit, note) -> None:
        self.conn.execute("INSERT INTO fact_events (fact_id, from_status, to_status, report_id, commit_sha, note)"
                          " VALUES (?,?,?,?,?,?)", (fid, frm, to.value, report_id, commit, note))

    def _set_status(self, fid, frm, to: Status, report_id, commit, note) -> None:
        self.conn.execute("UPDATE facts SET status=? WHERE id=?", (to.value, fid))
        self._event(fid, frm, to, report_id, commit, note)

    def mark_stale(self, changed_paths: Iterable[str], commit: str) -> list[str]:
        """After a merge at `commit`: verified facts that depend on a changed path go stale."""
        paths = sorted(set(changed_paths))
        if not paths:
            return []
        q = ",".join("?" * len(paths))
        rows = self.conn.execute(
            f"SELECT DISTINCT f.id FROM facts f JOIN fact_paths p ON p.fact_id=f.id"
            f" WHERE p.path IN ({q}) AND f.status=? AND f.last_verified_commit!=? ORDER BY f.id",
            (*paths, Status.VERIFIED.value, commit)).fetchall()
        ids = [r["id"] for r in rows]
        with self._txn():
            for fid in ids:
                self._set_status(fid, Status.VERIFIED.value, Status.STALE, None, commit, "depended-on path changed")
        return ids

    def reverify(self, fid: str, signed: SignedReport) -> Fact:
        """Re-run the same gate: re-observed -> verified; not observed -> retracted."""
        signed = self._check(signed)
        old = self.fact(fid)
        r = signed.report
        if r.gate != old.evidence.gate or r.repo != old.repo:
            raise ReportError(f"reverify needs the same gate ({old.evidence.gate}) on the same repo")
        key = fact_key(old.repo, old.subject, old.predicate, old.object)
        with self._txn():  # record and retract commit together or not at all
            self._record_locked(signed)
            if not any(fact_key(r.repo, o.subject, o.predicate, o.object) == key for o in r.observations):
                cur = self.conn.execute("SELECT status FROM facts WHERE id=?", (fid,)).fetchone()["status"]
                if cur != Status.RETRACTED.value:
                    self._retract_hook(fid)
                    self._set_status(fid, cur, Status.RETRACTED, r.report_id, r.commit, "not re-observed")
        return self.fact(fid)

    def _retract_hook(self, fid: str) -> None:
        """Seam for crash-injection tests; does nothing in production."""

    # ---------- read path ----------

    def _row_to_fact(self, row: sqlite3.Row) -> Fact:
        return Fact(
            id=row["id"], schema_version=row["schema_version"],
            subject=EntityRef(EntityKind(row["subject_kind"]), row["subject_id"]),
            predicate=Predicate(row["predicate"]), object=object_from_json(json.loads(row["object_json"])),
            repo=row["repo"], commit=row["commit_sha"], depends_on_paths=tuple(json.loads(row["depends_on_json"])),
            evidence=Evidence(row["gate"], GateKind(row["gate_kind"]), row["command_hash"], row["output_hash"],
                              Sandbox(row["sandbox"]), row["ran_at"], row["report_id"], row["runner_config_hash"]),
            provenance=json.loads(row["provenance_json"]), status=Status(row["status"]),
            last_verified_commit=row["last_verified_commit"], created_at=row["created_at"],
            verified_at=row["verified_at"])

    def fact(self, fid: str) -> Fact:
        row = self.conn.execute("SELECT * FROM facts WHERE id=?", (fid,)).fetchone()
        if row is None:
            raise TruthsError(f"no fact {fid}")
        return self._row_to_fact(row)

    def get(self, subject: EntityRef, predicate: Predicate | None = None,
            status: Status | None = Status.VERIFIED, repo: str | None = None) -> list[Fact]:
        sql, args = "SELECT * FROM facts WHERE subject_kind=? AND subject_id=?", [subject.kind.value, subject.id]
        if predicate is not None:
            sql, args = sql + " AND predicate=?", args + [Predicate(predicate).value]
        if status is not None:
            sql, args = sql + " AND status=?", args + [Status(status).value]
        if repo is not None:
            sql, args = sql + " AND repo=?", args + [repo]
        return [self._row_to_fact(r) for r in self.conn.execute(sql + " ORDER BY id", args)]

    def by_predicate(self, predicate: Predicate, status: Status | None = Status.VERIFIED,
                     repo: str | None = None) -> list[Fact]:
        """Every fact with one predicate (e.g. all `covers` facts), for callers that filter by object."""
        sql, args = "SELECT * FROM facts WHERE predicate=?", [Predicate(predicate).value]
        if status is not None:
            sql, args = sql + " AND status=?", args + [Status(status).value]
        if repo is not None:
            sql, args = sql + " AND repo=?", args + [repo]
        return [self._row_to_fact(r) for r in self.conn.execute(sql + " ORDER BY id", args)]

    def facts_at(self, commit: str, status: Status = Status.VERIFIED) -> list[Fact]:
        return [self._row_to_fact(r) for r in self.conn.execute(
            "SELECT * FROM facts WHERE last_verified_commit=? AND status=? ORDER BY id", (commit, status.value))]

    def history(self, fid: str) -> list[dict]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM fact_events WHERE fact_id=? ORDER BY seq", (fid,))]
