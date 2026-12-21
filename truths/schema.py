"""Fact schema v1 (frozen; additive changes only)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

SCHEMA_VERSION = "1"


class EntityKind(str, Enum):
    REPO = "repo"
    PATH = "path"
    SYMBOL = "symbol"
    TEST = "test"
    MISSION = "mission"
    ASSET = "asset"


class Predicate(str, Enum):
    PASSES = "passes"                  # test -> commit
    FAILS = "fails"                    # test -> commit
    COVERS = "covers"                  # test -> symbol
    DEPENDS_ON = "depends_on"          # path -> path
    EXPORTS = "exports"                # path -> symbol
    BUILDS = "builds"                  # repo -> target
    INVARIANT_HOLDS = "invariant_holds"  # named check -> commit
    DECLARED_OWNER = "declared_owner"  # path pattern -> owner


class GateKind(str, Enum):
    TEST = "test"          # executes code (in a sandbox)
    ANALYSIS = "analysis"  # parses code, never executes it


class Sandbox(str, Enum):
    DOCKER_NONET = "docker-nonet"
    STATIC = "static"      # additive (v0.4.1): analysis gates that execute no repo code
    UNSAFE = "unsafe"


class Status(str, Enum):
    VERIFIED = "verified"
    STALE = "stale"
    RETRACTED = "retracted"


# Which gate kinds may assert which predicates. A test gate can't claim an import graph,
# and a parser can't claim a test passed.
PREDICATE_GATE_KINDS: dict[Predicate, frozenset[GateKind]] = {
    Predicate.PASSES: frozenset({GateKind.TEST}),
    Predicate.FAILS: frozenset({GateKind.TEST}),
    Predicate.COVERS: frozenset({GateKind.TEST}),
    Predicate.BUILDS: frozenset({GateKind.TEST}),
    Predicate.INVARIANT_HOLDS: frozenset({GateKind.TEST, GateKind.ANALYSIS}),
    Predicate.DEPENDS_ON: frozenset({GateKind.ANALYSIS}),
    Predicate.EXPORTS: frozenset({GateKind.ANALYSIS}),
    Predicate.DECLARED_OWNER: frozenset({GateKind.ANALYSIS}),
}

# Executing gates must run sandboxed (or be marked unsafe); static only for analysis.
GATE_KIND_SANDBOXES: dict[GateKind, frozenset[Sandbox]] = {
    GateKind.TEST: frozenset({Sandbox.DOCKER_NONET, Sandbox.UNSAFE}),
    GateKind.ANALYSIS: frozenset({Sandbox.STATIC, Sandbox.DOCKER_NONET, Sandbox.UNSAFE}),
}


@dataclass(frozen=True)
class EntityRef:
    kind: EntityKind
    id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "kind", EntityKind(self.kind))
        if not isinstance(self.id, str) or not self.id:
            raise ValueError("EntityRef.id must be a non-empty string")

    def to_json(self) -> dict[str, str]:
        return {"kind": self.kind.value, "id": self.id}

    @classmethod
    def from_json(cls, d: dict[str, str]) -> "EntityRef":
        return cls(EntityKind(d["kind"]), d["id"])


Scalar = str | int | float | bool


def object_to_json(obj: EntityRef | Scalar) -> Any:
    return {"ref": obj.to_json()} if isinstance(obj, EntityRef) else {"scalar": obj}


def object_from_json(d: Any) -> EntityRef | Scalar:
    return EntityRef.from_json(d["ref"]) if "ref" in d else d["scalar"]


@dataclass(frozen=True)
class Observation:
    """One thing a gate observed. It becomes a Fact only through TruthStore.record(signed_report)."""
    subject: EntityRef
    predicate: Predicate
    object: EntityRef | Scalar
    depends_on_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "predicate", Predicate(self.predicate))
        object.__setattr__(self, "depends_on_paths", tuple(sorted(set(self.depends_on_paths))))

    def to_json(self) -> dict[str, Any]:
        return {"subject": self.subject.to_json(), "predicate": self.predicate.value,
                "object": object_to_json(self.object), "depends_on_paths": list(self.depends_on_paths)}

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> "Observation":
        return cls(EntityRef.from_json(d["subject"]), Predicate(d["predicate"]), object_from_json(d["object"]),
                   tuple(d.get("depends_on_paths", ())))


def fact_key(repo: str, subject: EntityRef, predicate: Predicate, obj: EntityRef | Scalar) -> str:
    """Identity of a claim regardless of commit: used to re-verify the same fact later."""
    blob = json.dumps([repo, subject.to_json(), predicate.value, object_to_json(obj)],
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


def fact_id(subject: EntityRef, predicate: Predicate, obj: EntityRef | Scalar, commit: str) -> str:
    """Frozen: content hash(subject, predicate, object, scope.commit) of first observation."""
    blob = json.dumps([subject.to_json(), predicate.value, object_to_json(obj), commit],
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


@dataclass(frozen=True)
class Evidence:
    gate: str
    gate_kind: GateKind
    command_hash: str
    output_hash: str
    sandbox: Sandbox
    ran_at: str
    report_id: str
    runner_config_hash: str | None = None


@dataclass(frozen=True)
class Fact:
    id: str
    schema_version: str
    subject: EntityRef
    predicate: Predicate
    object: EntityRef | Scalar
    repo: str
    commit: str                      # scope.commit: first observed
    depends_on_paths: tuple[str, ...]
    evidence: Evidence               # latest verifying evidence
    provenance: dict[str, str] = field(default_factory=dict)  # who caused it, never what proves it
    status: Status = Status.VERIFIED
    last_verified_commit: str = ""
    created_at: str = ""
    verified_at: str = ""

    @property
    def trust(self) -> str:
        """structural: parsed by fleet, no repo code ran. behavioral: derived from output that
        repo code produced, so only as good as the sandbox, the pinned runner and baselines."""
        if self.evidence.gate_kind is GateKind.ANALYSIS and self.evidence.sandbox is Sandbox.STATIC:
            return "structural"
        return "behavioral"

    @property
    def counts_toward_growth(self) -> bool:
        return self.status is Status.VERIFIED and self.evidence.sandbox is not Sandbox.UNSAFE
