"""Gate reports: the only evidence a fact can rest on.

A gate builds a GateReport from what it actually ran and saw; the signer (held by
the gate runner, never by a lane or a model) seals it with HMAC-SHA256. TruthStore
only accepts SignedReports whose seal verifies. Hashes of the command and output are
computed here from the raw values, never passed in by a caller.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

from truths.schema import (
    GATE_KIND_SANDBOXES,
    PREDICATE_GATE_KINDS,
    GateKind,
    Observation,
    Sandbox,
)


def _sha256(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return "sha256:" + hashlib.sha256(data).hexdigest()


class ReportError(ValueError):
    pass


@dataclass(frozen=True)
class GateReport:
    gate: str
    gate_kind: GateKind
    command: str                 # exactly what ran (argv joined) or the analyzer's name+version
    output: str                  # raw output the observations were derived from
    exit_code: int
    sandbox: Sandbox
    repo: str
    commit: str
    ran_at: str                  # ISO-8601 UTC
    observations: tuple[Observation, ...]
    mission: str | None = None
    asset: str | None = None
    # Test gates: the fleet-owned runner config they ran with (e.g. the pytest -c file plus
    # forced flags). TruthStore accepts test facts only from configs it was told to trust.
    runner_config: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "gate_kind", GateKind(self.gate_kind))
        object.__setattr__(self, "sandbox", Sandbox(self.sandbox))
        if not self.gate or not self.repo or not self.commit:
            raise ReportError("gate, repo and commit are required")
        if self.gate_kind is GateKind.TEST and not self.runner_config:
            raise ReportError("test gates must report the fleet-pinned runner config they ran with")
        if self.sandbox not in GATE_KIND_SANDBOXES[self.gate_kind]:
            raise ReportError(f"{self.gate_kind.value} gate cannot run with sandbox {self.sandbox.value}")
        for ob in self.observations:
            if self.gate_kind not in PREDICATE_GATE_KINDS[ob.predicate]:
                raise ReportError(f"a {self.gate_kind.value} gate cannot assert {ob.predicate.value}")

    @property
    def command_hash(self) -> str:
        return _sha256(self.command)

    @property
    def output_hash(self) -> str:
        return _sha256(self.output)

    @property
    def runner_config_hash(self) -> str | None:
        return _sha256(self.runner_config) if self.runner_config else None

    def canonical(self) -> bytes:
        body = {
            "gate": self.gate, "gate_kind": self.gate_kind.value, "command_hash": self.command_hash,
            "output_hash": self.output_hash, "exit_code": self.exit_code, "sandbox": self.sandbox.value,
            "repo": self.repo, "commit": self.commit, "ran_at": self.ran_at,
            "observations": [o.to_json() for o in self.observations],
            "mission": self.mission, "asset": self.asset, "runner_config_hash": self.runner_config_hash,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @property
    def report_id(self) -> str:
        return _sha256(self.canonical())


@dataclass(frozen=True)
class SignedReport:
    report: GateReport
    mac: str
    key_id: str


def runner_config_hash(config: str) -> str:
    """What TruthStore(pinned_runner_configs=...) expects for a fleet-owned runner config."""
    return _sha256(config)


class ReportSigner:
    """Held by the gate runner. The key lives outside every lane (e.g. ~/.fleet/gate.key).

    HMAC is symmetric: whoever can verify can also sign. On one machine this is an access
    check (lanes never get the key), not a cryptographic proof. If truths ever moves between
    machines, switch to asymmetric signatures (Ed25519) so verifiers can't mint reports.
    """

    def __init__(self, key: bytes, key_id: str = "gate-key-1"):
        if len(key) < 32:
            raise ValueError("gate signing key must be at least 32 bytes")
        self._key = key
        self.key_id = key_id

    def sign(self, report: GateReport) -> SignedReport:
        mac = hmac.new(self._key, report.canonical(), hashlib.sha256).hexdigest()
        return SignedReport(report, mac, self.key_id)

    def verify(self, signed: Any) -> bool:
        if not isinstance(signed, SignedReport) or not isinstance(signed.report, GateReport):
            return False
        if signed.key_id != self.key_id:
            return False
        expected = hmac.new(self._key, signed.report.canonical(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signed.mac)
