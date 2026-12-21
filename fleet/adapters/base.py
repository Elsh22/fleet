"""Normalized adapter result shared by every CLI."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from fleet.roles import Role  # noqa: F401  (re-exported for adapters)

ADAPTER_SCHEMA = "1"


class Outcome(str, Enum):
    OK = "ok"
    RATE_LIMITED = "rate_limited"          # transient; retry after retry_after_s
    QUOTA_EXHAUSTED = "quota_exhausted"    # plan/usage limit; park the asset until reset
    AUTH_FAILED = "auth_failed"            # needs a human: login expired or wrong account
    BUDGET_EXCEEDED = "budget_exceeded"    # our --max-budget cap hit
    TURN_LIMIT = "turn_limit"
    API_ERROR = "api_error"                # vendor-side failure (overloaded, 5xx, unknown)
    BAD_REQUEST = "bad_request"            # our argv/prompt was rejected
    TIMEOUT = "timeout"
    CRASHED = "crashed"                    # exited with no final result
    MALFORMED = "malformed"                # output wasn't the JSON we asked for


# Outcomes the supervisor treats as infra (counts toward infra_failures, not attempts).
INFRA_OUTCOMES = frozenset({Outcome.RATE_LIMITED, Outcome.QUOTA_EXHAUSTED, Outcome.API_ERROR,
                            Outcome.TIMEOUT, Outcome.CRASHED, Outcome.MALFORMED})
# Outcomes that need a person before this asset is used again.
HUMAN_OUTCOMES = frozenset({Outcome.AUTH_FAILED, Outcome.BAD_REQUEST})


@dataclass(frozen=True)
class Request:
    prompt: str
    workdir: str
    model: str
    role: Role = Role.BUILD
    sandboxed: bool = True          # lane runs inside the no-egress-but-allowlist container
    max_budget_usd: float | None = None
    timeout_s: float = 1800.0


def sha256(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    return "sha256:" + hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class AdapterResult:
    cli: str
    vendor: str
    cli_version: str                 # from the CLI's own output when it reports one, else `--version`
    model_id: str                    # primary model that answered
    model_source: str                # reported (by the CLI's output) | requested (our --model; CLI doesn't report)
    outcome: Outcome
    text: str
    exit_code: int | None
    duration_ms: int
    model_ids: tuple[str, ...] = ()  # every model that served part of the run
    session_id: str | None = None
    # input_tokens is every prompt token the model read, cached or not, for every CLI (v0.4.9).
    # Anthropic reports uncached input separately from cache reads/writes; OpenAI and Google count
    # cached tokens inside the prompt total. Normalized so tiers and vendors compare.
    input_tokens: int | None = None
    output_tokens: int | None = None
    cached_input_tokens: int | None = None   # the part of input_tokens served from the prompt cache
    cost_usd: float | None = None    # client-side estimate where the CLI reports one
    retry_after_s: float | None = None
    error_detail: str | None = None
    classified_from: str = "structured"  # structured | error_event_text | exit_code | process
    stdout_hash: str = ""
    stderr_hash: str = ""
    adapter_schema: str = ADAPTER_SCHEMA
    tier: str | None = None          # scout | build | strong: which model tier fleet asked for
    extras: dict[str, Any] = field(default_factory=dict)

    @property
    def infra(self) -> bool:
        return self.outcome in INFRA_OUTCOMES

    @property
    def needs_human(self) -> bool:
        return self.outcome in HUMAN_OUTCOMES

    def to_ledger(self) -> dict[str, Any]:
        """What goes in the ledger event payload: everything but the answer text."""
        d = asdict(self)
        d.pop("text")
        d["outcome"] = self.outcome.value
        d["model_ids"] = list(self.model_ids)
        d["text_hash"] = sha256(self.text)
        return d


def json_lines(stdout: str) -> list[dict]:
    """Parse JSONL, skipping non-JSON noise lines (banners, warnings)."""
    out = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def last_json_object(stdout: str) -> dict | None:
    """For single-object JSON modes: the last top-level object in stdout."""
    dec = json.JSONDecoder()
    found = None
    i = 0
    while True:
        i = stdout.find("{", i)
        if i < 0:
            return found
        try:
            obj, end = dec.raw_decode(stdout, i)
        except json.JSONDecodeError:
            i += 1
            continue
        if isinstance(obj, dict):
            found = obj
        i = end


def as_int(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None
