"""AdapterResult -> spec exit code, mission event, and what happens to the asset.

Exit codes (SPEC section 3): 0 ok, 20 rate limited, 40 infra, 50 timeout, 60 malformed, 70 budget.
Mission-facing failures (50/60/70 at `building`) cost an attempt. Asset-facing failures
(20/40) don't: the mission goes back to `ready` and the asset cools down or is parked.
"""

from __future__ import annotations

from dataclasses import dataclass

from fleet.adapters.base import AdapterResult, Outcome
from fleet.adapters.versions import is_tested


@dataclass(frozen=True)
class Disposition:
    exit_code: int
    building_event: str | None     # event to send from `building`; None for ok (bundle check decides)
    reviewing_event: str | None    # None for ok (the verdict decides)
    asset_action: str              # none | cooldown | park_until_reset | park_until_human
    reason: str


def disposition(r: AdapterResult) -> Disposition:
    o = r.outcome
    if o is Outcome.OK:
        return Disposition(0, None, None, "none", "ok")
    if o is Outcome.RATE_LIMITED:
        return Disposition(20, "rate_limited", "reviewer_error", "cooldown", "rate limited")
    if o is Outcome.QUOTA_EXHAUSTED:
        return Disposition(20, "rate_limited", "reviewer_error", "park_until_reset", "plan/usage limit")
    if o in (Outcome.AUTH_FAILED, Outcome.BAD_REQUEST):
        return Disposition(40, "infra_error", "reviewer_error", "park_until_human", o.value)
    if o in (Outcome.API_ERROR, Outcome.CRASHED):
        return Disposition(40, "infra_error", "reviewer_error", "cooldown", o.value)
    if o is Outcome.MALFORMED:
        if not is_tested(r.cli, r.cli_version):
            # A CLI update changed its output: the asset is broken, the mission isn't.
            return Disposition(40, "infra_error", "reviewer_error", "park_until_human",
                               f"malformed output from untested {r.cli} {r.cli_version}")
        return Disposition(60, "build_failed", "reviewer_error", "none", "malformed output")
    if o is Outcome.TIMEOUT:
        return Disposition(50, "build_failed", "reviewer_error", "none", "timeout")
    if o in (Outcome.BUDGET_EXCEEDED, Outcome.TURN_LIMIT):
        return Disposition(70, "build_failed", "reviewer_error", "none", o.value)
    raise AssertionError(f"unmapped outcome {o}")
