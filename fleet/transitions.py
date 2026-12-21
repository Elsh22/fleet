"""Fleet mission state machine as pure data (SPEC v0.4, section 5).

This module is the single source of truth for mission states, events,
transitions, counters, and the explicit list of impossible (state, event)
pairs. SPEC.md section 5 is generated from it:

    python3 -m fleet.transitions --render-spec
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass, field
from enum import Enum


class MissionState(str, Enum):
    # Active (8)
    DRAFT = "draft"
    READY = "ready"
    ASSIGNED = "assigned"
    BUILDING = "building"
    CHECKING = "checking"
    REVIEWING = "reviewing"
    AWAITING_HUMAN = "awaiting_human"
    MERGING = "merging"
    # Waiting (2)
    BLOCKED_UPSTREAM = "blocked_upstream"
    BLOCKED_HUMAN = "blocked_human"
    # Terminal (3)
    MERGED = "merged"
    ABANDONED = "abandoned"
    CANCELLED = "cancelled"


class MissionEvent(str, Enum):
    CONFIRM = "confirm"
    UPSTREAM_MERGED = "upstream_merged"
    UPSTREAM_FAILED = "upstream_failed"
    ASSIGN = "assign"
    SANDBOX_READY = "sandbox_ready"
    BUILD_SUCCEEDED = "build_succeeded"
    BUILD_FAILED = "build_failed"
    RATE_LIMITED = "rate_limited"
    INFRA_ERROR = "infra_error"
    POLICY_VIOLATION = "policy_violation"
    GATES_PASSED = "gates_passed"
    GATE_FAILED = "gate_failed"
    NO_SANDBOX = "no_sandbox"
    ENV_FAILURE = "env_failure"
    REVIEWER_ERROR = "reviewer_error"
    REVIEW_PASS = "review_pass"
    REVIEW_INCONCLUSIVE = "review_inconclusive"
    REVIEW_FAIL = "review_fail"
    APPROVE = "approve"
    HUMAN_REJECT = "human_reject"
    MERGE_SUCCEEDED = "merge_succeeded"
    MERGE_CONFLICT = "merge_conflict"
    MERGE_REGATE_FAILED = "merge_regate_failed"
    MERGE_PATCH_CHANGED = "merge_patch_changed"
    HUMAN_RESOLVE = "human_resolve"
    DROP_NEED = "drop_need"
    LEASE_EXPIRED = "lease_expired"
    CANCEL = "cancel"


S = MissionState
E = MissionEvent

ACTIVE_STATES = frozenset(
    {S.DRAFT, S.READY, S.ASSIGNED, S.BUILDING, S.CHECKING, S.REVIEWING, S.AWAITING_HUMAN, S.MERGING}
)
WAITING_STATES = frozenset({S.BLOCKED_UPSTREAM, S.BLOCKED_HUMAN})
TERMINAL_STATES = frozenset({S.MERGED, S.ABANDONED, S.CANCELLED})
NON_TERMINAL_STATES = ACTIVE_STATES | WAITING_STATES

# States in which a worker holds a lease; lease_expired recovers them.
LEASED_STATES = frozenset({S.ASSIGNED, S.BUILDING, S.CHECKING, S.REVIEWING, S.MERGING})


class Counter(str, Enum):
    ATTEMPTS = "attempts"
    BOUNCES = "bounces"
    INFRA_FAILURES = "infra_failures"
    REVIEW_ROTATIONS = "review_rotations"


COUNTER_MAX: dict[Counter, int] = {
    Counter.ATTEMPTS: 2,
    Counter.BOUNCES: 3,
    Counter.INFRA_FAILURES: 3,
    Counter.REVIEW_ROTATIONS: 3,
}


class Resolver(str, Enum):
    """Runtime branch decided by the store from facts it holds or is given."""

    NEEDS = "needs"              # routes: met | unmet | failed
    AUTONOMY = "autonomy"        # routes: auto | human   (caller passes auto_merge)
    MERGE_INTENT = "merge_intent"  # routes: new | old | other | none (caller passes target_sha)
    RESUME = "resume"            # routes: ready | checking | unmet; Needs re-checked first


@dataclass(frozen=True)
class TransitionRule:
    edge_id: str
    to: MissionState | None  # None when a resolver picks the destination
    note: str
    counter: Counter | None = None
    overflow_to: MissionState | None = None
    resets: tuple[Counter, ...] = ()
    resolver: Resolver | None = None
    routes: dict[str, MissionState] = field(default_factory=dict)
    # True when the edge may enter a leased state with no owner; the mission is
    # then "unowned in progress" and a worker claims it with acquire_lease.
    lease_optional: bool = False

    def destinations(self) -> set[MissionState]:
        out: set[MissionState] = set()
        if self.to is not None:
            out.add(self.to)
        out.update(self.routes.values())
        if self.overflow_to is not None:
            out.add(self.overflow_to)
        return out


_NEEDS_ROUTES_FROM_DRAFT = {"met": S.READY, "unmet": S.BLOCKED_UPSTREAM, "failed": S.BLOCKED_HUMAN}
_NEEDS_ROUTES_FROM_UPSTREAM = {"met": S.READY, "unmet": S.BLOCKED_UPSTREAM, "failed": S.BLOCKED_HUMAN}

TRANSITIONS: dict[tuple[MissionState, MissionEvent], TransitionRule] = {
    # Intake / dependencies
    (S.DRAFT, E.CONFIRM): TransitionRule(
        "E01", None, "confirmed; acceptance lint ok; routes on Needs", resolver=Resolver.NEEDS,
        routes=_NEEDS_ROUTES_FROM_DRAFT),
    (S.BLOCKED_UPSTREAM, E.UPSTREAM_MERGED): TransitionRule(
        "E04", None, "a Need merged; ready only when all are merged", resolver=Resolver.NEEDS,
        routes=_NEEDS_ROUTES_FROM_UPSTREAM),
    (S.BLOCKED_UPSTREAM, E.UPSTREAM_FAILED): TransitionRule(
        "E05", S.BLOCKED_HUMAN, "a Need was abandoned or cancelled (cascade)"),
    # Dispatch and build
    (S.READY, E.ASSIGN): TransitionRule("E06", S.ASSIGNED, "router picked an asset; lease taken"),
    (S.ASSIGNED, E.SANDBOX_READY): TransitionRule("E07", S.BUILDING, "sandbox up"),
    (S.ASSIGNED, E.INFRA_ERROR): TransitionRule(
        "E08", S.READY, "infra error (40)", Counter.INFRA_FAILURES, S.BLOCKED_HUMAN),
    (S.BUILDING, E.BUILD_SUCCEEDED): TransitionRule("E09", S.CHECKING, "exit 0 and bundle verified"),
    (S.BUILDING, E.BUILD_FAILED): TransitionRule(
        "E10", S.READY, "failed attempt (10/50/60/70)", Counter.ATTEMPTS, S.ABANDONED),
    (S.BUILDING, E.RATE_LIMITED): TransitionRule(
        "E11", S.READY, "rate limited (20); cooldown lives on the asset"),
    (S.BUILDING, E.INFRA_ERROR): TransitionRule(
        "E12", S.READY, "infra error (40)", Counter.INFRA_FAILURES, S.BLOCKED_HUMAN),
    (S.BUILDING, E.POLICY_VIOLATION): TransitionRule("E13", S.BLOCKED_HUMAN, "policy violation (30)"),
    # Gates
    (S.CHECKING, E.GATES_PASSED): TransitionRule("E14", S.REVIEWING, "all gates pass"),
    (S.CHECKING, E.GATE_FAILED): TransitionRule(
        "E15", S.READY, "gate failed", Counter.ATTEMPTS, S.ABANDONED),
    (S.CHECKING, E.INFRA_ERROR): TransitionRule(
        "E16", S.READY, "infra error (40)", Counter.INFRA_FAILURES, S.BLOCKED_HUMAN),
    (S.CHECKING, E.NO_SANDBOX): TransitionRule(
        "E17", S.BLOCKED_HUMAN, "no sandbox and no --unsafe-no-sandbox"),
    (S.CHECKING, E.POLICY_VIOLATION): TransitionRule(
        "E18", S.BLOCKED_HUMAN, "protected-path or policy violation"),
    (S.CHECKING, E.ENV_FAILURE): TransitionRule(
        "E18b", S.BLOCKED_HUMAN,
        "gate failure is environmental (also fails on the baseline, or a skipped install script); attempts untouched"),
    # Review
    (S.REVIEWING, E.REVIEWER_ERROR): TransitionRule(
        "E19", S.REVIEWING, "reviewer 20/40/50/60: rotate reviewer", Counter.REVIEW_ROTATIONS,
        S.AWAITING_HUMAN),
    (S.REVIEWING, E.REVIEW_PASS): TransitionRule(
        "E20/E21", None, "PASS: merge if L2+ and policy allows, else human",
        resolver=Resolver.AUTONOMY, routes={"auto": S.MERGING, "human": S.AWAITING_HUMAN}),
    (S.REVIEWING, E.REVIEW_INCONCLUSIVE): TransitionRule(
        "E20b", S.AWAITING_HUMAN, "inconclusive at any autonomy level"),
    (S.REVIEWING, E.REVIEW_FAIL): TransitionRule(
        "E22", S.READY, "FAIL with verified citations", Counter.ATTEMPTS, S.ABANDONED),
    (S.AWAITING_HUMAN, E.APPROVE): TransitionRule("E23", S.MERGING, "human approves; merge lock taken"),
    (S.AWAITING_HUMAN, E.HUMAN_REJECT): TransitionRule(
        "E24", S.READY, "human rejects with notes", Counter.ATTEMPTS, S.ABANDONED),
    # Merge
    (S.MERGING, E.MERGE_SUCCEEDED): TransitionRule("E25", S.MERGED, "CAS on target ref succeeded"),
    (S.MERGING, E.MERGE_CONFLICT): TransitionRule(
        "E26", S.READY, "stale_base: mechanical rebase conflicted", Counter.BOUNCES, S.BLOCKED_HUMAN),
    (S.MERGING, E.MERGE_REGATE_FAILED): TransitionRule(
        "E27", S.READY, "re-gate failed after rebase", Counter.ATTEMPTS, S.ABANDONED),
    (S.MERGING, E.MERGE_PATCH_CHANGED): TransitionRule(
        "E28", S.CHECKING, "clean rebase but patch-id changed: re-gate and re-review"),
    (S.MERGING, E.INFRA_ERROR): TransitionRule(
        "E29", S.READY, "infra error (40)", Counter.INFRA_FAILURES, S.BLOCKED_HUMAN),
    # Human
    (S.BLOCKED_HUMAN, E.HUMAN_RESOLVE): TransitionRule(
        "E30", None,
        "human resolves; Needs re-checked (failed = refused), then resume where blocked; "
        "resets infra_failures and bounces",
        resets=(Counter.INFRA_FAILURES, Counter.BOUNCES), resolver=Resolver.RESUME,
        routes={"ready": S.READY, "checking": S.CHECKING, "unmet": S.BLOCKED_UPSTREAM},
        lease_optional=True),
    (S.BLOCKED_HUMAN, E.DROP_NEED): TransitionRule(
        "E30b", S.BLOCKED_HUMAN, "human drops one Need (recorded in the ledger); resolve separately"),
    # Lease expiry (crash recovery)
    (S.ASSIGNED, E.LEASE_EXPIRED): TransitionRule("E31", S.READY, "lease expired; attempts unchanged"),
    (S.BUILDING, E.LEASE_EXPIRED): TransitionRule("E31", S.READY, "lease expired; attempts unchanged"),
    (S.CHECKING, E.LEASE_EXPIRED): TransitionRule(
        "E31b", S.CHECKING, "lease expired: unowned; re-run gates on existing bundle", lease_optional=True),
    (S.REVIEWING, E.LEASE_EXPIRED): TransitionRule(
        "E31c", S.REVIEWING, "lease expired: unowned; re-run review on existing bundle", lease_optional=True),
    (S.MERGING, E.LEASE_EXPIRED): TransitionRule(
        "E32", None, "lease expired: unowned; resolve via merge_intent",
        resolver=Resolver.MERGE_INTENT,
        routes={"new": S.MERGED, "old": S.MERGING, "none": S.MERGING, "other": S.CHECKING},
        lease_optional=True),
}

# Cancel from every non-terminal state.
for _state in sorted(NON_TERMINAL_STATES, key=lambda s: list(S).index(s)):
    TRANSITIONS[(_state, E.CANCEL)] = TransitionRule(
        "E33", S.CANCELLED,
        "cancel" + (" (refused while a merge_intent exists)" if _state is S.MERGING else ""))


# Where human_resolve sends a mission, keyed by the edge that blocked it.
# Work already done is kept: a mission blocked at the gates resumes at checking
# with its bundle; only a bad or missing build goes back to ready.
RESUME_AT: dict[tuple[MissionState, MissionEvent], str] = {
    (S.DRAFT, E.CONFIRM): "ready",
    (S.BLOCKED_UPSTREAM, E.UPSTREAM_MERGED): "ready",
    (S.BLOCKED_UPSTREAM, E.UPSTREAM_FAILED): "ready",
    (S.ASSIGNED, E.INFRA_ERROR): "ready",
    (S.BUILDING, E.INFRA_ERROR): "ready",
    (S.BUILDING, E.POLICY_VIOLATION): "ready",
    (S.CHECKING, E.INFRA_ERROR): "checking",
    (S.CHECKING, E.NO_SANDBOX): "checking",
    (S.CHECKING, E.ENV_FAILURE): "checking",
    (S.CHECKING, E.POLICY_VIOLATION): "checking",
    (S.MERGING, E.MERGE_CONFLICT): "ready",
    (S.MERGING, E.INFRA_ERROR): "checking",
}

# States a worker should claim when they have no lease owner.
CLAIMABLE_UNOWNED_STATES = frozenset({S.CHECKING, S.REVIEWING, S.MERGING})

# Where each event can legitimately occur; used to explain impossible pairs.
EVENT_CONTEXT: dict[MissionEvent, str] = {
    E.CONFIRM: "only a draft is confirmed",
    E.UPSTREAM_MERGED: "only blocked_upstream waits on Needs",
    E.UPSTREAM_FAILED: "only blocked_upstream waits on Needs",
    E.ASSIGN: "only ready missions are dispatched",
    E.SANDBOX_READY: "a sandbox starts only for an assigned mission",
    E.BUILD_SUCCEEDED: "builds run only in building",
    E.BUILD_FAILED: "builds run only in building",
    E.RATE_LIMITED: "only a builder run reports rate limits on the mission; reviewer limits are reviewer_error",
    E.INFRA_ERROR: "infra runs only in assigned, building, checking, merging; reviewer infra is reviewer_error",
    E.POLICY_VIOLATION: "policy is checked on build output and at gates",
    E.GATES_PASSED: "gates run only in checking",
    E.GATE_FAILED: "gates run only in checking",
    E.NO_SANDBOX: "the sandbox requirement is enforced at gates",
    E.ENV_FAILURE: "environment failures are judged by gates, only in checking",
    E.REVIEWER_ERROR: "reviews run only in reviewing",
    E.REVIEW_PASS: "reviews run only in reviewing",
    E.REVIEW_INCONCLUSIVE: "reviews run only in reviewing",
    E.REVIEW_FAIL: "reviews run only in reviewing",
    E.APPROVE: "humans approve only awaiting_human",
    E.HUMAN_REJECT: "humans reject only awaiting_human (drafts are cancelled)",
    E.MERGE_SUCCEEDED: "merges run only in merging",
    E.MERGE_CONFLICT: "merges run only in merging",
    E.MERGE_REGATE_FAILED: "merges run only in merging",
    E.MERGE_PATCH_CHANGED: "merges run only in merging",
    E.HUMAN_RESOLVE: "only blocked_human waits on a human answer",
    E.DROP_NEED: "Needs are dropped only by a human while blocked_human",
    E.LEASE_EXPIRED: "leases exist only in assigned, building, checking, reviewing, merging",
    E.CANCEL: "cancel applies to every non-terminal state",
}

IMPOSSIBLE_REASONS: dict[tuple[MissionState, MissionEvent], str] = {
    (state, event): (
        f"{state.value} is terminal: no outgoing edges"
        if state in TERMINAL_STATES
        else f"{event.value} cannot occur in {state.value}: {EVENT_CONTEXT[event]}"
    )
    for state in S
    for event in E
    if (state, event) not in TRANSITIONS
}


def render_spec() -> str:
    """Render SPEC.md section 5 (transition table) from TRANSITIONS."""
    lines = [
        "| # | From | Event | To | Counter (max) | Overflow | Resets | Note |",
        "|---|---|---|---|---|---|---|---|",
    ]
    order = {s: i for i, s in enumerate(S)}
    eorder = {e: i for i, e in enumerate(E)}
    for (src, ev), rule in sorted(TRANSITIONS.items(), key=lambda kv: (order[kv[0][0]], eorder[kv[0][1]])):
        if rule.resolver is not None:
            to = " / ".join(f"{k}→{v.value}" for k, v in rule.routes.items())
        else:
            to = rule.to.value if rule.to else ""
        counter = f"{rule.counter.value} ({COUNTER_MAX[rule.counter]})" if rule.counter else ""
        overflow = rule.overflow_to.value if rule.overflow_to else ""
        resets = ", ".join(c.value for c in rule.resets)
        lines.append(
            f"| {rule.edge_id} | {src.value} | `{ev.value}` | {to} | {counter} | {overflow} | {resets} | {rule.note} |"
        )
    total = len(S) * len(E)
    lines.append("")
    lines.append(
        f"Matrix: {len(S)} states × {len(E)} events = {total} pairs; "
        f"{len(TRANSITIONS)} edges, {len(IMPOSSIBLE_REASONS)} explicit impossible pairs."
    )
    lines.append("")
    lines.append("**Resume targets for `human_resolve`** (by the edge that blocked the mission; Needs are re-checked first):")
    lines.append("")
    lines.append("| Blocked by | Resumes at |")
    lines.append("|---|---|")
    for (src, ev), route in RESUME_AT.items():
        lines.append(f"| {src.value} + `{ev.value}` | {route} |")
    lines.append("")
    lines.append(
        "Counter overflow: when the incremented value reaches its max (`new_count >= max`), "
        "the edge goes to Overflow instead of To. `review_rotations` resets to 0 when a mission "
        "enters `reviewing` from another state."
    )
    return "\n".join(lines)


BEGIN_MARK = "<!-- BEGIN GENERATED: fleet.transitions -->"
END_MARK = "<!-- END GENERATED: fleet.transitions -->"


def write_spec(path: str) -> bool:
    """Replace the generated block in SPEC.md. Returns True if the file changed."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    start, end = text.index(BEGIN_MARK) + len(BEGIN_MARK), text.index(END_MARK)
    new = text[:start] + "\n" + render_spec() + "\n" + text[end:]
    if new != text:
        with open(path, "w", encoding="utf-8") as f:
            f.write(new)
    return new != text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m fleet.transitions")
    parser.add_argument("--render-spec", action="store_true", help="print SPEC.md section 5 table")
    parser.add_argument("--write-spec", metavar="SPEC_MD", help="rewrite the generated block in SPEC.md")
    args = parser.parse_args(argv)
    if args.write_spec:
        changed = write_spec(args.write_spec)
        print(f"{args.write_spec}: {'updated' if changed else 'already current'}")
        return 0
    if args.render_spec:
        print(render_spec())
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
