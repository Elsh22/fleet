"""One lane, end to end: sandbox up, prepare clone, run the agent, export, import, sandbox down.

The supervisor (step 8) calls `run_lane` and turns the result into a mission event with
`fleet.adapters.disposition` plus the bundle check.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from fleet.adapters.base import AdapterResult, Request
from fleet.adapters.runner import run
from fleet.bundles import LANE_EXPORT_SCRIPT, LANE_PREPARE_SCRIPT, BundleRejected, LaneChanges, import_lane_bundle, make_base_bundle
from fleet.secrets_scan import SecretScanner


@dataclass(frozen=True)
class LaneRun:
    result: AdapterResult
    changes: LaneChanges | None
    bundle_error: str | None
    text_secret_hits: tuple[str, ...] = ()   # the agent's answer text mentions a lane credential


def _in_lane(sandbox, script: str, env: dict[str, str]) -> None:
    exports = " ".join(f"{k}='{v}'" for k, v in env.items() if "'" not in v)
    argv = sandbox.wrap(["sh", "-c", f"export {exports}; {script}"])
    subprocess.run(argv, check=True, capture_output=True, timeout=600, stdin=subprocess.DEVNULL)


def run_lane(sandbox, adapter, req: Request, *, main_repo: Path, base: str, lane_id: str,
             io_dir: Path, version: str, source_env: dict[str, str], tier: str | None = None,
             quarantine_root: Path | None = None) -> LaneRun:
    """With `quarantine_root`, the quarantine repo is kept there (`<lane_id>.git`) for the caller.

    `sandbox` is a DockerSandbox (or a test double with up/wrap/kill_lane/down and container paths)."""
    paths = getattr(sandbox, "container_paths", {"IN": "/io", "OUT": "/io", "WORK": "/work"})
    # Known secrets are read before the lane runs (the lane may rewrite its copy of auth files).
    scanner = SecretScanner(sandbox.lane_secrets(source_env) if hasattr(sandbox, "lane_secrets") else {})
    make_base_bundle(main_repo, base, io_dir / "base.bundle")
    sandbox.up()
    try:
        _in_lane(sandbox, LANE_PREPARE_SCRIPT, {"IN": paths["IN"], "WORK": paths["WORK"], "BASE": base})
        result = run(adapter, req, source_env=source_env, wrap=sandbox.wrap, on_timeout=sandbox.kill_lane,
                     version=version, passthrough=getattr(sandbox, "auth_env", ()), tier=tier)
        _in_lane(sandbox, LANE_EXPORT_SCRIPT, {"WORK": paths["WORK"], "OUT": paths["OUT"], "BASE": base,
                                               "LANE_ID": lane_id})
    finally:
        sandbox.down()
    text_hits = tuple(f"{h.label} in agent output" for h in scanner.scan(result.text.encode(), "agent output"))
    try:
        changes = import_lane_bundle(io_dir / "lane.bundle", main_repo, base, lane_id, scanner=scanner,
                                     quarantine_root=quarantine_root, keep_quarantine=quarantine_root is not None)
        return LaneRun(result, changes, None, text_hits)
    except BundleRejected as e:
        return LaneRun(result, None, str(e), text_hits)
