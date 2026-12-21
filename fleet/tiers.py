"""Model tiers (SPEC 5.3): expensive models think, cheap models (or plain code) fetch.

Fixed rules, no model chooses a model:
- scout   -> scout tier: a cheap pass that writes a context brief. Optional and disposable.
- intake  -> strong tier: planning a mission DAG.
- build   -> build tier on attempt 1, strong on every retry (escalate instead of repeating).
- review  -> [routing] review_tier; a reviewer still has to pass the red-team harness to unlock L2.
- gates, policy, merge -> no model, ever (this module is never imported by them).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Iterable

from fleet.policy import FleetConfig, matches, normalize_path


class Phase(str, Enum):
    SCOUT = "scout"
    INTAKE = "intake"
    BUILD = "build"
    REVIEW = "review"


def tier_for(phase: Phase, attempt: int = 0, review_tier: str = "strong") -> str:
    """attempt counts failed attempts so far (the mission's `attempts` counter)."""
    phase = Phase(phase)
    if phase is Phase.SCOUT:
        return "scout"
    if phase is Phase.INTAKE:
        return "strong"
    if phase is Phase.BUILD:
        return "build" if attempt == 0 else "strong"
    return review_tier


@dataclass(frozen=True)
class ModelChoice:
    phase: Phase
    tier: str
    model: str | None    # None: the asset names no models, use the CLI's default


def choose_model(cfg: FleetConfig, asset_name: str, phase: Phase, attempt: int = 0) -> ModelChoice:
    tier = tier_for(phase, attempt, cfg.routing.review_tier)
    return ModelChoice(Phase(phase), tier, cfg.asset(asset_name).model(tier))


def should_scout(cfg: FleetConfig, profile_scout: bool | None = None) -> bool:
    """[routing] scout, unless the repo profile turned it off (scouting didn't pay for itself)."""
    return cfg.routing.scout and profile_scout is not False


# ---------- scout brief ----------

MAX_BRIEF_FILES = 30
MAX_WHY_CHARS = 300
MAX_SUMMARY_CHARS = 1500


@dataclass(frozen=True)
class BriefFile:
    path: str
    why: str


@dataclass(frozen=True)
class ScoutBrief:
    summary: str
    files: tuple[BriefFile, ...]

    def render(self) -> str:
        lines = ["Scout brief (cheap model; every cited file was checked to exist and be in scope):",
                 self.summary.strip()]
        lines += [f"- {f.path}: {f.why}" for f in self.files]
        return "\n".join(lines)


def scout_prompt(mission_title: str, mission_goal: str, scope_paths: Iterable[str], context_pack_text: str) -> str:
    return (
        "You are a scout. Read only; change nothing. Find the files a builder will need for this mission "
        "and say in one line each why they matter. Only cite files inside the scope paths.\n\n"
        f"Mission: {mission_title}\nGoal: {mission_goal}\nScope paths: {', '.join(scope_paths)}\n\n"
        f"{context_pack_text}\n\n"
        'Reply with only JSON: {"summary": "<= 5 sentences", "files": [{"path": "repo/relative/path", "why": "..."}]}'
    )


def _last_json_object(text: str) -> dict | None:
    dec, found, i = json.JSONDecoder(), None, 0
    while True:
        i = text.find("{", i)
        if i < 0:
            return found
        try:
            obj, end = dec.raw_decode(text, i)
        except json.JSONDecodeError:
            i += 1
            continue
        if isinstance(obj, dict):
            found = obj
        i = end


def validate_scout_brief(text: str, scope_paths: Iterable[str], root: str | Path) -> tuple[ScoutBrief | None, str]:
    """Deterministic check of a scout's answer. Returns (brief, "ok") or (None, reason).
    Any bad citation drops the whole brief: a scout that invents files isn't trusted at all.
    Never raises, and a dropped brief is never a mission event: the build just runs without it."""
    scope = list(scope_paths)
    root = Path(root)
    obj = _last_json_object(text or "")
    if obj is None:
        return None, "not JSON"
    summary, files = obj.get("summary"), obj.get("files")
    if not isinstance(summary, str) or not isinstance(files, list):
        return None, "needs a string summary and a files list"
    if len(files) > MAX_BRIEF_FILES:
        return None, f"cites {len(files)} files (max {MAX_BRIEF_FILES})"
    out: list[BriefFile] = []
    seen: set[str] = set()
    for item in files:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not isinstance(item.get("why"), str):
            return None, "each file needs a string path and why"
        clean = normalize_path(item["path"].strip())
        if clean is None:
            return None, f"path escapes the repo: {item['path']!r}"
        if scope and not matches(clean, scope):
            return None, f"out of scope: {clean}"
        p = root / clean
        try:
            real_ok = p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root.resolve())
        except OSError:
            real_ok = False
        if not real_ok:
            return None, f"no such file: {clean}"
        if clean not in seen:
            seen.add(clean)
            out.append(BriefFile(clean, " ".join(item["why"].split())[:MAX_WHY_CHARS]))
    return ScoutBrief(" ".join(summary.split())[:MAX_SUMMARY_CHARS], tuple(out)), "ok"
