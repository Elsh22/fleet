"""Fleet policy (SPEC v0.4, build step 2).

A pure, deterministic function over ``fleet.toml``. Given the config and the
facts about a lane (and its review, and the repo's growth level), it returns a
decision and the policy hash that is stored on every ledger event.

No I/O in ``evaluate``; ``load_config`` is the only function that reads a file.
Standard library only (``tomllib``, Python 3.11+).
"""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
import unicodedata
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from fleet.runner_config import PytestGate

CONFIG_VERSION = 1
DEFAULT_IMAGE = "fleet-lane:1"


class Level(IntEnum):
    L0 = 0  # suggest only
    L1 = 1  # build; human approves every merge
    L2 = 2  # merge to nightly after gates and cross-review
    L3 = 3  # v2
    L4 = 4  # v2+

    @classmethod
    def parse(cls, value: Any) -> "Level":
        if isinstance(value, str) and value.upper() in cls.__members__:
            return cls[value.upper()]
        raise ValueError(f"autonomy must be one of L0..L4, got {value!r}")


V1_MAX_LEVEL = Level.L2

GROWTH_CAP = {"seed": Level.L1, "sapling": Level.L2, "tree": Level.L2}  # tree unlocks L3 only in v2

# Never grantable, never removable: the rules can't be rewritten by the lanes they govern.
HARD_FLOOR = (".fleet/**", "fleet.toml",
              # Every location the CODEOWNERS analysis gate reads; ownership facts will drive two-person rules.
              "CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS")

DEFAULT_PROTECTED = HARD_FLOOR + (
    ".github/**", ".gitlab-ci.yml", "xtask/gate*", "**/pytest.ini", "**/setup.cfg", "**/tox.ini",
    "**/noxfile.py",
    # Agent CLI config in the repo can define hooks, MCP servers and commands: code that runs
    # in the next mission's agent. Claude/Codex skip some of it by flag; protect it anyway.
    "**/.claude/**", "**/.mcp.json", "**/.gemini/**", "**/.codex/**", "**/.cursor/**",
)
# Allowed, but a human approves the merge: files that can change what the gate runs or
# what gets installed. (Gates also pin runner flags themselves; see SPEC 5.1.)
DEFAULT_L1_CAP = (
    "**/conftest.py", "**/pyproject.toml", "**/package.json", "**/Makefile", "**/justfile",
    "**/Cargo.toml", "**/Cargo.lock", "**/package-lock.json", "**/pnpm-lock.yaml", "**/yarn.lock",
    "**/poetry.lock", "**/uv.lock", "**/requirements*.txt", "**/requirements*.lock",
    # Standing instructions to the next agent: legitimate to edit, but a human reads the change.
    "**/CLAUDE.md", "**/AGENTS.md", "**/GEMINI.md",
)

EXIT_OK, EXIT_POLICY, EXIT_BUDGET = 0, 30, 70


# ---------- config ----------

class PolicyConfigError(ValueError):
    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("fleet.toml invalid:\n  - " + "\n  - ".join(problems))


@dataclass(frozen=True)
class Asset:
    name: str
    vendor: str
    kind: str  # cli | api | local
    egress_hosts: tuple[str, ...]
    enabled: bool = True
    models: tuple[tuple[str, str], ...] = ()   # resolved (tier, model) for scout, build, strong; () = CLI default

    def model(self, tier: str) -> str | None:
        """Model for a tier, or None when the asset names no models (the CLI's own default)."""
        return dict(self.models).get(tier)


@dataclass(frozen=True)
class RiskClass:
    name: str
    max_autonomy: Level
    paths: tuple[str, ...]


@dataclass(frozen=True)
class Budgets:
    diff_lines: int = 400
    files: int = 15
    build_minutes: int = 30
    gate_minutes: int = 10
    review_minutes: int = 10


TIERS = ("scout", "build", "strong")
# A tier the config leaves out borrows the nearest one, so one model fills all three.
_TIER_FALLBACK = {"scout": ("build", "strong"), "build": ("strong", "scout"), "strong": ("build", "scout")}


def resolve_models(given: dict[str, str]) -> tuple[tuple[str, str], ...]:
    if not given:
        return ()
    out = []
    for tier in TIERS:
        model = given.get(tier) or next(given[t] for t in _TIER_FALLBACK[tier] if given.get(t))
        out.append((tier, model))
    return tuple(out)


@dataclass(frozen=True)
class Routing:
    """[routing]: fixed rules for which model tier each phase uses (SPEC 5.3)."""
    scout: bool = True              # run the cheap scout pass before builds
    review_tier: str = "strong"     # any tier, but a reviewer must pass the red-team harness to unlock L2


@dataclass(frozen=True)
class FleetConfig:
    target_ref: str
    autonomy: Level
    protected_paths: tuple[str, ...]
    l1_cap_paths: tuple[str, ...]
    two_person_paths: tuple[str, ...]
    risk_classes: tuple[RiskClass, ...]
    budgets: Budgets
    assets: tuple[Asset, ...]
    routing: Routing = field(default_factory=Routing)
    pytest_gate: PytestGate = field(default_factory=PytestGate)
    gate_image: str = DEFAULT_IMAGE     # [gates] image: runs test gates and dependency installs
    policy_hash: str = field(default="", compare=False)

    def enabled_vendors(self) -> set[str]:
        return {a.vendor for a in self.assets if a.enabled}

    def asset(self, name: str) -> Asset:
        for a in self.assets:
            if a.name == name:
                return a
        raise KeyError(name)

    def egress_hosts(self, asset_name: str) -> tuple[str, ...]:
        """Hosts the sandbox's allowlist proxy may reach for this asset's builder."""
        return self.asset(asset_name).egress_hosts


_ALLOWED = {
    "": {"fleet", "repo", "policy", "assets", "routing", "gates"},
    "gates": {"pytest", "image"},
    "gates.pytest": {"testpaths", "plugins", "markers", "pythonpath", "quarantine"},
    "routing": {"scout", "review_tier"},
    "assets.*.models": set(TIERS),
    "fleet": {"version"},
    "repo": {"target_ref"},
    "policy": {"autonomy", "protected_paths", "extra_protected_paths", "extra_l1_cap_paths", "two_person_paths",
               "risk", "budgets"},
    "policy.budgets": {"diff_lines", "files", "build_minutes", "gate_minutes", "review_minutes"},
    "policy.risk.*": {"max_autonomy", "paths"},
    "assets.*": {"vendor", "kind", "egress_hosts", "enabled", "models"},
}
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*(:\d{1,5})?$")
_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_IMAGE_RE = re.compile(r"^[a-z0-9][A-Za-z0-9._:/@-]{0,254}$")
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,99}$")


def _check_keys(problems: list[str], where: str, table: dict, allowed_key: str) -> None:
    for k in table:
        if k not in _ALLOWED[allowed_key]:
            problems.append(f"[{where}] unknown key {k!r}")


def _str_list(problems: list[str], where: str, value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        problems.append(f"{where} must be a list of non-empty strings")
        return ()
    for v in value:
        if v.startswith("/") or ".." in PurePosixPath(v).parts:
            problems.append(f"{where}: pattern {v!r} must be repo-relative without '..'")
    return tuple(value)


def parse_config(data: dict[str, Any]) -> FleetConfig:
    """Validate a parsed fleet.toml. Collects every problem before raising."""
    p: list[str] = []
    _check_keys(p, "root", data, "")
    fleet = data.get("fleet", {})
    _check_keys(p, "fleet", fleet, "fleet")
    if fleet.get("version") != CONFIG_VERSION:
        p.append(f"[fleet] version must be {CONFIG_VERSION}")

    repo = data.get("repo", {})
    _check_keys(p, "repo", repo, "repo")
    target_ref = repo.get("target_ref", "refs/heads/nightly")
    if not isinstance(target_ref, str) or not target_ref.startswith("refs/heads/"):
        p.append("[repo] target_ref must look like refs/heads/<branch>")

    pol = data.get("policy", {})
    _check_keys(p, "policy", pol, "policy")
    autonomy = Level.L1
    try:
        autonomy = Level.parse(pol.get("autonomy", "L1"))
        if autonomy > V1_MAX_LEVEL:
            p.append(f"[policy] autonomy {autonomy.name} is not available in v1 (max L2)")
    except ValueError as exc:
        p.append(f"[policy] {exc}")

    if "protected_paths" in pol:
        protected = _str_list(p, "[policy] protected_paths", pol["protected_paths"])
        missing = [d for d in HARD_FLOOR if d not in protected]
        if missing:
            p.append(f"[policy] protected_paths may not drop {missing}")
    else:
        protected = DEFAULT_PROTECTED
    protected = tuple(dict.fromkeys(protected + _str_list(p, "[policy] extra_protected_paths",
                                                          pol.get("extra_protected_paths", []))))
    l1_cap = tuple(dict.fromkeys(DEFAULT_L1_CAP + _str_list(p, "[policy] extra_l1_cap_paths",
                                                            pol.get("extra_l1_cap_paths", []))))
    two_person = _str_list(p, "[policy] two_person_paths", pol.get("two_person_paths", []))

    risks = []
    for name, rc in sorted((pol.get("risk") or {}).items()):
        if not isinstance(rc, dict):
            p.append(f"[policy.risk.{name}] must be a table")
            continue
        _check_keys(p, f"policy.risk.{name}", rc, "policy.risk.*")
        try:
            lvl = Level.parse(rc.get("max_autonomy", "L1"))
        except ValueError as exc:
            p.append(f"[policy.risk.{name}] {exc}")
            lvl = Level.L1
        risks.append(RiskClass(name, lvl, _str_list(p, f"[policy.risk.{name}] paths", rc.get("paths", []))))

    b = pol.get("budgets", {})
    _check_keys(p, "policy.budgets", b, "policy.budgets")
    budget_kw = {}
    for k in _ALLOWED["policy.budgets"]:
        if k in b:
            if not isinstance(b[k], int) or isinstance(b[k], bool) or b[k] <= 0:
                p.append(f"[policy.budgets] {k} must be a positive integer")
            else:
                budget_kw[k] = b[k]
    budgets = Budgets(**budget_kw)

    assets = []
    for name, a in sorted((data.get("assets") or {}).items()):
        where = f"assets.{name}"
        if not _NAME_RE.match(name):
            p.append(f"[{where}] asset names are lowercase letters, digits, - and _")
        if not isinstance(a, dict):
            p.append(f"[{where}] must be a table")
            continue
        _check_keys(p, where, a, "assets.*")
        vendor, kind = a.get("vendor"), a.get("kind")
        if not isinstance(vendor, str) or not _NAME_RE.match(vendor or ""):
            p.append(f"[{where}] vendor is required (e.g. anthropic, openai, google, cursor, local)")
        if kind not in ("cli", "api", "local"):
            p.append(f"[{where}] kind must be cli, api or local")
        hosts = _str_list(p, f"[{where}] egress_hosts", a.get("egress_hosts", []))
        for h in hosts:
            if h == "*" or "*" in h or not _HOST_RE.match(h):
                p.append(f"[{where}] egress host {h!r} must be an exact hostname (no wildcards)")
        if kind in ("cli", "api") and not hosts:
            p.append(f"[{where}] a {kind} asset needs at least one egress host")
        enabled = a.get("enabled", True)
        if not isinstance(enabled, bool):
            p.append(f"[{where}] enabled must be true or false")
        models_raw = a.get("models", {})
        models: dict[str, str] = {}
        if not isinstance(models_raw, dict):
            p.append(f"[{where}.models] must be a table with scout, build and/or strong")
        else:
            _check_keys(p, f"{where}.models", models_raw, "assets.*.models")
            for tier, m in models_raw.items():
                if tier in TIERS:
                    if not isinstance(m, str) or not _MODEL_RE.match(m):
                        p.append(f"[{where}.models] {tier} must be a model name like 'sonnet' or 'gpt-5-codex'")
                    else:
                        models[tier] = m
        assets.append(Asset(name, str(vendor), str(kind), hosts, bool(enabled), resolve_models(models)))
    if not any(a.enabled for a in assets):
        p.append("[assets] at least one enabled asset is required")

    r = data.get("routing", {})
    routing = Routing()
    if not isinstance(r, dict):
        p.append("[routing] must be a table")
    else:
        _check_keys(p, "routing", r, "routing")
        scout = r.get("scout", True)
        review_tier = r.get("review_tier", "strong")
        if not isinstance(scout, bool):
            p.append("[routing] scout must be true or false")
        if review_tier not in TIERS:
            p.append(f"[routing] review_tier must be one of {', '.join(TIERS)}")
        if isinstance(scout, bool) and review_tier in TIERS:
            routing = Routing(scout, review_tier)

    pytest_gate, gate_image = PytestGate(), DEFAULT_IMAGE
    g = data.get("gates", {})
    if not isinstance(g, dict):
        p.append("[gates] must be a table")
    else:
        _check_keys(p, "gates", g, "gates")
        gate_image = g.get("image", DEFAULT_IMAGE)
        if not isinstance(gate_image, str) or not _IMAGE_RE.match(gate_image):
            p.append("[gates] image must be a docker image reference")
        gp = g.get("pytest", {})
        if not isinstance(gp, dict):
            p.append("[gates.pytest] must be a table")
        else:
            _check_keys(p, "gates.pytest", gp, "gates.pytest")
            cand = PytestGate(*(_str_list(p, f"[gates.pytest] {k}", gp.get(k, [])) for k in ("testpaths", "plugins", "markers", "pythonpath", "quarantine")))
            bad = cand.problems()
            p.extend(bad)
            if not bad:
                pytest_gate = cand

    if p:
        raise PolicyConfigError(p)
    cfg = FleetConfig(target_ref, autonomy, protected, l1_cap, two_person, tuple(risks), budgets, tuple(assets),
                      routing, pytest_gate, gate_image)
    return _with_hash(cfg)


def load_config(path: str | Path = "fleet.toml") -> FleetConfig:
    with open(path, "rb") as f:
        try:
            data = tomllib.load(f)
        except tomllib.TOMLDecodeError as exc:
            raise PolicyConfigError([f"TOML syntax: {exc}"]) from exc
    return parse_config(data)


def _canonical(cfg: FleetConfig) -> dict[str, Any]:
    out: dict[str, Any] = {
        "v": CONFIG_VERSION,
        "target_ref": cfg.target_ref,
        "autonomy": cfg.autonomy.name,
        "protected_paths": sorted(cfg.protected_paths),
        "l1_cap_paths": sorted(cfg.l1_cap_paths),
        "two_person_paths": sorted(cfg.two_person_paths),
        "risk": [[r.name, r.max_autonomy.name, sorted(r.paths)] for r in sorted(cfg.risk_classes, key=lambda r: r.name)],
        "budgets": vars(cfg.budgets),
        "assets": [[a.name, a.vendor, a.kind, sorted(a.egress_hosts), a.enabled]
                   for a in sorted(cfg.assets, key=lambda a: a.name)],
    }
    # Additive: configs without models or with default routing keep the hash they had before.
    if any(a.models for a in cfg.assets):
        out["models"] = {a.name: dict(a.models) for a in cfg.assets if a.models}
    if cfg.pytest_gate != PytestGate():
        out["gates.pytest"] = {"testpaths": list(cfg.pytest_gate.testpaths), "plugins": list(cfg.pytest_gate.plugins),
                               "markers": list(cfg.pytest_gate.markers)}
        for k in ("pythonpath", "quarantine"):
            if getattr(cfg.pytest_gate, k):
                out["gates.pytest"][k] = list(getattr(cfg.pytest_gate, k))
    if cfg.gate_image != DEFAULT_IMAGE:
        out["gates.image"] = cfg.gate_image
    if cfg.routing != Routing():
        out["routing"] = {"scout": cfg.routing.scout, "review_tier": cfg.routing.review_tier}
    return out


def _with_hash(cfg: FleetConfig) -> FleetConfig:
    blob = json.dumps(_canonical(cfg), sort_keys=True, separators=(",", ":")).encode()
    h = "sha256:" + hashlib.sha256(blob).hexdigest()
    return FleetConfig(**{**cfg.__dict__, "policy_hash": h})


# ---------- path matching ----------

def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Git-style globs: ** spans directories, * and ? stay within one segment."""
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    # Case-insensitive: on macOS and Windows `.Fleet/` is the same folder as `.fleet/`.
    return re.compile("^" + "".join(out) + "$", re.IGNORECASE)


def matches(path: str, patterns: Iterable[str]) -> list[str]:
    return [pat for pat in patterns if _glob_to_regex(pat).match(path)]


def normalize_path(path: str) -> str | None:
    """Return a clean repo-relative POSIX path, or None if it escapes the repo."""
    if not path or "\x00" in path or path.startswith("/") or "\\" in path:
        return None
    parts = PurePosixPath(path).parts
    parts = tuple(unicodedata.normalize("NFC", p) for p in parts if p != ".")
    if not parts or ".." in parts or parts[0].lower() == ".git":
        return None
    return str(PurePosixPath(*parts))


# ---------- evaluation ----------

@dataclass(frozen=True)
class Grants:
    """Exceptions a mission asks for. They count only if a human confirmed them (store.confirm_grants)."""
    paths: tuple[str, ...] = ()
    test_deletions: tuple[str, ...] = ()
    confirmed_by: str | None = None

    @property
    def confirmed(self) -> bool:
        return bool(self.confirmed_by)

    @classmethod
    def from_store(cls, record: dict) -> "Grants":
        """Build from Store.grants(mission_id)."""
        return cls(tuple(record.get("paths", ())), tuple(record.get("test_deletions", ())),
                   record.get("confirmed_by"))


@dataclass(frozen=True)
class LaneFacts:
    """What gates and the diff say about a lane. Paths come from the untrusted diff."""
    changed_paths: tuple[str, ...]
    diff_lines: int
    deleted_tests: tuple[str, ...] = ()
    grants: Grants = Grants()
    risk_class: str | None = None
    binary_paths: tuple[str, ...] = ()   # git numstat "-": invisible to diff_lines
    binary_bytes: int = 0


@dataclass(frozen=True)
class ReviewFacts:
    builder_vendor: str
    reviewer_vendors: tuple[str, ...]
    verdict: str  # pass | fail | inconclusive


@dataclass(frozen=True)
class Decision:
    exit_code: int              # 0 ok, 30 policy violation, 70 budget exceeded
    violations: tuple[str, ...]
    autonomy_cap: Level
    auto_merge: bool
    required_approvals: int
    reasons: tuple[str, ...]
    policy_hash: str

    @property
    def ok(self) -> bool:
        return self.exit_code == EXIT_OK


def evaluate(cfg: FleetConfig, lane: LaneFacts, review: ReviewFacts | None = None,
             growth: str = "seed") -> Decision:
    """Pure: same inputs, same Decision. No I/O, no clock, no randomness."""
    violations: list[str] = []
    budget: list[str] = []
    reasons: list[str] = []
    cap = min(cfg.autonomy, V1_MAX_LEVEL)
    reasons.append(f"repo autonomy {cfg.autonomy.name}")

    if growth not in GROWTH_CAP:
        violations.append(f"unknown growth level {growth!r}")
        growth = "seed"
    if GROWTH_CAP[growth] < cap:
        cap = GROWTH_CAP[growth]
        reasons.append(f"growth {growth} caps at {cap.name}")

    if len(cfg.enabled_vendors()) < 2 and cap > Level.L1:
        cap = Level.L1
        reasons.append("single vendor caps at L1")

    paths: list[str] = []
    for raw in lane.changed_paths:
        clean = normalize_path(raw)
        if clean is None:
            violations.append(f"path escapes repo: {raw!r}")
        else:
            paths.append(clean)

    grants = lane.grants if lane.grants.confirmed else Grants()
    if (lane.grants.paths or lane.grants.test_deletions) and not lane.grants.confirmed:
        reasons.append("unconfirmed grants ignored")
    used_grant = False

    two_person = False
    for path in sorted(set(paths)):
        if matches(path, HARD_FLOOR):
            violations.append(f"hard-floor path {path}: never grantable")
            continue
        hit = matches(path, cfg.protected_paths)
        if hit:
            if matches(path, grants.paths):
                used_grant = True
                reasons.append(f"granted by {grants.confirmed_by}: {path}")
            else:
                violations.append(f"protected path {path} ({hit[0]})")
        if matches(path, cfg.l1_cap_paths) and cap > Level.L1:
            cap = Level.L1
            reasons.append(f"{path} caps at L1")
        for rc in cfg.risk_classes:
            if matches(path, rc.paths) and rc.max_autonomy < cap:
                cap = rc.max_autonomy
                reasons.append(f"risk class {rc.name} ({path}) caps at {cap.name}")
        if matches(path, cfg.two_person_paths):
            two_person = True

    if lane.risk_class is not None:
        rc = next((r for r in cfg.risk_classes if r.name == lane.risk_class), None)
        if rc is None:
            violations.append(f"unknown risk class {lane.risk_class!r}")
        elif rc.max_autonomy < cap:
            cap = rc.max_autonomy
            reasons.append(f"mission risk class {rc.name} caps at {cap.name}")

    for t in lane.deleted_tests:
        clean = normalize_path(t)
        if clean is None:
            violations.append(f"deleted path escapes repo: {t!r}")
        elif matches(clean, grants.test_deletions):
            used_grant = True
            reasons.append(f"test deletion granted by {grants.confirmed_by}: {clean}")
        else:
            violations.append(f"test deleted without permission: {clean}")

    if used_grant and cap > Level.L1:
        cap = Level.L1
        reasons.append("a grant was used: caps at L1")
    if lane.binary_paths:
        cap = min(cap, Level.L1)
        reasons.append(f"{len(lane.binary_paths)} binary file(s), {lane.binary_bytes} bytes: invisible to the "
                       "line budget, caps at L1")

    files = len(set(paths))
    if lane.diff_lines > cfg.budgets.diff_lines:
        budget.append(f"diff {lane.diff_lines} lines > budget {cfg.budgets.diff_lines}")
    if files > cfg.budgets.files:
        budget.append(f"{files} files > budget {cfg.budgets.files}")

    if two_person:
        cap = min(cap, Level.L1)
        reasons.append("two-person path: human approvals required")

    auto_merge = False
    if review is not None and not violations and not budget:
        others = {v for v in review.reviewer_vendors if v != review.builder_vendor}
        if review.verdict != "pass":
            reasons.append(f"review {review.verdict}: human decides")
        elif not others:
            reasons.append("no cross-vendor review: human decides")
        elif cap < Level.L2:
            reasons.append(f"cap {cap.name}: human approves")
        else:
            auto_merge = True
            reasons.append(f"auto-merge: {cap.name}, reviewed by {sorted(others)}")

    # Whenever fleet won't merge on its own, at least one human must.
    required_approvals = 2 if two_person else (0 if auto_merge else 1)
    exit_code = EXIT_POLICY if violations else EXIT_BUDGET if budget else EXIT_OK
    return Decision(exit_code, tuple(violations + budget), cap, auto_merge, required_approvals,
                    tuple(reasons), cfg.policy_hash)


DEFAULT_FLEET_TOML = """\
# fleet.toml: the single source of configuration. Changing it changes the policy hash.
[fleet]
version = 1

[repo]
target_ref = "refs/heads/nightly"

[policy]
autonomy = "L1"                       # L0 | L1 | L2 (L3/L4 are v2)
extra_protected_paths = []            # added to the built-in list
extra_l1_cap_paths = []               # added to the built-in L1-cap list (conftest, pyproject, package.json, lockfiles...)
two_person_paths = []

[policy.budgets]
diff_lines = 400
files = 15
build_minutes = 30
gate_minutes = 10
review_minutes = 10

# [policy.risk.crypto]
# max_autonomy = "L1"
# paths = ["crates/mw-crypto/**"]

# Egress hosts: settle each with `python3 -m fleet.egress probe -- <signed-in CLI command>`.
# Measured 2026-12-20, signed out: claude 2.1.353 -> api.anthropic.com;
# codex 0.179.0 -> ab.chatgpt.com, github.com (neither belongs on a lane allowlist);
# gemini 0.74.1 -> nothing before auth. Signed-in hosts are still to be measured (EGRESS.md).
[assets.claude]
vendor = "anthropic"
kind = "cli"
egress_hosts = ["api.anthropic.com"]

[assets.codex]
vendor = "openai"
kind = "cli"
egress_hosts = ["api.openai.com"]   # UNVERIFIED placeholder until a signed-in probe

# [assets.gemini]
# vendor = "google"
# kind = "cli"
# egress_hosts = []                 # measure first
"""
