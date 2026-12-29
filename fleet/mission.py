"""mission.toml: one bounded change, what "done" means, and nothing a lane can edit.

    id = "upload-retry"
    title = "Retry a failed upload chunk once"
    goal = "..."                       # what the builder is told
    scope = ["app/upload.py", "tests/**"]   # the only paths the lane may change
    acceptance = ["accept_upload.py"]  # pytest files, relative to this file; fleet runs them itself
    asset = "claude"                   # optional: [assets.<name>], default the first enabled CLI asset

Acceptance files stay on the host. They're mounted read-only outside /work at gate time, so a lane
can't edit, delete or deselect them. The tests they must report are read from their source here,
before any lane runs, so a test that goes missing counts as failed.

No model is ever called from here, and nothing here imports fleet.adapters.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,28}[a-z0-9])?$")   # a branch name, a docker name and a lane id
_KEYS = {"id", "title", "goal", "scope", "acceptance", "asset"}


class MissionError(ValueError):
    pass


@dataclass(frozen=True)
class Mission:
    id: str
    title: str
    goal: str
    scope: tuple[str, ...]
    acceptance: tuple[tuple[str, bytes], ...]    # (file name, source)
    expected: tuple[str, ...]                    # test ids those files must report
    asset: str | None = None

    @property
    def digest(self) -> str:
        """Identifies the whole mission, acceptance tests included."""
        blob = json.dumps([self.id, self.title, self.goal, self.scope, self.asset,
                           [[n, hashlib.sha256(b).hexdigest()] for n, b in self.acceptance]]).encode()
        return hashlib.sha256(blob).hexdigest()


def expected_tests(name: str, source: bytes) -> list[str]:
    """Test ids pytest will report for this file, read without running it. Parametrized tests are
    listed once, without their [params]."""
    out = []

    def functions(body, prefix):
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test"):
                out.append(f"{prefix}::{n.name}")
    tree = ast.parse(source, name)
    functions(tree.body, name)
    for n in tree.body:
        if isinstance(n, ast.ClassDef) and n.name.startswith("Test"):
            functions(n.body, f"{name}::{n.name}")
    return out


def load_mission(path: str | Path) -> Mission:
    path = Path(path)
    try:
        d = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise MissionError(f"{path}: {exc}") from exc
    bad = [f"unknown key {k!r}" for k in sorted(set(d) - _KEYS)]
    if not isinstance(d.get("id"), str) or not _ID_RE.match(d["id"]):
        bad.append("id must be 1-30 lowercase letters, digits or -")
    for k in ("title", "goal"):
        if not isinstance(d.get(k), str) or not d[k].strip():
            bad.append(f"{k} is required")
    if isinstance(d.get("title"), str) and ("\n" in d["title"].strip() or len(d["title"]) > 200):
        bad.append("title must be one line, 200 characters at most")
    if not isinstance(d.get("asset", ""), str):
        bad.append("asset must be a name from fleet.toml")
    for k in ("scope", "acceptance"):
        v = d.get(k)
        if not isinstance(v, list) or not v or not all(isinstance(x, str) and x for x in v):
            bad.append(f"{k} must be a non-empty list of strings")
            d[k] = []
    for s in d["scope"]:
        if s.startswith("/") or ".." in PurePosixPath(s).parts:
            bad.append(f"scope {s!r} must be repo-relative")
    files, expected = [], []
    for rel in d["acceptance"]:
        p = path.parent / rel
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\.py", p.name) or p.name in {n for n, _ in files}:
            bad.append(f"acceptance {rel!r} needs its own plain .py file name")
            continue
        try:
            src = p.read_bytes()
            ids = expected_tests(p.name, src)
        except (OSError, SyntaxError, ValueError) as exc:
            bad.append(f"acceptance {rel}: {exc}")
            continue
        if not ids:
            bad.append(f"acceptance {rel} has no test functions")
        files.append((p.name, src))
        expected += ids
    if bad:
        raise MissionError(f"{path}:\n  - " + "\n  - ".join(bad))
    return Mission(d["id"], d["title"].strip(), d["goal"].strip(), tuple(d["scope"]), tuple(files),
                   tuple(expected), d.get("asset"))
