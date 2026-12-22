"""Context pack (SPEC 5.3): what the builder needs to know about the repo, built with plain code.

Most agent tokens go to rediscovering a repo (listing, grepping, opening files). The pack does
that work deterministically before any model runs, and goes into the scout and builder prompts:
- the files inside the mission's scope paths;
- verified truths about them (exports, depends_on, covers);
- ripgrep hits for identifiers the mission names.

It reads the trusted main checkout at the lane's base commit, never a lane clone, and it makes
zero model calls: this module never imports fleet.adapters (a test checks).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from fleet.analysis import SKIP_DIRS
from fleet.policy import matches, normalize_path

MAX_FILES = 300
MAX_IDENTIFIERS = 20
MAX_HITS = 120
MAX_HITS_PER_ID = 8
MAX_FILE_BYTES = 1_000_000
RG_CHUNK = 200

_STOP = {"the", "and", "for", "with", "that", "this", "from", "into", "when", "add", "fix", "make", "use",
         "test", "tests", "should", "must", "new", "file", "files", "code", "function", "class", "true",
         "false", "none", "null", "return", "returns", "error", "errors", "value", "values", "data"}
_BACKTICK = re.compile(r"`([^`\n]{2,80})`")
_SNAKE = re.compile(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b")
_CAMEL = re.compile(r"\b[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]*)+\b|\b[a-z]+(?:[A-Z][a-z0-9]*)+\b")
_DOTTED = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\b")
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{2,79}$")


def mission_identifiers(text: str) -> list[str]:
    """Identifiers a mission names: `backticked`, snake_case, CamelCase, dotted.names (last part).
    File-looking tokens are left to scope paths."""
    found: list[str] = []

    def add(tok: str) -> None:
        tok = tok.strip().strip("()[]{}.,:;")
        if "." in tok and not tok.endswith((".py", ".ts", ".js", ".rs", ".go", ".md", ".json", ".toml")):
            tok = tok.rsplit(".", 1)[-1]
        if _IDENT.match(tok) and tok.lower() not in _STOP and tok not in found:
            found.append(tok)

    for m in _BACKTICK.finditer(text):
        for part in re.split(r"[\s(),]+", m.group(1)):
            add(part)
    for rx in (_SNAKE, _CAMEL, _DOTTED):
        for m in rx.finditer(text):
            add(m.group(0))
    return found[:MAX_IDENTIFIERS]


def scope_files(root: Path, scope_paths: Iterable[str], limit: int = MAX_FILES) -> tuple[list[str], bool]:
    """Repo files matching the scope paths. Skips vendored/build dirs and symlinks. (files, truncated)"""
    scope = list(scope_paths)
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink())
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_symlink():
                continue
            rel = normalize_path(p.relative_to(root).as_posix())
            if rel and (not scope or matches(rel, scope)):
                out.append(rel)
                if len(out) >= limit:
                    return out, True
    return out, False


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    identifier: str
    text: str


def _rg_hits(root: Path, files: list[str], idents: list[str]) -> list[Hit]:
    hits: list[Hit] = []
    env = {k: os.environ[k] for k in ("PATH", "LANG") if k in os.environ}
    env["RIPGREP_CONFIG_PATH"] = os.devnull  # ignore the user's ripgrep config
    for i in range(0, len(files), RG_CHUNK):
        argv = ["rg", "--json", "--fixed-strings", "--word-regexp", "--no-ignore", "--no-config",
                "--max-filesize", "1M", "--max-count", str(MAX_HITS_PER_ID)]
        for ident in idents:
            argv += ["-e", ident]
        argv += ["--", *files[i:i + RG_CHUNK]]
        try:
            p = subprocess.run(argv, cwd=root, env=env, capture_output=True, text=True, timeout=30,
                               errors="replace", stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            return _py_hits(root, files, idents)
        for line in p.stdout.splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get("type") != "match":
                continue
            d = ev["data"]
            text = d.get("lines", {}).get("text", "")
            path = d.get("path", {}).get("text", "")
            for sm in d.get("submatches", []):
                ident = sm.get("match", {}).get("text", "")
                if ident in idents:
                    hits.append(Hit(path, d.get("line_number", 0), ident, text.strip()[:200]))
                    break
    return hits


def _py_hits(root: Path, files: list[str], idents: list[str]) -> list[Hit]:
    rx = re.compile(r"\b(" + "|".join(map(re.escape, idents)) + r")\b")
    hits: list[Hit] = []
    for f in files:
        p = root / f
        try:
            if p.is_symlink() or p.stat().st_size > MAX_FILE_BYTES:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            m = rx.search(line)
            if m:
                hits.append(Hit(f, n, m.group(1), line.strip()[:200]))
    return hits


def grep_identifiers(root: Path, files: list[str], idents: list[str]) -> list[Hit]:
    if not files or not idents:
        return []
    hits = _rg_hits(root, files, idents) if shutil.which("rg") else _py_hits(root, files, idents)
    per: dict[str, int] = {}
    out = []
    for h in sorted(hits, key=lambda h: (h.identifier, h.path, h.line)):
        if per.get(h.identifier, 0) < MAX_HITS_PER_ID:
            per[h.identifier] = per.get(h.identifier, 0) + 1
            out.append(h)
    return out[:MAX_HITS]


@dataclass(frozen=True)
class ContextPack:
    scope_paths: tuple[str, ...]
    files: tuple[str, ...]
    files_truncated: bool
    identifiers: tuple[str, ...]
    hits: tuple[Hit, ...]
    exports: dict[str, tuple[str, ...]] = field(default_factory=dict)       # path -> symbols
    depends_on: dict[str, tuple[str, ...]] = field(default_factory=dict)    # path -> paths
    covers: dict[str, tuple[str, ...]] = field(default_factory=dict)        # symbol -> tests

    def render(self, max_chars: int = 12_000) -> str:
        lines = ["## Context pack (built by fleet without a model; facts are gate-verified)",
                 f"Scope: {', '.join(self.scope_paths) or '(whole repo)'}",
                 f"Files in scope ({len(self.files)}{'+, truncated' if self.files_truncated else ''}):"]
        lines += [f"- {f}" for f in self.files]
        if self.exports:
            lines.append("Exports:")
            lines += [f"- {p}: {', '.join(s)}" for p, s in sorted(self.exports.items())]
        if self.depends_on:
            lines.append("Imports:")
            lines += [f"- {p} -> {', '.join(d)}" for p, d in sorted(self.depends_on.items())]
        if self.covers:
            lines.append("Tests covering these symbols:")
            lines += [f"- {s}: {', '.join(t)}" for s, t in sorted(self.covers.items())]
        if self.hits:
            lines.append(f"Where the mission's identifiers appear ({', '.join(self.identifiers)}):")
            lines += [f"- {h.path}:{h.line} [{h.identifier}] {h.text}" for h in self.hits]
        text = "\n".join(lines)
        if len(text) > max_chars:
            text = text[: max_chars - 40].rsplit("\n", 1)[0] + "\n- ... (context pack truncated)"
        return text


def build_context_pack(root: str | Path, scope_paths: Iterable[str], mission_text: str,
                       truths=None, repo: str | None = None) -> ContextPack:
    """`truths` is an optional telperion.TruthStore. Only verified facts are used; stale facts
    are left out, since the spec says they're hints at most, never scope."""
    root = Path(root)
    scope = tuple(scope_paths)
    files, truncated = scope_files(root, scope)
    idents = mission_identifiers(mission_text)
    hits = grep_identifiers(root, files, idents)
    exports: dict[str, tuple[str, ...]] = {}
    deps: dict[str, tuple[str, ...]] = {}
    covers: dict[str, tuple[str, ...]] = {}
    if truths is not None:
        from telperion.schema import EntityKind, EntityRef, Predicate
        for f in files:
            ref = EntityRef(EntityKind.PATH, f)
            ex = [x.object.id.split("::", 1)[-1] for x in truths.get(ref, Predicate.EXPORTS, repo=repo)
                  if hasattr(x.object, "id")]
            dp = [x.object.id for x in truths.get(ref, Predicate.DEPENDS_ON, repo=repo) if hasattr(x.object, "id")]
            if ex:
                exports[f] = tuple(sorted(set(ex)))
            if dp:
                deps[f] = tuple(sorted(set(dp)))
        in_scope = set(files)
        cov: dict[str, set[str]] = {}
        for x in truths.by_predicate(Predicate.COVERS, repo=repo):
            sym = getattr(x.object, "id", "")
            if sym.split("::", 1)[0] in in_scope:
                cov.setdefault(sym, set()).add(x.subject.id)
        covers = {k: tuple(sorted(v)) for k, v in cov.items()}
    return ContextPack(scope, tuple(files), truncated, tuple(idents), tuple(hits), exports, deps, covers)
