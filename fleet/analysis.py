"""Deterministic analysis gates (SPEC v0.4.1 build step 3).

They parse; they never execute repo code (sandbox = static). Each returns a GateReport
for the gate runner to seal with its ReportSigner; telperion only accepts sealed reports.

- codeowners: `declared_owner` facts from CODEOWNERS
- python_graph: `depends_on` (path -> path) and `exports` (path -> symbol) via `ast`
"""

from __future__ import annotations

import ast
import os
from pathlib import Path

from telperion import EntityRef, GateReport, Observation
from telperion.schema import EntityKind, GateKind, Predicate, Sandbox

CODEOWNERS_LOCATIONS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")  # GitHub's lookup order
SKIP_DIRS = {".git", ".fleet", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", ".tox", ".mypy_cache"}
MAX_FILE_BYTES = 1_000_000


def _safe_read(root: Path, rel: str) -> str | None:
    """Read a regular file inside root. Symlinks and oversize files are skipped."""
    p = root / rel
    try:
        if p.is_symlink() or not p.is_file():
            return None
        resolved = p.resolve()
        if root.resolve() not in resolved.parents:
            return None
        if p.stat().st_size > MAX_FILE_BYTES:
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def run_codeowners_gate(root: str | Path, *, repo: str, commit: str, ran_at: str) -> GateReport:
    root = Path(root)
    obs: list[Observation] = []
    lines_out: list[str] = []
    found = None
    for loc in CODEOWNERS_LOCATIONS:
        text = _safe_read(root, loc)
        if text is not None:
            found = loc
            break
    if found is None:
        lines_out.append("no CODEOWNERS file")
    else:
        lines_out.append(f"source {found}")
        for n, raw in enumerate(text.splitlines(), start=1):
            line = raw.split(" #", 1)[0].strip() if not raw.lstrip().startswith("#") else ""
            if not line:
                continue
            parts = line.split()
            pattern, owners = parts[0], parts[1:]
            if not owners:
                lines_out.append(f"line {n}: {pattern} has no owners (unowned)")
                continue
            for owner in owners:
                obs.append(Observation(EntityRef(EntityKind.PATH, pattern), Predicate.DECLARED_OWNER, owner, (found,)))
                lines_out.append(f"line {n}: {pattern} -> {owner}")
    return GateReport(gate="analysis.codeowners", gate_kind=GateKind.ANALYSIS,
                      command="fleet.analysis.codeowners v1", output="\n".join(lines_out), exit_code=0,
                      sandbox=Sandbox.STATIC, repo=repo, commit=commit, ran_at=ran_at, observations=tuple(obs))


def _python_files(root: Path) -> list[str]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            if fn.endswith(".py"):
                rel = (Path(dirpath) / fn).relative_to(root).as_posix()
                out.append(rel)
    return sorted(out)


def _module_index(files: list[str]) -> dict[str, str]:
    """Map dotted module names to repo paths, for top-level and src/ layouts."""
    idx: dict[str, str] = {}
    for f in files:
        for prefix in ("", "src/"):
            if prefix and not f.startswith(prefix):
                continue
            mod = f[len(prefix):-3]
            if mod.endswith("/__init__"):
                mod = mod[: -len("/__init__")]
            idx.setdefault(mod.replace("/", "."), f)
    return idx


def _exports(tree: ast.Module) -> list[str]:
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
            if isinstance(node.value, (ast.List, ast.Tuple)) and all(
                    isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.value.elts):
                return sorted({e.value for e in node.value.elts})
    names = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return sorted(n for n in names if not n.startswith("_"))


def run_python_graph_gate(root: str | Path, *, repo: str, commit: str, ran_at: str) -> GateReport:
    root = Path(root)
    files = _python_files(root)
    idx = _module_index(files)
    obs: list[Observation] = []
    out: list[str] = []
    errors = 0
    for f in files:
        text = _safe_read(root, f)
        if text is None:
            out.append(f"skip {f}")
            continue
        try:
            tree = ast.parse(text, filename=f)  # parse only; nothing in the repo is executed
        except SyntaxError as exc:
            errors += 1
            out.append(f"syntax error {f}:{exc.lineno}")
            continue
        pkg = f[:-3].split("/")[:-1]  # package directory of this file
        deps: set[str] = set()
        for node in ast.walk(tree):
            targets: list[str] = []
            if isinstance(node, ast.Import):
                targets = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    up = node.level - 1
                    base = pkg[: len(pkg) - up] if up <= len(pkg) else []
                    if base and base[0] == "src":
                        base = base[1:]
                    mod = ".".join(x for x in (".".join(base), node.module or "") if x)
                else:
                    mod = node.module or ""
                # `from pkg import util` depends on pkg/util.py when it's a submodule, else on pkg itself.
                for a in node.names:
                    sub = f"{mod}.{a.name}" if mod else a.name
                    targets.append(sub if sub in idx else mod)
            for t in targets:
                if not t:
                    continue
                parts = t.split(".")
                for i in range(len(parts), 0, -1):
                    hit = idx.get(".".join(parts[:i]))
                    if hit:
                        if hit != f:
                            deps.add(hit)
                        break
        for d in sorted(deps):
            obs.append(Observation(EntityRef(EntityKind.PATH, f), Predicate.DEPENDS_ON,
                                   EntityRef(EntityKind.PATH, d), (f,)))
            out.append(f"{f} -> {d}")
        for name in _exports(tree):
            obs.append(Observation(EntityRef(EntityKind.PATH, f), Predicate.EXPORTS,
                                   EntityRef(EntityKind.SYMBOL, f"{f}::{name}"), (f,)))
            out.append(f"{f} exports {name}")
    return GateReport(gate="analysis.python_graph", gate_kind=GateKind.ANALYSIS,
                      command="fleet.analysis.python_graph v1 (ast)", output="\n".join(out),
                      exit_code=1 if errors else 0, sandbox=Sandbox.STATIC, repo=repo, commit=commit,
                      ran_at=ran_at, observations=tuple(obs))
