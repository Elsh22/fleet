"""Lane bundles: how work leaves a lane (SPEC 5.1, step 5).

Inside the container, LANE_EXPORT_SCRIPT commits the lane's work and writes one git bundle.
On the host, `import_lane_bundle` treats that bundle as untrusted data:
- it parses the bundle header itself (exactly one ref, refs/heads/fleet-lane; the only
  prerequisite is the base commit);
- it fetches into a fresh, host-created quarantine bare repo that borrows the main repo's
  objects through alternates, with hooks off, system/global git config ignored, and fsck on;
- it checks that head descends from base, then lists changes with modes, rejecting
  submodules (gitlinks), symlinks that escape the repo, and oversized blobs.

The host never runs git inside a lane clone: these functions take a bundle *file*, never a
lane directory, and a test asserts no git call ever names the lane path.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from fleet.policy import normalize_path
from fleet.secrets_scan import SecretScanner

LANE_REF = "refs/heads/fleet-lane"
MAX_BUNDLE_BYTES = 200 * 1024 * 1024
MAX_BLOB_BYTES = 5 * 1024 * 1024
TEST_PATH = re.compile(r"(^|/)(tests?/|test_[^/]*\.py$|[^/]*_test\.(py|go|rs|ts|js)$|[^/]*\.(spec|test)\.(ts|js)$)")

# Runs inside the lane container (sh, git). WORK, OUT, BASE, LANE_ID come from the environment.
LANE_PREPARE_SCRIPT = r"""set -eu
G="git -c core.hooksPath=/dev/null -c core.fsmonitor=false"
$G init -q "$WORK"
cd "$WORK"
$G fetch -q --no-tags "$IN/base.bundle" refs/fleet/base-export:refs/heads/fleet-base
$G checkout -q -B fleet-lane "$BASE"
"""
LANE_EXPORT_SCRIPT = r"""set -eu
cd "$WORK"
G="git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c user.name=fleet -c user.email=fleet@localhost"
$G add -A
$G commit -q --no-verify --allow-empty -m "fleet lane $LANE_ID"
$G update-ref refs/heads/fleet-lane HEAD
$G bundle create "$OUT/lane.bundle" refs/heads/fleet-lane "^$BASE"
"""


class BundleRejected(Exception):
    """The lane's bundle is malformed or tries something a lane may not do."""


@dataclass(frozen=True)
class LaneChanges:
    lane_id: str
    base: str
    head: str
    changed_paths: tuple[str, ...]
    deleted_paths: tuple[str, ...]
    deleted_tests: tuple[str, ...]
    diff_lines: int
    violations: tuple[str, ...] = ()
    notes: tuple[str, ...] = field(default=())
    binary_paths: tuple[str, ...] = ()
    binary_bytes: int = 0
    secret_hits: tuple[str, ...] = ()            # "label in where"; never the value
    files: dict[str, bytes] = field(default_factory=dict)  # requested paths at head (manifests, lockfiles)


def host_git_env() -> dict[str, str]:
    """Git on the host ignores the user's and system's config and never prompts."""
    keep = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
    keep.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
                 "GIT_OPTIONAL_LOCKS": "0"})
    return keep


def _git(git_dir: Path, *args: str, check: bool = True, input_bytes: bytes | None = None) -> bytes:
    cmd = ["git", f"--git-dir={git_dir}", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
           "-c", "protocol.allow=never", "-c", "protocol.file.allow=always", *args]
    p = subprocess.run(cmd, capture_output=True, env=host_git_env(), input=input_bytes, timeout=120)
    if check and p.returncode != 0:
        raise BundleRejected(f"git {args[0]} failed: {p.stderr.decode(errors='replace').strip()[:300]}")
    return p.stdout


def make_base_bundle(main_repo: Path, base: str, out: Path) -> Path:
    """Host side, trusted repo: a bundle of `base` for the lane to clone from."""
    out.parent.mkdir(parents=True, exist_ok=True)
    git_dir = _main_git_dir(main_repo)
    _git(git_dir, "update-ref", "refs/fleet/base-export", base)
    _git(git_dir, "bundle", "create", str(out), "refs/fleet/base-export")
    return out


def _main_git_dir(main_repo: Path) -> Path:
    d = Path(main_repo) / ".git"
    return d if d.is_dir() else Path(main_repo)


def parse_bundle_header(path: Path) -> tuple[list[str], list[tuple[str, str]]]:
    """Return (prerequisite shas, [(sha, ref)]). v2 and v3 headers; no git involved."""
    if path.stat().st_size > MAX_BUNDLE_BYTES:
        raise BundleRejected("bundle too large")
    with open(path, "rb") as f:
        sig = f.readline()
        if sig not in (b"# v2 git bundle\n", b"# v3 git bundle\n"):
            raise BundleRejected("not a git bundle")
        prereqs, refs = [], []
        for _ in range(10_000):
            line = f.readline()
            if line in (b"\n", b""):
                break
            text = line.decode("ascii", errors="strict").rstrip("\n")
            if text.startswith("@"):  # v3 capability
                if text not in ("@object-format=sha1", "@object-format=sha256"):
                    raise BundleRejected(f"unsupported bundle capability {text}")
                continue
            if text.startswith("-"):
                prereqs.append(text[1:].split(" ", 1)[0])
                continue
            sha, _, ref = text.partition(" ")
            refs.append((sha, ref))
        else:
            raise BundleRejected("bundle header too long")
    hexsha = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
    if not all(hexsha.match(s) for s in prereqs + [s for s, _ in refs]):
        raise BundleRejected("bad object id in bundle header")
    return prereqs, refs


def import_lane_bundle(bundle: Path, main_repo: Path, base: str, lane_id: str,
                       quarantine_root: Path | None = None, keep_quarantine: bool = False,
                       scanner: SecretScanner | None = None, read_paths: tuple[str, ...] = ()) -> LaneChanges:
    """scanner: the lane's known credentials (see sandbox.lane_secrets). Any hit is a violation,
    found here, before a review prompt is ever built from the diff."""
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", lane_id):
        raise BundleRejected("bad lane id")
    prereqs, refs = parse_bundle_header(Path(bundle))
    if [r for _, r in refs] != [LANE_REF]:
        raise BundleRejected(f"bundle must carry exactly {LANE_REF}, got {[r for _, r in refs]}")
    if set(prereqs) - {base}:
        raise BundleRejected("bundle requires commits other than the lane's base")
    main_git = _main_git_dir(main_repo)
    base = _git(main_git, "rev-parse", "--verify", f"{base}^{{commit}}").decode().strip()

    root = Path(quarantine_root or tempfile.mkdtemp(prefix="fleet-quarantine-"))
    q = root / f"{lane_id}.git"
    if q.exists():
        shutil.rmtree(q)
    try:
        subprocess.run(["git", "init", "-q", "--bare", str(q)], check=True, env=host_git_env(), capture_output=True)
        (q / "objects" / "info" / "alternates").write_text(str((main_git / "objects").resolve()) + "\n")
        _git(q, "-c", "transfer.fsckObjects=true", "-c", "fetch.fsckObjects=true",
             "fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", str(Path(bundle).resolve()),
             f"{LANE_REF}:refs/fleet/lanes/{lane_id}")
        head = _git(q, "rev-parse", "--verify", f"refs/fleet/lanes/{lane_id}^{{commit}}").decode().strip()
        anc = subprocess.run(["git", f"--git-dir={q}", "merge-base", "--is-ancestor", base, head],
                             env=host_git_env(), capture_output=True)
        if anc.returncode != 0:
            raise BundleRejected("lane head does not descend from its base")
        return _changes(q, lane_id, base, head, scanner or SecretScanner(), read_paths)
    finally:
        if not keep_quarantine:
            shutil.rmtree(root if quarantine_root is None else q, ignore_errors=True)


def keep_lane(quarantine: Path, main_repo: Path, lane_id: str) -> str:
    """Copy a lane that already passed import into the main repo's own object store, under
    refs/fleet/lanes/<id> (never a branch). Returns the ref."""
    ref = f"refs/fleet/lanes/{lane_id}"
    _git(_main_git_dir(main_repo), "fetch", "-q", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules",
         str(quarantine.resolve()), f"{ref}:{ref}")
    return ref


def checkout_tree(main_repo: Path, commit: str, dest: Path) -> Path:
    """The files of `commit`, without .git. Not `git archive`: a lane's .gitattributes `export-ignore`
    would hide files from the gate. No hooks run and no filter config is loaded."""
    dest.mkdir(parents=True)
    git_dir = _main_git_dir(main_repo)
    env = {**host_git_env(), "GIT_INDEX_FILE": str(dest.parent / f".{dest.name}.index")}
    base = ["git", f"--git-dir={git_dir}", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
            "-c", "core.autocrlf=false", "-c", "core.sparseCheckout=false", f"--work-tree={dest}"]
    for args in (["read-tree", commit], ["checkout-index", "-a", "-f"]):
        p = subprocess.run([*base, *args], capture_output=True, env=env, timeout=300, cwd=dest)
        if p.returncode:
            raise BundleRejected(f"git {args[0]} failed: {p.stderr.decode(errors='replace').strip()[:300]}")
    os.unlink(env["GIT_INDEX_FILE"])
    return dest


def list_files(main_repo: Path, commit: str) -> list[str]:
    out = _git(_main_git_dir(main_repo), "ls-tree", "-r", "-z", "--name-only", commit)
    return [p.decode("utf-8", "replace") for p in out.split(b"\0") if p]


def read_files(main_repo: Path, commit: str, paths: tuple[str, ...]) -> dict[str, bytes]:
    """The regular files among `paths` at `commit`."""
    git_dir = _main_git_dir(main_repo)
    out = {}
    for row in _git(git_dir, "ls-tree", "-z", commit, "--", *paths).split(b"\0"):
        if row.startswith(b"100"):
            meta, path = row.split(b"\t", 1)
            out[path.decode()] = _git(git_dir, "cat-file", "blob", meta.split()[2].decode())
    return out


def _changes(q: Path, lane_id: str, base: str, head: str, scanner: SecretScanner,
             read_paths: tuple[str, ...]) -> LaneChanges:
    raw = _git(q, "diff-tree", "-r", "-z", "--no-renames", "--raw", base, head)
    parts = raw.split(b"\0")
    violations: list[str] = []
    hits: list[str] = []
    changed: list[str] = []
    deleted: list[str] = []
    i = 0
    while i < len(parts) - 1:
        meta = parts[i].decode()
        if not meta.startswith(":"):
            i += 1
            continue
        path_b = parts[i + 1]
        i += 2
        old_mode, new_mode, _old_sha, new_sha, status = meta[1:].split(" ")
        try:
            raw_path = path_b.decode("utf-8")
        except UnicodeDecodeError:
            violations.append(f"non-UTF-8 path {path_b!r}")
            continue
        hits += [f"{h.label} in path name" for h in scanner.scan(path_b, "path")]
        clean = normalize_path(raw_path)
        if clean is None:
            violations.append(f"path escapes repo: {raw_path!r}")
            continue
        changed.append(clean)
        if status == "D":
            deleted.append(clean)
            continue
        if new_mode == "160000":
            violations.append(f"submodule (gitlink) {clean}: lanes can't add or move submodules")
        elif new_mode == "120000":
            target = _git(q, "cat-file", "blob", new_sha).decode("utf-8", "replace")
            joined = PurePosixPath(clean).parent / target
            if any(part.lower() == ".git" for part in PurePosixPath(target).parts):
                violations.append(f"symlink {clean} -> {target!r} points into .git")
            elif target.startswith("/") or normalize_path(str(joined)) is None or not target:
                violations.append(f"symlink {clean} -> {target!r} escapes the repo")
            elif normalize_path(str(joined)).lower().split("/")[0] == ".git":
                violations.append(f"symlink {clean} -> {target!r} points into .git")
        elif new_mode.startswith("100"):
            size = int(_git(q, "cat-file", "-s", new_sha).decode().strip())
            if size > MAX_BLOB_BYTES:
                violations.append(f"{clean} is {size} bytes (max {MAX_BLOB_BYTES})")
            else:
                blob = _git(q, "cat-file", "blob", new_sha)
                hits += [f"{h.label} in {clean}" for h in scanner.scan(blob, clean)]
        if new_mode == "120000":
            hits += [f"{h.label} in symlink {clean}" for h in scanner.scan(target.encode(), clean)]
    # Commit messages and identities ride along in the bundle too.
    log = _git(q, "log", "--format=%an%x00%ae%x00%cn%x00%ce%x00%B%x00", f"{base}..{head}")
    hits += [f"{h.label} in commit metadata" for h in scanner.scan(log, "commits")]

    numstat = _git(q, "diff", "--numstat", "-z", "--no-renames", base, head)
    lines = 0
    binaries: list[str] = []
    for row in numstat.split(b"\0"):
        if not row.strip():
            continue
        a, d, path = row.decode(errors="replace").split("\t", 2)
        if a == "-" and d == "-":
            binaries.append(path)
        lines += (int(a) if a.isdigit() else 0) + (int(d) if d.isdigit() else 0)
    binary_bytes = 0
    for bp in binaries:
        sz = _git(q, "cat-file", "-s", f"{head}:{bp}", check=False).decode().strip()
        binary_bytes += int(sz) if sz.isdigit() else 0
    files = {}
    for rp in read_paths:
        blob = subprocess.run(["git", f"--git-dir={q}", "cat-file", "blob", f"{head}:{rp}"], capture_output=True,
                              env=host_git_env())
        if blob.returncode == 0 and len(blob.stdout) <= MAX_BLOB_BYTES:
            files[rp] = blob.stdout
    for h in dict.fromkeys(hits):
        violations.append(f"secret leaked: {h}")
    tests = tuple(p for p in deleted if TEST_PATH.search(p))
    return LaneChanges(lane_id, base, head, tuple(sorted(set(changed))), tuple(sorted(deleted)), tests, lines,
                       tuple(violations), binary_paths=tuple(sorted(binaries)), binary_bytes=binary_bytes,
                       secret_hits=tuple(dict.fromkeys(hits)), files=files)
