"""Dependency install for gates (step 6, item 1).

Test gates run offline (`--network none`, read-only root), so dependencies come from a
separate install step whose output is cached per lockfile and mounted read-only:

    lockfile at lane head ──> install container ──> sealed cache/<key> ──(ro mount)──> offline gate

Install container rules:
- Only the manifest(s) and lockfile are copied in, never the rest of the repo, so there is no
  repo code (setup.py, scripts/, conftest) for an installer to run.
- Lockfile-exact installs only (npm ci, --frozen-lockfile, --require-hashes, uv --frozen).
- Install scripts off and binaries only (npm --ignore-scripts, pip --only-binary=:all:,
  uv --no-build). A package that needs a build fails with NeedsBuild, and the mission goes
  to a human. `allow_builds` (fleet.toml) lifts that per repo; the cache records it.
- No credentials or home files are mounted. Egress goes through the same sidecar as lanes,
  limited to the ecosystem's registry hosts. DNS upstream is unroutable.
- Cache key = sha256(ecosystem, every input file's bytes, image, allow_builds). Entries are
  built in a temp dir, sealed with a tree hash, made read-only, and renamed into place
  atomically. A lockfile change means a new key; nothing is ever updated in place.

Lockfiles are on the L1-cap list, so any dependency change already gets a human look.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from fleet.sandbox import LANE_GID, LANE_UID, PROXY_PORT, UNROUTABLE_DNS, Limits, _hardening, identity_args, open_to_container

NPM_HOSTS = ("registry.npmjs.org",)
PYPI_HOSTS = ("pypi.org", "files.pythonhosted.org")


class NeedsHuman(Exception):
    """The repo's dependency setup can't be installed under fleet's rules without a decision."""


class NeedsBuild(NeedsHuman):
    """A dependency has no prebuilt binary/wheel and would run build code."""


@dataclass(frozen=True)
class DepsPlan:
    ecosystem: str                     # npm | pnpm | yarn-berry | yarn-classic | pip | uv
    inputs: tuple[str, ...]            # repo-root files copied into the install dir
    command: tuple[str, ...]
    egress_hosts: tuple[str, ...]
    env: tuple[tuple[str, str], ...]   # install-container env
    gate_mounts: tuple[tuple[str, str], ...]  # (cache subpath, container path), mounted read-only
    gate_env: tuple[tuple[str, str], ...]
    allow_builds: bool = False
    notes: tuple[str, ...] = ()


def _requirements(files: Mapping[str, bytes]) -> list[str]:
    return sorted(p for p in files if re.fullmatch(r"requirements[\w.-]*\.(?:txt|lock)", p))


def detect(files: Mapping[str, bytes], *, allow_builds: bool = False, allow_unhashed: bool = False) -> list[DepsPlan]:
    """`files` = repo-root files at lane head (bundles.import_lane_bundle(read_paths=CANDIDATES))."""
    plans: list[DepsPlan] = []
    node_gate = ((("node_modules", "/work/node_modules"),), (("NODE_ENV", "test"),))
    if "package-lock.json" in files or "npm-shrinkwrap.json" in files:
        lock = "package-lock.json" if "package-lock.json" in files else "npm-shrinkwrap.json"
        cmd = ["npm", "ci", "--no-audit", "--no-fund"] + ([] if allow_builds else ["--ignore-scripts"])
        plans.append(DepsPlan("npm", ("package.json", lock), tuple(cmd), NPM_HOSTS,
                              (("NPM_CONFIG_CACHE", "/tmp/npm-cache"), ("NPM_CONFIG_UPDATE_NOTIFIER", "false")),
                              *node_gate, allow_builds))
    elif "pnpm-lock.yaml" in files:
        cmd = ["pnpm", "install", "--frozen-lockfile", "--config.node-linker=hoisted"] + ([] if allow_builds else ["--ignore-scripts"])
        plans.append(DepsPlan("pnpm", ("package.json", "pnpm-lock.yaml"), tuple(cmd), NPM_HOSTS,
                              (("PNPM_HOME", "/tmp/pnpm"), ("npm_config_store_dir", "/tmp/pnpm-store")),
                              *node_gate, allow_builds))
    elif "yarn.lock" in files:
        berry = b"__metadata:" in files["yarn.lock"]
        if berry:
            cmd = ["yarn", "install", "--immutable"] + ([] if allow_builds else ["--mode=skip-build"])
            env = (("YARN_NODE_LINKER", "node-modules"), ("YARN_ENABLE_GLOBAL_CACHE", "false"),
                   ("YARN_CACHE_FOLDER", "/tmp/yarn-cache"))
            inputs = tuple(p for p in ("package.json", "yarn.lock", ".yarnrc.yml") if p in files)
        else:
            cmd = ["yarn", "install", "--frozen-lockfile", "--non-interactive"] + ([] if allow_builds else ["--ignore-scripts"])
            env = (("YARN_CACHE_FOLDER", "/tmp/yarn-cache"),)
            inputs = ("package.json", "yarn.lock")
        plans.append(DepsPlan("yarn-berry" if berry else "yarn-classic", inputs, tuple(cmd),
                              NPM_HOSTS + ("registry.yarnpkg.com",), env, *node_gate, allow_builds))

    if "uv.lock" in files:
        if "pyproject.toml" not in files:
            raise NeedsHuman("uv.lock without pyproject.toml")
        cmd = ["uv", "sync", "--frozen", "--no-install-project", "--all-groups", "--python-preference", "only-system"]
        if not allow_builds:
            cmd.append("--no-build")
        plans.append(DepsPlan("uv", ("pyproject.toml", "uv.lock"), tuple(cmd), PYPI_HOSTS,
                              (("UV_PROJECT_ENVIRONMENT", "/deps/venv"), ("UV_CACHE_DIR", "/tmp/uv-cache"),
                               ("UV_NO_PROGRESS", "1")),
                              (("venv", "/deps/venv"),),
                              (("VIRTUAL_ENV", "/deps/venv"), ("PATH", "/deps/venv/bin:/usr/local/bin:/usr/bin:/bin")),
                              allow_builds))
    elif "poetry.lock" in files:
        raise NeedsHuman("poetry.lock: export to hashed requirements (poetry export --with dev) or switch to uv; "
                         "poetry install would build the project itself")
    elif _requirements(files):
        reqs = _requirements(files)
        unhashed = [r for r in reqs if not _all_hashed(files[r])]
        if unhashed and not allow_unhashed:
            raise NeedsHuman(f"requirements without --hash pins: {unhashed} (pip-compile --generate-hashes)")
        cmd = ["python3", "-m", "pip", "install", "--no-input", "--disable-pip-version-check",
               "--target", "/deps/site-packages"]
        if not unhashed:
            # Hashed requirements (pip-compile --generate-hashes) pin every transitive dep, so
            # --no-deps is safe and stops pip resolving anything the lock didn't name.
            cmd += ["--require-hashes", "--no-deps"]
        # Unhashed requirements usually don't pin transitive deps, so pip must resolve them.
        if not allow_builds:
            cmd += ["--only-binary=:all:"]
        for r in reqs:
            cmd += ["-r", r]
        plans.append(DepsPlan("pip", tuple(reqs), tuple(cmd), PYPI_HOSTS,
                              (("PIP_CACHE_DIR", "/tmp/pip-cache"), ("PIP_NO_INPUT", "1")),
                              (("site-packages", "/deps/site-packages"),),
                              (("PYTHONPATH", "/deps/site-packages"),),
                              allow_builds, ("unhashed requirements allowed by config",) if unhashed else ()))
    return plans


def _all_hashed(req: bytes) -> bool:
    text = req.decode("utf-8", "replace").replace("\\\n", " ")
    lines = [l.split("#", 1)[0].strip() for l in text.splitlines()]
    reqs = [l for l in lines if l and not l.startswith("-")]
    return bool(reqs) and all("--hash=" in l for l in reqs)


CANDIDATES = ("package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", ".yarnrc.yml",
              "pyproject.toml", "uv.lock", "poetry.lock", "requirements.txt", "requirements-dev.txt",
              "requirements-test.txt", "requirements.lock", "requirements-dev.lock")


def cache_key(plan: DepsPlan, files: Mapping[str, bytes], image: str) -> str:
    h = hashlib.sha256()
    h.update(json.dumps({"eco": plan.ecosystem, "cmd": plan.command, "image": image,
                         "allow_builds": plan.allow_builds}, sort_keys=True).encode())
    for name in sorted(plan.inputs):
        data = files.get(name, b"")
        h.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
    return h.hexdigest()[:32]


@dataclass
class DepsCache:
    root: Path
    lock_timeout_s: float = 1800.0
    _held: dict = field(default_factory=dict)

    def entry(self, key: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", key):
            raise ValueError("bad cache key")
        return self.root / key

    def ready(self, key: str) -> bool:
        return (self.entry(key) / ".fleet-complete").is_file()

    def staging(self, key: str) -> Path:
        d = self.root / f".{key}.partial-{os.getpid()}-{int(time.time() * 1000)}"
        d.mkdir(parents=True)
        return d

    def acquire(self, key: str) -> bool:
        """One installer per key. Returns False if another holds it (caller waits for ready())."""
        self.root.mkdir(parents=True, exist_ok=True)
        lock = self.root / f".{key}.lock"
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            if time.time() - lock.stat().st_mtime > self.lock_timeout_s:
                lock.unlink(missing_ok=True)  # stale lock from a crashed installer
                return self.acquire(key)
            return False
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        self._held[key] = lock
        return True

    def release(self, key: str) -> None:
        lock = self._held.pop(key, None)
        if lock:
            lock.unlink(missing_ok=True)

    def seal(self, key: str, staging: Path, plan: DepsPlan, image: str, lock_sha: str) -> Path:
        """Hash the tree, write the manifest, make it read-only, rename into place atomically."""
        skipped = [] if plan.allow_builds else packages_with_install_scripts(staging)
        manifest = {"key": key, "ecosystem": plan.ecosystem, "image": image, "lock_sha256": lock_sha,
                    "allow_builds": plan.allow_builds, "tree_sha256": tree_hash(staging),
                    "skipped_install_scripts": skipped,
                    "sealed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        (staging / ".fleet-complete").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        make_read_only(staging)
        final = self.entry(key)
        if final.exists():  # someone else sealed first; keep theirs
            make_writable(staging)
            shutil.rmtree(staging, ignore_errors=True)
            return final
        os.rename(staging, final)
        return final

    def manifest(self, key: str) -> dict:
        return json.loads((self.entry(key) / ".fleet-complete").read_text())

    def skipped_install_scripts(self, key: str) -> list[str]:
        """Packages whose install scripts were skipped (--ignore-scripts). They may be broken."""
        return list(self.manifest(key).get("skipped_install_scripts", []))

    def verify(self, key: str) -> bool:
        d = self.entry(key)
        try:
            m = json.loads((d / ".fleet-complete").read_text())
        except (OSError, ValueError):
            return False
        return m.get("tree_sha256") == tree_hash(d)


def tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames + [d for d in dirnames if (Path(dirpath) / d).is_symlink()]):
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if rel == ".fleet-complete":
                continue
            st = p.lstat()
            if stat.S_ISLNK(st.st_mode):
                h.update(b"L" + rel.encode() + b"\0" + os.readlink(p).encode() + b"\0")
            elif stat.S_ISREG(st.st_mode):
                fh = hashlib.sha256()
                with open(p, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        fh.update(chunk)
                h.update(b"F" + rel.encode() + b"\0" + oct(st.st_mode & 0o111).encode() + fh.digest())
    return h.hexdigest()


def make_read_only(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        for n in filenames:
            p = Path(dirpath) / n
            if not p.is_symlink():
                os.chmod(p, p.stat().st_mode & ~0o222)
        os.chmod(dirpath, Path(dirpath).stat().st_mode & ~0o222)


def make_writable(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        os.chmod(dirpath, Path(dirpath).stat().st_mode | 0o200)
        for n in filenames:
            p = Path(dirpath) / n
            if not p.is_symlink():
                os.chmod(p, p.stat().st_mode | 0o200)


def prepare_install_dir(plan: DepsPlan, files: Mapping[str, bytes], staging: Path) -> None:
    """Only the plan's inputs, written from the bytes fleet read out of the bundle. Nothing else
    from the repo exists in the install container."""
    for name in plan.inputs:
        if "/" in name or name.startswith("."):
            if name != ".yarnrc.yml":
                raise NeedsHuman(f"unexpected install input {name}")
        (staging / name).write_bytes(files.get(name, b""))
    open_to_container(staging)


@dataclass(frozen=True)
class DepsNet:
    """Duck-types the bits of LaneSpec that sandbox.proxy_argv needs."""
    key: str
    egress_hosts: tuple[str, ...]
    proxy_image: str = "python:3.12-slim"

    @property
    def network(self) -> str:
        return f"fleet-deps-{self.key[:12]}"

    @property
    def proxy_name(self) -> str:
        return f"fleet-deps-egress-{self.key[:12]}"

    @property
    def proxy_url(self) -> str:
        return f"http://{self.proxy_name}:{PROXY_PORT}"


def install_argv(plan: DepsPlan, net: DepsNet, image: str, staging: Path,
                 limits: Limits = Limits(cpus="2", memory="4g", pids=1024, tmp_size="4g")) -> list[str]:
    argv = ["docker", "run", "--rm", "--name", f"fleet-deps-{net.key[:12]}", "--label", "fleet=1",
            "--network", net.network, "--dns", UNROUTABLE_DNS, "--dns-search", ".",
            *_hardening(limits), *identity_args(),
            "--tmpfs", f"/home/fleet:rw,nosuid,nodev,size=64m,uid={LANE_UID},gid={LANE_GID}",
            "-e", "HOME=/home/fleet", "-e", "CI=1",
            "-e", f"HTTPS_PROXY={net.proxy_url}", "-e", f"https_proxy={net.proxy_url}",
            "-e", f"HTTP_PROXY={net.proxy_url}", "-e", f"http_proxy={net.proxy_url}", "-e", "NODE_USE_ENV_PROXY=1",
            # Mounted at /deps, the same path gates use, so venv shebangs and paths stay valid.
            "-v", f"{staging}:/deps:rw", "-w", "/deps"]
    for k, v in plan.env:
        argv += ["-e", f"{k}={v}"]
    return argv + [image, *plan.command]


def gate_mount_args(plan: DepsPlan, entry: Path) -> list[str]:
    out = []
    for sub, target in plan.gate_mounts:
        out += ["-v", f"{entry / sub}:{target}:ro"]
    for k, v in plan.gate_env:
        out += ["-e", f"{k}={v}"]
    return out


BUILD_FAILURE = re.compile(r"(no matching distribution found|Could not find a version that satisfies|"
                           r"only-binary|--no-build|Distribution .* can't be installed without building|"
                           r"needs to be built|node-gyp)", re.I)


def classify_install_failure(stderr: str) -> NeedsHuman:
    if BUILD_FAILURE.search(stderr):
        return NeedsBuild("a dependency has no prebuilt package and would run build code; "
                          "set [gates.deps] allow_builds = true for this repo to permit it")
    return NeedsHuman("dependency install failed: " + (stderr.strip().splitlines() or ["(no output)"])[-1][:300])


# ---------- skipped install scripts ----------

INSTALL_SCRIPT_KEYS = ("preinstall", "install", "postinstall")
MAX_PACKAGE_JSON_BYTES = 1_000_000


def packages_with_install_scripts(root: Path) -> list[str]:
    """Installed npm packages that declare an install script (or a binding.gyp, which npm builds
    with node-gyp). With --ignore-scripts these never ran, so packages like esbuild, sharp,
    prisma or puppeteer may be missing their binary. Returns sorted "name@version"."""
    found: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
        if "package.json" not in filenames:
            continue
        here = Path(dirpath)
        parent = here.parent
        in_node_modules = parent.name == "node_modules" or (
            parent.name.startswith("@") and parent.parent.name == "node_modules")
        if not in_node_modules:
            continue
        pj = here / "package.json"
        try:
            if pj.is_symlink() or pj.stat().st_size > MAX_PACKAGE_JSON_BYTES:
                continue
            meta = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(meta, dict):
            continue
        scripts = meta.get("scripts") if isinstance(meta.get("scripts"), dict) else {}
        has_script = any(k in scripts for k in INSTALL_SCRIPT_KEYS)
        if has_script or "binding.gyp" in filenames:
            found.add(f"{meta.get('name') or here.name}@{meta.get('version') or '?'}")
    return sorted(found)


# ---------- readable dependency diff (for the human who approves an L1 lockfile change) ----------

@dataclass(frozen=True)
class DepChange:
    name: str
    old: str | None          # None: added
    new: str | None          # None: removed
    flags: tuple[str, ...] = ()   # e.g. "install script", "builds from source"

    def line(self) -> str:
        if self.old is None:
            head = f"+ {self.name} {self.new}"
        elif self.new is None:
            head = f"- {self.name} {self.old}"
        else:
            head = f"~ {self.name} {self.old} -> {self.new}"
        return head + (f"  [{', '.join(self.flags)}]" if self.flags else "")


@dataclass(frozen=True)
class DependencyDiff:
    changes: tuple[DepChange, ...]
    notes: tuple[str, ...] = ()

    @property
    def flagged(self) -> tuple[DepChange, ...]:
        return tuple(c for c in self.changes if c.flags and c.new is not None)

    def render(self) -> str:
        if not self.changes and not self.notes:
            return "No dependency changes."
        added = sum(1 for c in self.changes if c.old is None)
        removed = sum(1 for c in self.changes if c.new is None)
        changed = len(self.changes) - added - removed
        lines = [f"Dependencies: {added} added, {changed} changed, {removed} removed"
                 + (f"; {len(self.flagged)} flagged" if self.flagged else "")]
        lines += [c.line() for c in self.changes]
        lines += [f"note: {n}" for n in self.notes]
        return "\n".join(lines)


def _npm_lock_packages(data: bytes) -> dict[str, tuple[str, tuple[str, ...]]]:
    """name -> (version, flags) from package-lock.json / npm-shrinkwrap.json (v1, v2, v3).
    Nested copies are keyed by their install path so duplicates at different versions show up."""
    try:
        lock = json.loads(data.decode("utf-8", "replace"))
    except ValueError:
        return {}
    out: dict[str, tuple[str, tuple[str, ...]]] = {}
    pkgs = lock.get("packages") if isinstance(lock, dict) else None
    if isinstance(pkgs, dict):
        for path, meta in pkgs.items():
            if not path or not isinstance(meta, dict) or "node_modules/" not in path:
                continue  # "" is the root project
            name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
            key = name if path.count("node_modules/") == 1 else f"{name} (in {path.rsplit('/node_modules/', 1)[0]})"
            flags = ("install script",) if meta.get("hasInstallScript") else ()
            out[key] = (str(meta.get("version", "?")), flags)
        return out

    def walk(deps: dict, prefix: str) -> None:  # lockfile v1
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            key = name if not prefix else f"{name} (in {prefix})"
            out[key] = (str(meta.get("version", "?")), ())
            if isinstance(meta.get("dependencies"), dict):
                walk(meta["dependencies"], f"{prefix}/{name}" if prefix else name)
    if isinstance(lock, dict) and isinstance(lock.get("dependencies"), dict):
        walk(lock["dependencies"], "")
    return out


def _uv_lock_packages(data: bytes) -> dict[str, tuple[str, tuple[str, ...]]]:
    import tomllib
    try:
        lock = tomllib.loads(data.decode("utf-8", "replace"))
    except tomllib.TOMLDecodeError:
        return {}
    out: dict[str, tuple[str, tuple[str, ...]]] = {}
    for pkg in lock.get("package", []) or []:
        if not isinstance(pkg, dict) or "name" not in pkg:
            continue
        src = pkg.get("source") or {}
        if isinstance(src, dict) and ("editable" in src or "virtual" in src):
            continue  # the project itself
        flags = ("builds from source",) if pkg.get("sdist") and not pkg.get("wheels") else ()
        out[str(pkg["name"])] = (str(pkg.get("version", "?")), flags)
    return out


_REQ_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([^\s;\\#]+)")


def _requirements_packages(data: bytes) -> dict[str, tuple[str, tuple[str, ...]]]:
    out: dict[str, tuple[str, tuple[str, ...]]] = {}
    for line in data.decode("utf-8", "replace").splitlines():
        m = _REQ_RE.match(line)
        if m:
            out[re.sub(r"[-_.]+", "-", m.group(1)).lower()] = (m.group(2), ())
    return out


def dependency_diff(old_files: Mapping[str, bytes], new_files: Mapping[str, bytes]) -> DependencyDiff:
    """Base vs lane head lockfiles -> added/changed/removed packages with versions and risk flags.
    Pure: reads only the bytes it's given."""
    old: dict[str, tuple[str, tuple[str, ...]]] = {}
    new: dict[str, tuple[str, tuple[str, ...]]] = {}
    notes: list[str] = []
    for name in ("package-lock.json", "npm-shrinkwrap.json"):
        if name in old_files or name in new_files:
            old.update(_npm_lock_packages(old_files.get(name, b"{}")))
            new.update(_npm_lock_packages(new_files.get(name, b"{}")))
    if "uv.lock" in old_files or "uv.lock" in new_files:
        old.update(_uv_lock_packages(old_files.get("uv.lock", b"")))
        new.update(_uv_lock_packages(new_files.get("uv.lock", b"")))
    for req in sorted(set(_requirements(old_files)) | set(_requirements(new_files))):
        old.update(_requirements_packages(old_files.get(req, b"")))
        new.update(_requirements_packages(new_files.get(req, b"")))
    for name in ("pnpm-lock.yaml", "yarn.lock", "poetry.lock"):
        if old_files.get(name) != new_files.get(name) and (name in old_files or name in new_files):
            notes.append(f"{name} changed; fleet doesn't parse it yet, so review it by hand")
    changes = []
    for key in sorted(set(old) | set(new)):
        o, n = old.get(key), new.get(key)
        if o is None:
            changes.append(DepChange(key, None, n[0], n[1]))
        elif n is None:
            changes.append(DepChange(key, o[0], None))
        elif o[0] != n[0] or (n[1] and not o[1]):
            changes.append(DepChange(key, o[0], n[0], n[1]))
    return DependencyDiff(tuple(changes), tuple(notes))
