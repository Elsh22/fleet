"""Run one adapter call: a scrubbed environment, its own process group, a hard timeout."""

from __future__ import annotations

import dataclasses
import os
import shutil
import signal
import subprocess
import time
from typing import Callable, Iterable, Mapping

from fleet.adapters.base import AdapterResult, Request

BASE_ENV = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "SHELL")
PROXY_ENV = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
             "NODE_USE_ENV_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE")
MAX_OUTPUT = 16 * 1024 * 1024
_version_cache: dict[tuple[str, float], str] = {}


def build_env(adapter, source: Mapping[str, str], passthrough: Iterable[str] = (), api_key_ok: bool = False) -> dict[str, str]:
    """Only what the CLI needs. Vendor API keys are dropped unless the asset is an API asset."""
    names = set(BASE_ENV) | set(PROXY_ENV) | set(passthrough)
    if not api_key_ok:
        names -= set(adapter.env_denylist)
    env = {k: source[k] for k in sorted(names) if k in source}
    env.update({"TERM": "dumb", "NO_COLOR": "1", "CI": "1"})
    return env


def cli_version(binary: str, env: Mapping[str, str] | None = None) -> str:
    path = shutil.which(binary, path=(env or os.environ).get("PATH")) or binary
    try:
        key = (os.path.realpath(path), os.stat(path).st_mtime)
    except OSError:
        return "unknown"
    if key not in _version_cache:
        try:
            p = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=30,
                               env=dict(env) if env else None, stdin=subprocess.DEVNULL)
            line = (p.stdout.strip() or p.stderr.strip()).splitlines()
            _version_cache[key] = line[0][:120] if line else "unknown"
        except (OSError, subprocess.SubprocessError):
            _version_cache[key] = "unknown"
    return _version_cache[key]


def _stop(proc: subprocess.Popen, grace: float) -> None:
    """SIGINT first (Claude Code ends the turn cleanly on it), then TERM, then KILL, to the whole group."""
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        try:
            proc.wait(timeout=grace)
            return
        except subprocess.TimeoutExpired:
            continue


def run(adapter, req: Request, *, binary: str | None = None, source_env: Mapping[str, str] | None = None,
        passthrough: Iterable[str] = (), api_key_ok: bool = False, grace_s: float = 5.0,
        wrap: Callable[[list[str]], list[str]] | None = None, version: str | None = None,
        on_timeout: Callable[[], None] | None = None, tier: str | None = None) -> AdapterResult:
    """`wrap` turns the CLI argv into a sandboxed one (docker run ... <argv>); `on_timeout`
    stops what killing the local process group can't reach (the container)."""
    env = build_env(adapter, source_env if source_env is not None else os.environ, passthrough, api_key_ok)
    argv = adapter.argv(req)
    if binary:
        argv = [binary] + argv[1:]
    if version is None:
        version = cli_version(argv[0], env)
    if wrap is not None:
        argv = wrap(argv)
    stdin_data = req.prompt if adapter.prompt_via_stdin else ""
    t0 = time.monotonic()
    timed_out = False
    cwd = req.workdir if wrap is None else None  # inside a container, workdir is a container path
    try:
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, errors="replace", start_new_session=True)
    except OSError as exc:
        return _tag(adapter.parse("", f"spawn failed: {exc}", None, 0, False, version, req.model), tier)
    try:
        out, err = proc.communicate(stdin_data, timeout=req.timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        if on_timeout is not None:
            try:
                on_timeout()
            except Exception:  # noqa: BLE001 - still stop the local group
                pass
        _stop(proc, grace_s)
        out, err = proc.communicate()
    finally:
        if proc.poll() is None:
            _stop(proc, grace_s)
    duration = int((time.monotonic() - t0) * 1000)
    return _tag(adapter.parse(out[:MAX_OUTPUT], err[:MAX_OUTPUT], proc.returncode, duration, timed_out, version,
                              req.model), tier)


def _tag(result: AdapterResult, tier: str | None) -> AdapterResult:
    """Stamp the model tier fleet asked for (scout | build | strong) on the result."""
    return dataclasses.replace(result, tier=tier) if tier is not None else result
