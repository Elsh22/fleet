"""Baseline cache (gates step 6b, item 2; SPEC 4 "Gate pass", 5.1 "gates (whose fault)").

A lane's repo tests are judged against the target, not in isolation: a failure that is also red
on the target is pre-existing, and the lane must collect at least as many tests as the target
minus the deletions policy allowed. The baseline is the pinned gate run on the target commit with
the same image, the same deps cache and the same pinned runner config, so the only difference
between baseline and lane is the lane's change.

Baselines are cached per key (repo, target commit, image, deps cache key, runner config hash,
gate). Entries are HMAC-sealed with fleet's evidence key, written atomically and read-only
(first writer wins), and re-verified on every read. A bad entry is moved aside and treated as a
miss, never trusted. One runner per key (O_EXCL lock, reclaimed when stale), like the deps cache.

If no baseline can be had (the target's run errored, or another runner never finished), the
caller gets None, and `judge` returns `env_failure`: a human looks, and attempts are untouched.

Limit: test results are parsed from pytest's `-rA` output, which the code under test can print
to. On the baseline that code is the target (already merged); on a lane it can fake passes only
of its own tests, which the acceptance and count checks bound (SPEC 4).

No model is ever called from here, and nothing here imports fleet.adapters.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Mapping

from fleet.gates import GateVerdict, failure_disposition
from fleet.transitions import MissionEvent

FORMAT = 1
_OUTCOME_RE = re.compile(r"^(PASSED|FAILED|ERROR|XFAIL|XPASS) (\S+)")
_COUNT_RE = re.compile(r"(\d+) (passed|failed|errors?|skipped|xfailed|xpassed)\b")
_OK_EXITS = {0, 1, 5}                     # 0 all passed, 1 some failed, 5 nothing collected


@dataclass(frozen=True)
class TestResults:
    outcomes: Mapping[str, str]          # node id -> passed | failed | error | xfail | xpass
    collected: int                       # every test pytest ran, skipped included

    @property
    def failures(self) -> frozenset[str]:
        return frozenset(t for t, o in self.outcomes.items() if o in ("failed", "error"))

    @property
    def passed(self) -> frozenset[str]:
        return frozenset(t for t, o in self.outcomes.items() if o == "passed")

    @property
    def bad_ids(self) -> tuple[str, ...]:
        """Node ids that aren't repo-relative. pytest writes `../../x/test_a.py::t` when rootdir
        and cwd disagree (a symlinked path), and then ids can't be matched against a baseline
        or quarantine list, and ini testpaths are ignored. Such a run can't be judged (v0.4.16)."""
        return tuple(sorted(t for t in self.outcomes if t.startswith(("/", "../")) or "/../" in t))


def parse_pytest_report(output: str) -> TestResults:
    """Per-test outcomes from `-rA` summary lines, the count from the final summary line.
    A collection error (`ERROR tests/x.py - ImportError`) is a failure keyed by its path."""
    outcomes: dict[str, str] = {}
    for line in output.splitlines():
        m = _OUTCOME_RE.match(line)
        if m:
            word, node = m.groups()
            outcomes[node] = word.lower()
    counts: dict[str, int] = {}
    for line in reversed(output.splitlines()):
        found = _COUNT_RE.findall(line)
        if found:
            for n, word in found:
                counts[word.rstrip("s") if word.startswith("error") else word] = int(n)
            break
    collected = sum(counts.get(k, 0) for k in ("passed", "failed", "error", "skipped", "xfailed", "xpassed"))
    return TestResults(outcomes, max(collected, len(outcomes)))


@dataclass(frozen=True)
class BaselineKey:
    repo: str
    commit: str                  # full 40-hex sha of the target
    image: str                   # gate image reference or digest
    deps_key: str                # fleet.deps cache key ("" when the repo has no deps)
    runner_config_hash: str      # telperion.runner_config_hash of the pinned config
    gate: str = "pytest"

    def __post_init__(self):
        if not re.fullmatch(r"[0-9a-f]{40}", self.commit):
            raise ValueError("baseline commit must be a full 40-hex sha")
        for name in ("repo", "image", "runner_config_hash", "gate"):
            if not getattr(self, name):
                raise ValueError(f"baseline key needs {name}")

    def as_dict(self) -> dict[str, str]:
        return {k: getattr(self, k) for k in ("repo", "commit", "image", "deps_key", "runner_config_hash", "gate")}

    def digest(self) -> str:
        blob = json.dumps({"v": FORMAT, **self.as_dict()}, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(blob).hexdigest()


@dataclass(frozen=True)
class Baseline:
    key: BaselineKey
    exit_code: int
    results: TestResults
    ran_at: str

    @property
    def usable(self) -> bool:
        """pytest exit 2-4 (interrupted, internal error, usage error) means it didn't really run."""
        return self.exit_code in _OK_EXITS and not self.results.bad_ids

    @classmethod
    def from_run(cls, key: BaselineKey, exit_code: int, output: str) -> "Baseline":
        return cls(key, exit_code, parse_pytest_report(output),
                   datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))

    def body(self) -> dict:
        return {"v": FORMAT, "key": self.key.as_dict(), "exit_code": self.exit_code,
                "outcomes": dict(sorted(self.results.outcomes.items())), "collected": self.results.collected,
                "ran_at": self.ran_at}


def _canon(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


@dataclass
class BaselineCache:
    root: Path
    key: bytes                           # fleet's evidence key (the ReportSigner key)
    lock_timeout_s: float = 1800.0
    poll_s: float = 0.5
    _held: dict = field(default_factory=dict)

    def __post_init__(self):
        self.root = Path(self.root)
        if len(self.key) < 32:
            raise ValueError("baseline cache key must be at least 32 bytes")

    def _path(self, k: BaselineKey) -> Path:
        return self.root / f"{k.digest()}.json"

    def _mac(self, body: dict) -> str:
        return hmac.new(self.key, _canon(body), hashlib.sha256).hexdigest()

    def get(self, k: BaselineKey) -> Baseline | None:
        p = self._path(k)
        if not p.exists() and not p.is_symlink():
            return None
        try:
            if p.is_symlink() or not p.is_file() or p.stat().st_mode & 0o222:
                raise ValueError("not a read-only regular file")
            data = json.loads(p.read_bytes())
            mac = data.pop("mac")
            if not hmac.compare_digest(mac, self._mac(data)):
                raise ValueError("seal mismatch")
            if data["v"] != FORMAT or data["key"] != k.as_dict():
                raise ValueError("entry is for a different key")
            return Baseline(k, int(data["exit_code"]), TestResults(dict(data["outcomes"]), int(data["collected"])),
                            str(data["ran_at"]))
        except (ValueError, KeyError, TypeError, OSError) as exc:
            self._discard(p, str(exc))
            return None

    def _discard(self, p: Path, why: str) -> None:
        bad = p.with_name(f"{p.name}.bad-{int(time.time())}")
        try:
            p.rename(bad)
            bad.with_name(bad.name + ".why").write_text(why + "\n")
        except OSError:
            pass

    def put(self, b: Baseline) -> Baseline:
        """Seal and write atomically. First writer wins; returns what's in the cache."""
        self.root.mkdir(parents=True, exist_ok=True)
        body = b.body()
        data = _canon({**body, "mac": self._mac(body)})
        p = self._path(b.key)
        tmp = self.root / f".{p.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o444)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(tmp, p)
        except FileExistsError:
            pass
        finally:
            tmp.unlink(missing_ok=True)
        got = self.get(b.key)
        if got is None:                  # the existing entry was bad; it's been moved aside
            return self.put(b)
        return got

    def _acquire(self, k: BaselineKey) -> bool:
        self.root.mkdir(parents=True, exist_ok=True)
        lock = self.root / f".{k.digest()}.lock"
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            try:
                stale = time.time() - lock.stat().st_mtime > self.lock_timeout_s
            except FileNotFoundError:
                return self._acquire(k)
            if stale:
                lock.unlink(missing_ok=True)
                return self._acquire(k)
            return False
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        self._held[k] = lock
        return True

    def _release(self, k: BaselineKey) -> None:
        lock = self._held.pop(k, None)
        if lock:
            lock.unlink(missing_ok=True)

    def get_or_run(self, k: BaselineKey, run: Callable[[], tuple[int, str]], *, wait_s: float = 1800.0) -> Baseline | None:
        """The cached baseline, or run it once (`run` returns pytest's exit code and output).
        Returns None when another runner holds the key past `wait_s`. An unusable run (exit 2-4)
        is cached too, so a broken target isn't re-run by every lane; `judge` makes it env_failure."""
        hit = self.get(k)
        if hit:
            return hit
        deadline = time.monotonic() + wait_s
        while not self._acquire(k):
            if time.monotonic() >= deadline:
                return None
            time.sleep(self.poll_s)
            hit = self.get(k)
            if hit:
                return hit
        try:
            hit = self.get(k)
            if hit:
                return hit
            code, output = run()
            return self.put(Baseline.from_run(k, code, output))
        finally:
            self._release(k)


def judge(lane: TestResults, baseline: Baseline | None, *, acceptance: Iterable[str] = (),
          acceptance_results: TestResults | None = None, allowed_deletions: int = 0,
          added_packages_with_install_scripts: Iterable[str] = (),
          failure_output: Mapping[str, str] | None = None) -> GateVerdict:
    """SPEC 4 "Gate pass": the named acceptance tests reported passed, AND collected >= baseline
    minus allowed deletions, AND every test the baseline reported is still reported (at most
    `allowed_deletions` missing), AND no new failures versus the baseline.

    `acceptance` names the injected tests; they come from their own invocation
    (`acceptance_results`, or `lane` when they ran together). One that is missing from the report
    counts as failed: a lane can't pass by making a test disappear."""
    names = sorted(set(acceptance))
    acc_src = acceptance_results if acceptance_results is not None else lane
    acc_failed = [t for t in names if acc_src.outcomes.get(t) != "passed"]
    if acc_failed:
        return failure_disposition(lane.failures, None, acceptance_failures=acc_failed)
    if baseline is None or not baseline.usable:
        why = "no baseline" if baseline is None else f"baseline run exited {baseline.exit_code}"
        return GateVerdict(MissionEvent.ENV_FAILURE, tuple(sorted(lane.failures)),
                           f"{why}; the lane can't be judged without the target's results")
    if lane.bad_ids:
        return GateVerdict(MissionEvent.ENV_FAILURE, (),
                           f"the lane's test ids aren't repo-relative (e.g. {lane.bad_ids[0]}): rootdir and the "
                           f"working directory disagree, so the run can't be judged")
    if allowed_deletions < 0:
        raise ValueError("allowed_deletions can't be negative")
    floor = baseline.results.collected - allowed_deletions
    if lane.collected < floor:
        return GateVerdict(MissionEvent.GATE_FAILED, (),
                           f"collected {lane.collected} tests, below the baseline's {baseline.results.collected} "
                           f"minus {allowed_deletions} allowed deletion(s)")
    # The count alone can be met by deleting a real test and adding a trivial one, and a lane can
    # skip a test it broke. So every test the baseline reported must still be reported by the lane
    # (skipped tests have no id in -rA output, so a newly skipped test shows up here as missing).
    missing = tuple(sorted(set(baseline.results.outcomes) - set(lane.outcomes)))
    if len(missing) > allowed_deletions:
        return GateVerdict(MissionEvent.GATE_FAILED, missing,
                           f"{len(missing)} test(s) the baseline ran are gone or skipped in the lane "
                           f"({allowed_deletions} deletion(s) allowed)")
    return failure_disposition(lane.failures, baseline.results.failures,
                               added_packages_with_install_scripts=added_packages_with_install_scripts,
                               failure_output=failure_output)
