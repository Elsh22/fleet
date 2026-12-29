"""Runs the test gate for a commit (gates step 6b, item 3): repo tests against the baseline, one
rerun for flakes, quarantine, injected acceptance tests, and one time budget over all of it.

    commit ──> fresh tree ──> repo tests ──> new failures? rerun those once ──> judge vs baseline
                         └──> acceptance tests, own process, --noconftest, from outside /work

Everything runs in `sandbox.gate_argv` containers: no network, no credentials, read-only root.

- Flaky: a repo test that fails, then passes when only the new failures are rerun, is reported as
  flaky and doesn't fail the gate. More than MAX_RERUN new failures is a break, not a flake.
- Quarantine: `[gates.pytest] quarantine` lists known-red or flaky test ids. Their failures are
  reported and never judged. They must still run, so quarantine can't hide a deleted test.
- Neither applies to acceptance tests: those must pass the first time.

No model is ever called from here, and nothing here imports fleet.adapters.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import Callable, Iterable, Mapping

from fleet.baseline import (NO_REPORT, TIMED_OUT, Baseline, BaselineCache, BaselineKey, TestResults, forgive, judge,
                            run_problem)
from fleet.bundles import checkout_tree, list_files, read_files
from fleet.deps import (CANDIDATES, DepsCache, DepsNet, DepsPlan, cache_key, classify_install_failure, detect,
                        gate_mount_args, install_argv, prepare_install_dir)
from fleet.gates import PYTEST_ENV, GateVerdict, injected_pytest_argv
from fleet.junit import parse_junit, read_report
from fleet.mission import Mission
from fleet.runner_config import CONFIG_MOUNT, PinnedRunnerConfig, gate_pytest_argv
from fleet.sandbox import audit_argv, gate_argv, network_argv, proxy_argv
from fleet.transitions import MissionEvent

ACCEPT_MOUNT = "/fleet/acceptance"
REPORT_MOUNT = "/fleet/report"      # writable, empty, outside /work: a lane can't plant a report in its tree
MAX_OUTPUT = 64 * 1024
MAX_RERUN = 20
INSTALL_TIMEOUT_S = 900


@dataclass(frozen=True)
class Ran:
    code: int                   # pytest's exit code, TIMED_OUT or NO_REPORT
    out: str = ""
    err: str = ""
    results: TestResults = TestResults({}, 0)

    def tail(self, chars: int = MAX_OUTPUT) -> str:
        return (self.out + ("\n" + self.err if self.err.strip() else ""))[-chars:]


@dataclass(frozen=True)
class GateReport:
    verdict: GateVerdict
    results: TestResults
    flaky: tuple[str, ...] = ()
    quarantined: tuple[str, ...] = ()
    pre_existing: tuple[str, ...] = ()
    accepted: tuple[str, ...] = ()
    output: str = ""            # for the retry prompt; untrusted, never logged

    def to_ledger(self) -> dict:
        return {"reason": self.verdict.reason, "new_failures": list(self.verdict.new_failures),
                "collected": self.results.collected, "flaky": list(self.flaky),
                "quarantined": list(self.quarantined), "pre_existing": list(self.pre_existing),
                "accepted": list(self.accepted)}


def docker_exec(image: str, env: Mapping[str, str], host_home: Path) -> Callable[..., Ran]:
    def run(work: Path, command: list[str], ro_files: Iterable[tuple[str, str]], extra: Iterable[str],
            timeout_s: float) -> Ran:
        name = f"fleet-gate-{uuid.uuid4().hex[:12]}"
        argv = gate_argv(image, work, command, name=name, ro_files=ro_files, extra=extra)
        problems = audit_argv(argv[:argv.index(image)], host_home)
        if problems:
            raise RuntimeError(f"refusing unsafe gate argv: {problems}")
        try:
            p = subprocess.run(argv, capture_output=True, text=True, errors="replace", env=dict(env),
                               timeout=max(timeout_s, 1), stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired as exc:
            subprocess.run(["docker", "kill", name], capture_output=True, env=dict(env), timeout=60)
            text = [(b or b"").decode(errors="replace") if isinstance(b, (bytes, type(None))) else b
                    for b in (exc.stdout, exc.stderr)]
            return Ran(TIMED_OUT, *text)
        if p.returncode == 125:      # docker itself failed; nothing ran
            raise RuntimeError(f"docker could not start the gate: {p.stderr.strip()[-300:]}")
        return Ran(p.returncode, p.stdout, p.stderr)
    return run


def docker_install(env: Mapping[str, str]) -> Callable[..., None]:
    """The deps.py install container behind its own egress sidecar."""
    def install(plan: DepsPlan, key: str, image: str, staging: Path) -> None:
        def do(argv, check=True, timeout=INSTALL_TIMEOUT_S):
            return subprocess.run(argv, capture_output=True, text=True, errors="replace", env=dict(env), check=check,
                                  timeout=timeout, stdin=subprocess.DEVNULL)
        net = DepsNet(key, plan.egress_hosts)
        try:
            for argv in network_argv(net) + proxy_argv(net):
                do(argv)
            r = do(install_argv(plan, net, image, staging), check=False)
            if r.returncode:
                raise classify_install_failure(r.stderr or r.stdout)
        finally:
            for argv in (["docker", "rm", "-f", f"fleet-deps-{key[:12]}"], ["docker", "rm", "-f", net.proxy_name],
                         ["docker", "network", "rm", net.network]):
                do(argv, check=False, timeout=60)
    return install


@dataclass
class Gate:
    repo: Path                       # main repo (its git dir); trees are checked out from its objects
    repo_name: str
    image: str                       # what containers run
    image_id: str                    # what caches are keyed by: a rebuilt tag is a miss
    pinned: PinnedRunnerConfig
    quarantine: tuple[str, ...]
    baselines: BaselineCache
    deps: DepsCache
    budget_s: float
    execute: Callable[..., Ran]
    install: Callable[..., None]
    tmp: Path                        # holds throwaway trees; must be mountable by docker
    _verified: set = field(default_factory=set)

    # ---------- pieces ----------

    def _deps(self, commit: str) -> tuple[str, list[str]]:
        """(deps key, docker flags) for the commit's lockfiles, installing them if they're new."""
        files = read_files(self.repo, commit, CANDIDATES)
        keys, flags = [], []
        for plan in detect(files):
            key = cache_key(plan, files, self.image_id)
            if not self.deps.ready(key):
                deadline = time.monotonic() + INSTALL_TIMEOUT_S * 2
                while not self.deps.acquire(key):
                    if time.monotonic() > deadline:
                        raise RuntimeError("another run has held this dependency install for too long")
                    time.sleep(1)
                try:
                    if not self.deps.ready(key):
                        staging = self.deps.staging(key)
                        prepare_install_dir(plan, files, staging)
                        open_to_container(staging)
                        self.install(plan, key, self.image, staging)
                        self.deps.seal(key, staging, plan, self.image_id, key)
                finally:
                    self.deps.release(key)
                self._verified.add(key)
            elif key not in self._verified:
                if not self.deps.verify(key):
                    raise RuntimeError(f"dependency cache {self.deps.entry(key)} doesn't match its seal; delete it")
                self._verified.add(key)
            keys.append(key)
            flags += gate_mount_args(plan, self.deps.entry(key))
        return "+".join(keys), flags

    def _pytest(self, commit: str, command: Callable[..., list[str]], flags: list[str], timeout_s: float,
                ro: Iterable[tuple[str, str]] = (), files: Iterable[str] | None = None) -> Ran:
        """One pytest run on a fresh tree, so nothing a run leaves behind reaches the next one.
        `command(junit_path=...)` builds the argv; `files` are the ones ids may name (default: the tree's)."""
        if timeout_s <= 0:
            return Ran(TIMED_OUT)
        d = Path(tempfile.mkdtemp(prefix="gate-", dir=self.tmp))
        try:
            work = checkout_tree(self.repo, commit, d / "work")
            open_to_container(work)
            report = d / "report"
            report.mkdir()
            open_to_container(report)
            env = [x for k, v in PYTEST_ENV.items() for x in ("-e", f"{k}={v}")]
            ran = self.execute(work, command(junit_path=f"{REPORT_MOUNT}/junit.xml"), [self.pinned.mount(), *ro],
                               [*flags, *env, "-v", f"{report}:{REPORT_MOUNT}:rw"], timeout_s)
            data = read_report(report / "junit.xml") if ran.code != TIMED_OUT else None
            parsed = parse_junit(data, list_files(self.repo, commit) if files is None else files) if data else None
            if parsed is None:       # an exit code alone proves nothing: os._exit(0), or no pytest at all
                return replace(ran, code=ran.code if ran.code in (2, 3, 4, TIMED_OUT) else NO_REPORT)
            return replace(ran, results=TestResults(*parsed))
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def _acceptance(self, commit: str, mission: Mission, flags: list[str], timeout_s: float) -> tuple[Ran, TestResults]:
        d = Path(tempfile.mkdtemp(prefix="accept-", dir=self.tmp))
        try:
            for name, src in mission.acceptance:
                (d / name).write_bytes(src)
            d.chmod(0o755)
            names = [n for n, _ in mission.acceptance]
            command = partial(injected_pytest_argv, CONFIG_MOUNT, [f"{ACCEPT_MOUNT}/{n}" for n in names],
                              needs_repo_fixtures=False, rootdir=ACCEPT_MOUNT, plugins=self.pinned.plugins)
            ran = self._pytest(commit, command, flags, timeout_s, [(str(d), ACCEPT_MOUNT)], names)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        # t[a], t[b] -> t, and one red parameter makes t red.
        merged: dict[str, str] = {}
        for t, o in ran.results.outcomes.items():
            base = t.split("[", 1)[0]
            merged[base] = o if merged.get(base, "passed") == "passed" else merged[base]
        return ran, TestResults(merged, ran.results.collected)

    # ---------- the gate ----------

    def baseline(self, commit: str) -> Baseline | None:
        key, flags = self._deps(commit)
        last = {}

        def run() -> tuple[int, TestResults]:
            r = last["ran"] = self._pytest(commit, partial(gate_pytest_argv, self.pinned), flags, self.budget_s)
            return r.code, r.results
        b = self.baselines.get_or_run(BaselineKey(self.repo_name, commit, self.image_id, key, self.pinned.hash), run)
        self.last_baseline_output = last["ran"].tail(1500) if "ran" in last else ""
        return b

    def acceptance_already_passes(self, commit: str, mission: Mission) -> bool:
        _, flags = self._deps(commit)
        ran, res = self._acceptance(commit, mission, flags, self.budget_s)
        return ran.code == 0 and all(res.outcomes.get(t) == "passed" for t in mission.expected)

    def check(self, commit: str, base: str, mission: Mission, allowed_deletions: int = 0) -> GateReport:
        baseline = self.baseline(base)
        if baseline is None or not baseline.usable:     # nothing can be judged, so don't blame the lane
            empty = TestResults({}, 0)
            return GateReport(judge(empty, baseline), empty)
        _, flags = self._deps(commit)
        deadline = time.monotonic() + self.budget_s

        def left() -> float:
            return deadline - time.monotonic()

        def fail(reason: str, ran: Ran, results: TestResults) -> GateReport:
            return GateReport(GateVerdict(MissionEvent.GATE_FAILED, (), reason), results, output=ran.tail())

        acc_ran, acc = self._acceptance(commit, mission, flags, left())
        if acc_ran.code == TIMED_OUT:
            return fail(f"acceptance tests ran past the {self.budget_s / 60:g} minute gate budget", acc_ran, acc)
        if acc_ran.code != 0 and all(acc.outcomes.get(t) == "passed" for t in mission.expected):
            return fail(f"acceptance tests passed but pytest exited {acc_ran.code}", acc_ran, acc)

        ran = self._pytest(commit, partial(gate_pytest_argv, self.pinned), flags, left())
        results = ran.results
        known = baseline.results.failures
        problem = run_problem(ran.code, results)
        # Rootdir trouble is the environment's fault; judge() reports it that way.
        if problem and not results.bad_ids:
            return fail(f"the repo's tests can't be judged: {problem}", ran, results)

        quarantined = tuple(sorted(results.failures & set(self.quarantine)))
        results = forgive(results, quarantined, "quarantined")
        new = sorted(results.failures - known)
        flaky: tuple[str, ...] = ()
        if new and len(new) <= MAX_RERUN and left() > 0:
            again = self._pytest(commit, partial(gate_pytest_argv, self.pinned, new), flags, left())
            if not run_problem(again.code, again.results):
                flaky = tuple(t for t in new if again.results.outcomes.get(t) == "passed")
                results = forgive(results, flaky, "flaky")

        verdict = judge(results, baseline, acceptance=mission.expected, acceptance_results=acc,
                        allowed_deletions=allowed_deletions)
        bad = verdict.event is not MissionEvent.GATES_PASSED
        shown = acc_ran if set(verdict.new_failures) & set(mission.expected) else ran
        return GateReport(verdict, results, flaky, quarantined, tuple(sorted(results.failures & known)),
                          tuple(t for t in mission.expected if acc.outcomes.get(t) == "passed"),
                          shown.tail() if bad else "")


def open_to_container(root: Path) -> None:
    """Gate and lane containers run as uid 10001. On a Linux host that isn't the folder's owner, so
    open the tree itself; its parent stays private (0700)."""
    for dirpath, _, filenames in os.walk(root):
        os.chmod(dirpath, 0o777)
        for n in filenames:
            p = Path(dirpath) / n
            if not p.is_symlink():
                os.chmod(p, p.stat().st_mode | 0o666)
