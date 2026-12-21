"""Gate building blocks (step 6). The full gate runner (pinned config file, baselines, flake
reruns, acceptance injection) is step 6b; this module holds the pieces it is built on.

No model is ever called from here, and nothing here imports fleet.adapters.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable, Mapping

from fleet.transitions import MissionEvent

# Always `python -m pytest`, never the `pytest` script: pip --target and some venv layouts
# don't put console scripts on PATH, and `-m` runs exactly the interpreter fleet chose.
PYTEST_BASE = ("python3", "-m", "pytest")


# Env for every pytest gate. Plugin autoload is off: any installed package (even one already in
# the lock) can register a pytest11 entry point that rewrites results. Plugins a repo needs are
# named in fleet's config and loaded with -p. PYTEST_ADDOPTS/PYTEST_PLUGINS are blanked.
PYTEST_ENV = {"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTEST_ADDOPTS": "", "PYTEST_PLUGINS": "",
              "PYTHONDONTWRITEBYTECODE": "1"}
_PLUGIN_RE = __import__("re").compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,99}$")


def pinned_pytest_argv(config_path: str, tests: Iterable[str] = (), *, rootdir: str = "/work",
                       plugins: Iterable[str] = (), junit_path: str | None = None) -> list[str]:
    """Repo tests under fleet's own config: `-c` replaces pytest.ini/pyproject/setup.cfg/tox.ini,
    `-o addopts=` clears any addopts, and the cache provider is off so nothing is written back.

    `--rootdir` is required: with `-c`, pytest puts rootdir at the config file's folder, and node
    ids become `../fleet/test_a.py::test_a`. Two files with the same basename in different
    folders then share one id, so baseline comparison and quarantine match the wrong test
    (checked on pytest 9.2.0). Run with PYTEST_ENV."""
    argv = [*PYTEST_BASE, "-c", config_path, f"--rootdir={rootdir}", "-o", "addopts=", "-p", "no:cacheprovider",
            "-q", "-rA"]
    for name in plugins:
        if not _PLUGIN_RE.match(name):
            raise ValueError(f"bad plugin name {name!r}")
        argv += ["-p", name]
    if junit_path:
        argv += ["--junitxml", junit_path]
    return argv + ["--", *tests] if tests else argv


def injected_pytest_argv(config_path: str, test_files: Iterable[str], *, needs_repo_fixtures: bool,
                         rootdir: str = "/work", plugins: Iterable[str] = (), junit_path: str | None = None) -> list[str]:
    """Fleet's injected acceptance tests. In the same process as the repo's conftest.py, hooks like
    pytest_runtest_makereport or pytest_collection_modifyitems can rewrite or deselect them, so
    when they don't need repo fixtures they run alone with --noconftest. When they do, the L1 cap
    on conftest.py changes is the protection (SPEC 5.1)."""
    argv = pinned_pytest_argv(config_path, rootdir=rootdir, plugins=plugins, junit_path=junit_path)
    if not needs_repo_fixtures:
        argv.insert(len(PYTEST_BASE), "--noconftest")
    return argv + ["--", *test_files]


@dataclass(frozen=True)
class GateVerdict:
    event: MissionEvent          # gates_passed | gate_failed | env_failure
    new_failures: tuple[str, ...]
    reason: str


def failure_disposition(lane_failures: Iterable[str], baseline_failures: Iterable[str] | None,
                        *, acceptance_failures: Iterable[str] = (),
                        added_packages_with_install_scripts: Iterable[str] = (),
                        failure_output: Mapping[str, str] | None = None) -> GateVerdict:
    """Decide whose fault a red gate is (v0.4.7).

    - Injected acceptance tests are the lane's job, so their failures are always the lane's.
      They never get compared with the baseline: on the baseline the feature doesn't exist yet,
      so they'd be red there too and would excuse a lane that never built it.
    - Repo tests are judged against the baseline (same image, same deps cache, target commit).
      Failures that are also red on the baseline are pre-existing (known-red): they're ignored
      and reported, and the gate passes if nothing new broke. Repos with a red test are normal;
      sending every mission to a human for one would block the fleet.
    - `baseline_failures=None` means the baseline couldn't run, so nothing can be judged:
      `env_failure`, to a human, attempts untouched.
    - Skipped install scripts excuse a new failure only when that failure's own output points at
      one of the packages (a missing module, binary or native build). Adding esbuild alone isn't
      enough, or any lane could add one package and turn every break into `env_failure` (v0.4.8).
      Every new failure must be explained this way; one unexplained failure keeps it the lane's.
      `failure_output` maps test id -> its failure text (longrepr)."""
    acc = sorted(set(acceptance_failures))
    lane = sorted(set(lane_failures) - set(acc))
    if acc:
        return GateVerdict(MissionEvent.GATE_FAILED, tuple(acc), f"{len(acc)} acceptance test(s) failed")
    if not lane:
        return GateVerdict(MissionEvent.GATES_PASSED, (), "no failures")
    if baseline_failures is None:
        return GateVerdict(MissionEvent.ENV_FAILURE, tuple(lane), "baseline could not run on the target")
    new = tuple(t for t in lane if t not in set(baseline_failures))
    if not new:
        return GateVerdict(MissionEvent.GATES_PASSED, (),
                           f"no new failures; {len(lane)} pre-existing failure(s) also red on the baseline, ignored")
    scripts = sorted(set(added_packages_with_install_scripts))
    if scripts:
        outputs = failure_output or {}
        blamed = {t: points_at_skipped_script(outputs.get(t, ""), scripts) for t in new}
        if all(blamed.values()):
            pkgs = sorted({p for found in blamed.values() for p in found})
            return GateVerdict(MissionEvent.ENV_FAILURE, new,
                               f"every new failure points at a package whose install script was skipped: "
                               f"{', '.join(pkgs)}; a human decides (allow_builds or a different package)")
        unexplained = [t for t, found in blamed.items() if not found]
        return GateVerdict(MissionEvent.GATE_FAILED, new,
                           f"{len(new)} new failure(s) vs the baseline; {len(unexplained)} don't point at a "
                           f"skipped install script ({', '.join(scripts)})")
    return GateVerdict(MissionEvent.GATE_FAILED, new, f"{len(new)} new failure(s) vs the baseline")


# What a package with a skipped install script looks like when it breaks: its module, binary or
# native addon is missing. Matched only together with the package's own name.
_MISSING_MARKERS = re.compile(
    r"cannot find module|module not found|modulenotfounderror|no module named|err_module_not_found|"
    r"enoent|no such file|not found|could not (?:load|locate|find)|cannot open shared object|dlopen|"
    r"binary|native|\.node\b|install script|postinstall|rebuild|node-gyp", re.I)


_GENERIC_SCOPES = {"types", "babel", "node", "npm", "test", "tests", "lib", "core", "utils"}


def points_at_skipped_script(output: str, packages: Iterable[str]) -> list[str]:
    """Packages (from "name@version") that this failure output names next to a missing-module or
    missing-binary error. Empty when the failure doesn't point at any of them.

    Limit, stated: the test output comes from lane code, so a lane can print this on purpose. That
    only sends the mission to a human through env_failure; it can never make a gate pass."""
    if not output or not _MISSING_MARKERS.search(output):
        return []
    low = output.lower()
    found = []
    for spec in packages:
        name = spec.rsplit("@", 1)[0] if spec.count("@") > (1 if spec.startswith("@") else 0) else spec
        words = {name.split("/")[-1].lower()}
        if name.startswith("@") and "/" in name:
            scope = name[1:].split("/")[0].lower()
            if scope not in _GENERIC_SCOPES:
                words.add(scope)  # "@prisma/engines" breaks as "prisma engine binary not found"
        words.add(name.lower())
        if any(len(w) >= 3 and re.search(rf"(?<![a-z0-9_-]){re.escape(w)}(?![a-z0-9_-])", low) for w in words):
            found.append(name)
    return sorted(set(found))
