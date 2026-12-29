# Decisions

The spec is frozen; every change gets an entry here.

## 2026-12-29, v0.4.18
Found on the first Docker run on a Mac (Colima): 5 of the 103 tests failed. None was a gate verdict; all were the sandbox.
- **Every Docker mount comes from `~/.cache/fleet` (`mount_root`).** Mounts lived in the system temp dir, which on macOS is `/var/folders/...`. Colima shares only the home folder with its VM, and Docker mounts an empty folder instead of failing, so lockfiles and settings were missing inside containers.
  - `check_argv` now refuses any mount from outside that folder, for lanes, gates and installs. This replaces "nothing under the home folder" with a stricter allowlist: one private (0700) folder, everything else in the home still refused.
  - `fleet run` first checks in a real container that it can read, write, chmod and rename there (`mount_problem`).
- **Lanes wait until the egress proxy listens (`start_proxy`).** `docker run -d` returns earlier, so the first lane after a cold start could be refused and look like a dead network.
- **Containers run as the user running fleet, not uid 10001.** Another uid doesn't own the mounted folders on Colima or a Linux host, so it can't write or chmod there. Never root: a root host still falls back to 10001. A fleet-owned `/etc/passwd` names the uid, since Node and getpass fail without one.
  - Trade-off: on a Linux host, a container escape would land as your user instead of an unused uid. On macOS the VM is still in between. Capabilities, `no-new-privileges` and the read-only root are unchanged.

## 2026-12-29, v0.4.17
- **`fleet run mission.toml` joins the parts.** Preflight, build in a lane, import and policy, gate, then a local branch `fleet/<id>`. One retry, on the strong tier, with the reason for the rejection in the prompt.
  - No model runs until the preflight passes: Docker, image, login, a usable baseline, and acceptance tests that are red on the target.
  - It never merges. With no reviewer yet (step 9), a green gate sends `review_inconclusive`, so every mission ends in `awaiting_human` at any autonomy level.
  - A mission's scope is enforced: a change outside it is a failed attempt.
  - The PR body holds fleet's own facts, never the agent's prose.
  - The branch is one new commit holding the lane's final tree (`squash`). The import scans that tree but only the messages of commits in between, so a secret committed and then deleted in a lane would have been pushed with the history.
- **Changed non-goal: `--pr` may push, under rules the code enforces before git runs (`push_refusal`).** GitHub's ruleset is the backup, not the check.
  - Only a `fleet/<id>` branch, as one explicit refspec, never forced. `--no-follow-tags` and `--recurse-submodules=no` switch off user config that would push more.
  - Only from `awaiting_human`, and only the exact commit the ledger says the gate passed. A branch or head that moved since is refused.
  - Always a draft. The target is never pushed or moved.
  - Without the flag nothing leaves the machine.
- **The retry prompt is filtered (`safe_feedback`),** because it carries output from running lane code. Any secret (the asset's logins in every encoding the bundle scan knows, plus known token formats) withholds the whole output. Lines quoting a protected file are withheld. The rest is cut to the last 4000 characters. Limit: it matches text, so output that re-encodes a protected line gets past it.
- **Gate runner (`fleet/gate_run.py`), the rest of step 6.**
  - Acceptance tests run in their own process, from a read-only mount outside `/work`, with `--noconftest`. The ids they must report are read from their source beforehand, so a missing one is a failure.
  - New failures are rerun once, alone. Ones that pass are reported as flaky and don't fail the gate. More than 20 is treated as a break. Acceptance tests get no rerun.
  - `[gates.pytest] quarantine`: failures are reported, never judged. The tests must still run.
  - One time budget (`gate_minutes`) covers acceptance, repo tests and the rerun.
- **Fixed: a run that never happened counted as a baseline.** `No module named pytest` exits 1, the same code as "a test failed", with zero results. Baseline and lane would both look clean. Exit 1 with no reported failure is now unusable (`run_problem`).
- **Results come from JUnit XML, never stdout (`fleet/junit.py`). The stdout parser is gone.**
  - It cut ids at the first space, so `t[a b]` and `t[a c]` were one test and an old red could hide a new one. It also read lines that tests printed, like `ERROR something`, as results.
  - The report goes to an empty writable mount outside `/work`, so a lane can't plant one in its tree. It's still written by the process that ran lane code, so it's parsed as untrusted: size cap, no DTDs, regular files only.
  - JUnit has no test id, so the file is found by matching the classname to the commit's files. A name that fits no file, or two, makes the run unjudgeable.
  - No report means the run didn't happen, whatever the exit code (`os._exit(0)`).
  - The baseline cache format is now 2, so old entries are misses.
- `[gates.pytest] pythonpath` puts repo folders on `sys.path` for src layouts. The repo's own `pythonpath` is never read.
- `requirements*.lock` counts as a requirements file for installs, and is on the L1-cap list. This changes every policy hash.
- Lanes set `safe.directory=/work` for git, because on a Linux host the mounted tree belongs to another uid.
- **Limits.** pytest only. No scout pass, no Needs, no `fleet approve`: after you merge the PR the mission stays `awaiting_human`, so `fleet status` counts it as unmerged until the merger (step 7). Gate facts aren't recorded in Telperion yet, since they'd be about commits that may never merge.

## 2026-12-21, v0.4.16
- **Found on the first macOS run: a rootdir spelled through a symlink breaks pytest quietly.** On macOS, `/var` is a symlink to `/private/var`, so the temp dirs the real-pytest tests used gave `--rootdir=/var/...` while the working directory resolved to `/private/var/...`. pytest then (a) ignored the ini `testpaths`, which it only uses when run from the rootdir, and collected everything, including the decoy, and (b) wrote node ids like `../../../../var/.../tests/test_a.py::test_a`. All three real-pytest tests failed there and passed on Linux CI. In the gate container `/work` is a real path, so production wasn't affected, but nothing would have caught it if it were.
  - `gate_pytest_argv` passes the pinned testpaths as arguments when no tests are named, so collection never depends on pytest's rootdir check.
  - `TestResults.bad_ids`: any node id that's absolute or contains `../` makes the run unjudgeable. A baseline with one is unusable, and a lane with one gets `env_failure`. Wrong ids can't be matched against a baseline or quarantine list, so they must never be trusted.
  - The tests resolve their temp dirs. A new real-pytest test builds a symlinked rootdir on purpose and checks that the decoy stays out and the run is refused. Running the old tests with a symlinked TMPDIR reproduced all three macOS failures, and they pass with this change.

## 2026-12-21, v0.4.15
- **Baseline cache and the baseline-relative pass (gates step 6b, item 2).** `fleet/baseline.py`.
  - The baseline is the pinned gate run on the target commit, with the same image, deps cache and pinned runner config. It's cached per key: repo, full 40-hex target sha, image, deps cache key, runner config hash and gate. Changing any of these is a miss.
  - Entries are HMAC-sealed with fleet's evidence key, written atomically and read-only (first writer wins), and re-verified on every read. A writable, symlinked, re-sealed-with-another-key, copied-under-another-key or edited entry is moved aside (`.bad-<ts>` plus a `.why` note) and treated as a miss, never trusted. This matters because editing the baseline is how a lane's new failure would pass as pre-existing.
  - One runner per key: an O_EXCL lock, reclaimed when stale. Concurrent lanes on the same target share one run. A waiter that times out gets None, which `judge` turns into `env_failure`.
  - A run where pytest exits 2-4 (interrupted, internal or usage error) is cached as unusable, so a broken target isn't re-run by every lane, and `judge` makes it `env_failure`.
  - `judge(lane, baseline, acceptance=..., allowed_deletions=...)` implements SPEC 4's gate pass. An acceptance test that's missing from the report counts as failed. Then the collected count must be at least the baseline's minus allowed deletions. Then the new check below. Then `failure_disposition` (pre-existing reds pass, and so on).
  - **Stronger than the spec's count check:** every test id the baseline reported must still be reported by the lane, with at most `allowed_deletions` missing. The count alone could be met by deleting a real test and adding a trivial one, and a lane could `@skip` a test it broke (skipped tests carry no id in `-rA`, so they show up as missing). The real-pytest test covers both.
  - Results are parsed from pytest's `-rA` lines and final summary. Limit: that output can be printed by the code under test. On the baseline that's merged target code, and on a lane the acceptance, id and count checks bound what fake output can buy.

## 2026-12-21, v0.4.14
- **Dev lock: the real-pytest contract tests run in CI.** Before this, CI installed only `requirements.lock` (telperion), so every test marked "needs pytest" skipped there. That includes the ones that prove repo config can't hide failures. `requirements-dev.in` is `-r requirements.in` plus `pytest==9.2.0`. `requirements-dev.lock` is generated by `pip-compile --allow-unsafe --generate-hashes --no-emit-index-url --output-file=requirements-dev.lock --strip-extras requirements-dev.in` and gives exact versions and sha256 for pytest, iniconfig, packaging, pluggy, pygments and telperion. CI installs it with `--require-hashes --only-binary=:all:`.
  - `TestDevLock`: the dev lock is generated, every entry is an exact hashed pin, and its telperion version and hashes equal the runtime lock's. Changing one hash fails it.
  - Only Docker tests still skip in CI (7). They need the lane image and run on a Docker host (`FLEET_DOCKER_TESTS=1`).

## 2026-12-21, v0.4.13
- **Pinned runner config files (gates step 6b, item 1).** `fleet/runner_config.py` renders the pytest config a gate runs with from `fleet.toml [gates.pytest]` (`testpaths`, `plugins`, `markers`). The repo's pytest.ini, pyproject.toml, setup.cfg and tox.ini are never read.
  - The text is deterministic. `pin(state_dir, gate)` writes it content-addressed and read-only to `<state>/runner-configs/<sha256>.ini`, and re-verifies it on every use: a writable, modified or symlinked file raises.
  - The gate container mounts it read-only at `/fleet/pytest.ini`. `gate_argv(..., ro_files=...)` refuses any read-only mount under `/work`, where lane code could shadow it.
  - Telperion enforces it: `pinned_hashes(cfg)` goes to `TruthStore(pinned_runner_configs=...)`, and a behavioral fact recorded from any other config text gets `UnpinnedRunnerError`.
  - Values are validated before they reach the ini. A newline in a marker or testpath could add an `addopts =` line to fleet's own config, so markers are one printable line, testpaths are plain relative paths, and plugins are dotted names. `[gates.pytest]` goes into the policy hash, and an empty table keeps the old hash.
  - Real-pytest test: pytest.ini, pyproject.toml, setup.cfg and tox.ini in the repo each try to hide a failing test or redirect testpaths to a decoy. Under the pinned config, the failure is reported and the decoy isn't collected. Without the pinned config, the same pytest.ini deselects the failure (exit 5).

## 2026-12-21, v0.4.12
- **Fleet's own dependencies are hash-locked.** Fleet demands hashed lockfiles from every repo it builds, but v0.4.11 installed `telperion==0.1.*` unlocked. `requirements.lock` now pins `telperion==0.1.0` with the sha256 of both PyPI files. CI installs only from it (`--require-hashes --only-binary=:all:`) and runs fleet from the tree, so no build backend is fetched unlocked either.
  - `pyproject.toml` keeps the range `telperion==0.1.*` for anyone installing fleet as a package. The lock is what fleet's own CI and lanes use.
  - `test_lockfile_is_exact_hashed_and_installed`: the lock must name exactly telperion at an exact 0.1.x with at least one sha256, matching the installed version. `test_declared_pin` reads pyproject.toml directly, since fleet itself is no longer pip-installed in CI.
  - The lock is generated, never hand-written: `requirements.in` names the exact approved release, and `pip-compile --allow-unsafe --generate-hashes --no-emit-index-url --output-file=requirements.lock --strip-extras requirements.in` (pip-tools 7.7.0) writes it with the sha256 of both PyPI files; the command is in the lock's header. A test checks the header, that requirements.in pins the same version, and that the installed version matches.
  - Bumping Telperion: release it (your approval), change the version in requirements.in, rerun the command, and open a PR.

## 2026-12-21, v0.4.11
- **`truths` moved out to Telperion; fleet pins the release.** `telperion==0.1.*` is fleet's only dependency (new pyproject.toml). Fleet code imports `telperion` directly. `truths/` is now a pure alias shim (`truths.X is telperion.X`) that emits a DeprecationWarning, kept for one version.
  - Why pin a release: fleet seals its gate evidence with Telperion, and fleet builds Telperion. If fleet imported a Telperion working copy, a lane editing Telperion would be editing the code that judges its own work. Fleet moves to a newer Telperion only after it's released and a human bumps the pin.
  - `tests/contract/test_telperion_pin.py` fails when the installed telperion isn't 0.1.x, is a dev build, is editable or installed from a local path, or is imported from anywhere but its installed files (a copy in the repo or a checkout on sys.path). It also fails if the shim stops being a pure alias or holds code, or if the pinned release can't read the golden database written by truths v0.4.9.
  - The boundary test that keeps gate modules off the adapters now locates `telperion.api` through the import system, since it's no longer in the repo.
  - CI installs fleet (and so telperion from PyPI) before running the tests.
  - Review fixes (CodeRabbit, PR #1): the version check accepts only a final release (`^0.1.\d+$`, so no dev, a/b/rc, post or local builds). `direct_url.json` must be absent, so any direct-URL install (editable, local path, git, https archive) fails. A repo-local `.venv` is allowed, but a `telperion/` copy in the tree is not. The adapter-boundary scan reads `fleet.*` from the repo tree, never an installed copy.
  - Known gap, closed by v0.4.12's lockfile: the `0.1.*` range alone would let a newly published 0.1.x be adopted without a fleet change. The lock pins the exact approved release by hash.

## 2026-12-21, v0.4.10
- **`fleet status` shows fresh input, cached input and output as separate columns, never one sum.** In v0.4.9, TOK/MERGED summed input (cache included) and output. Cached input is billed at a fraction of fresh input, and Claude agent loops are mostly cache reads, so the sum made Claude look several times more expensive than it is. `cost_by_tier` adds `fresh_input_tokens` and `fresh_input_per_merged_mission`, `cached_input_per_merged_mission` and `output_per_merged_mission`, per tier and in total. `tokens_per_merged_mission` stays in the data for compatibility but is no longer displayed.

## 2026-12-20, v0.4.9
- **Token counts normalized across vendors.** Anthropic's `usage.input_tokens` is only the uncached remainder: cache writes and reads are separate fields. In a Claude Code loop most of the prompt is cache reads, so v0.4.8's "compare tiers by tokens" made Claude look 10-100x cheaper than Codex or Gemini, which count cached tokens inside the prompt total.
  - `AdapterResult.input_tokens` is now every prompt token read, for every CLI. For Claude that's input + cache_creation + cache_read.
  - New field `cached_input_tokens`, and `cost_by_tier` sums it.
  - Codex's `cached_input_tokens` comes from its JSON. Gemini's `tokens.cached` field name is unverified until a signed-in run.

## 2026-12-20, v0.4.8
- **Skipped install scripts need evidence.** In v0.4.7, a lane that added any package with an install script (esbuild is enough) turned every new failure into `env_failure`, dodging attempts. Now every new failure's output must name one of those packages next to a missing-module, missing-binary or native-build error; otherwise it's `gate_failed`. A lane can still fake that output, but the result is a human review, never a pass.
- **Cost per merged mission counts all spend.** v0.4.6 counted only runs on missions that merged, so spend on abandoned work vanished and scouting looked cheaper than it is. Now: total spend per tier / merged missions, with tokens per merged mission and cost coverage (`runs_with_cost` of `runs`) beside it, because Codex and Gemini report no cost and Claude's is an estimate.

## 2026-12-20, v0.4.7
- **Pytest `--rootdir` pinned to the work tree.** With `-c`, pytest 9.2.0 sets rootdir to the config file's folder. Node ids then become `../fleet/test_a.py::test_a`, and `tests/test_a.py` and `other/test_a.py` share one id, so a baseline red in one excuses a break in the other. A contract test runs real pytest to check it.
- **Plugin autoload off in gates** (`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, `PYTEST_ADDOPTS`/`PYTEST_PLUGINS` blanked). Any installed package can register a pytest11 plugin that rewrites results. Repos name the plugins they need, and fleet loads them with `-p`.
- **Pre-existing reds pass; acceptance failures are always the lane's.** This replaces the v0.4.6 rule that lane failures which are all red on the baseline go to `env_failure`:
  - Under that rule, a repo with one known-red test sent every mission to a human.
  - Acceptance tests are red on the baseline by construction, so they would have excused a lane that never built the feature.
  - `env_failure` now means the baseline couldn't run, or skipped install scripts.

## 2026-12-20, v0.4.6
- **New event `env_failure` (checking → blocked_human, resumes at checking).** A gate failure that also fails on the baseline, or that follows a skipped install script the lane introduced, is the environment's fault. Before this, the only choices were `gate_failed` (burns an attempt and blames the lane) or `infra_error` (rebuilds from scratch). Matrix grows to 13 × 28 = 364 pairs, 45 edges.
- **Model tiers (SPEC 5.3).** `[assets.<name>.models]` (scout/build/strong) and `[routing]` added to `fleet.toml`. Additive: both enter the policy hash only when set, so existing configs keep their hash. Routing is fixed rules, keeping the v1 non-goal of no LLM dispatcher.
- **`Role` moved to `fleet/roles.py`** (re-exported from `fleet.adapters.base`), so gate and merge modules can name a role without loading every CLI adapter.
- **pip `--no-deps` only with hashed requirements.** Unhashed requirements (when allowed) don't pin transitive dependencies.
- **Explorer subagent ships unverified** (`EXPLORER_VERIFIED = False`) and off by default (`explorer_model=None`) until checked against the real CLI.
