# Decisions

The spec is frozen; every change gets an entry here.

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
