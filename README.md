# fleet (build steps 1-6, model tiers, `fleet run`)

    fleet run mission.toml          # build one mission in a sandbox, gate it, leave a branch fleet/<id>
    fleet run mission.toml --pr     # and push that branch and open a draft PR; you merge

First time: build the lane image (below), `claude setup-token` and export `CLAUDE_CODE_OAUTH_TOKEN`, copy
`fleet.toml.example` to `fleet.toml` in the target repo with `[assets.claude.models]` filled in, and create the
target branch. Without installing fleet, use `python3 -m fleet run`. A mission looks like this:

    id = "upload-retry"
    title = "Retry a failed upload chunk once"
    goal = "When `upload_chunk` gets a 5xx, retry it once, then raise."
    scope = ["app/upload.py", "tests/**"]     # the only paths the lane may change
    acceptance = ["accept_upload.py"]         # pytest files next to this one, red on the target today

Docker Desktop and Colima both work with default settings. Everything mounted lives in `~/.cache/fleet`.

The gate is pytest only for now. The repo needs its pytest in a hashed `requirements*.txt`/`.lock` or in `uv.lock`.

Python 3.11+, standard library plus one dependency: the released `telperion==0.1.*` (the fact layer,
https://github.com/Elsh22/Telperion). No model or network calls.

    python3 -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock   # telperion + pytest, hash-checked (CI uses this)
    # bump: edit requirements.in (and requirements-dev.in), then regenerate both locks with: pip-compile --allow-unsafe --generate-hashes --no-emit-index-url --output-file=requirements.lock --strip-extras requirements.in
    python3 -m unittest discover -s tests/contract -v
    python3 -m fleet.transitions --render-spec          # print SPEC section 5
    python3 -m fleet.transitions --write-spec SPEC.md   # refresh the generated block

fleet/
- transitions.py: states, events, TRANSITIONS, IMPOSSIBLE_REASONS, RESUME_AT
- store.py: one SQLite DB (WAL) with missions, grants, merge_intents, and hash-chained ledger_events
- policy.py: fleet.toml loader, policy hash, hard floor, human-confirmed grants, pure evaluate()
- baseline.py: sealed baseline cache per target commit, and judge() for the baseline-relative gate pass
- runner_config.py: pinned pytest config from fleet.toml [gates.pytest], content-addressed, read-only, pinned in Telperion
- analysis.py: CODEOWNERS and Python import-graph analysis gates (ast, never executes code)
- adapters/: claude_code, codex, gemini, ollama (local, review-only), runner (scrubbed env, process-group timeout)
- adapters/versions.py + events.py: tested CLI versions; AdapterResult -> exit code, event, asset action
- doctor.py: `python3 -m fleet.doctor [--db fleet.db]` (CLI version drift, ledger chain)
- sandbox.py: Docker plan (internal network + egress sidecar, hardening, auth mounts, gates offline)
- bundles.py: in-lane prepare/export scripts; host-side quarantine import and checks
- lane.py: one lane end to end
- mission.py: mission.toml, and the test ids its acceptance files must report
- gate_run.py: the gate for one commit: deps, baseline, repo tests, one flake rerun, quarantine, acceptance, budget
- junit.py: test ids and outcomes from pytest's JUnit XML
- run.py: `fleet run`, from preflight to branch or draft PR
- secrets_scan.py: exact-value and pattern scan of everything leaving a lane
- deps.py: lockfile-only dependency install plans + sealed read-only cache for offline gates
- gates.py: pinned `python -m pytest` argv, injected-test argv (--noconftest), baseline failure routing
- context.py: context pack built without a model (scope files, verified truths, ripgrep hits)
- tiers.py: fixed model-tier routing per phase, scout brief validation
- roles.py: lane roles (kept apart so gate code never imports adapters)
- status.py: `python3 -m fleet.status [--db fleet.db]` (missions, cost per merged mission by tier)
- egress.py: logging/enforcing CONNECT proxy (standalone; the sidecar runs it); `python3 -m fleet.egress probe -- <cmd>` (see EGRESS.md)

truths/: deprecated shim, an alias of `telperion` (removed in a later version)

tests/contract/: test_store, test_scenarios, test_policy, test_truths (pinned telperion + analysis gates), test_telperion_pin, test_runner_config, test_baseline, test_adapters, test_sandbox, test_deps, test_tiers, test_run (fixtures/ holds real CLI output)

Docker integration tests (on the Mac):

    docker build -f docker/lane.Dockerfile -t fleet-lane:1 .
    FLEET_DOCKER_TESTS=1 python3 -m unittest tests.contract.test_sandbox tests.contract.test_deps tests.contract.test_run -v

Works under both `python3 -m unittest discover -s tests/contract` and `pytest tests/contract`.
