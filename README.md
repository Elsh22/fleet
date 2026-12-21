# fleet + truths (build steps 1-5, step 6 item 1, model tiers)

Python 3.11+, standard library + sqlite3 + tomllib only. No model or network calls.

    python3 -m unittest discover -s tests/contract -v
    python3 -m fleet.transitions --render-spec          # print SPEC section 5
    python3 -m fleet.transitions --write-spec SPEC.md   # refresh the generated block

fleet/
- transitions.py: states, events, TRANSITIONS, IMPOSSIBLE_REASONS, RESUME_AT
- store.py: one SQLite DB (WAL) with missions, grants, merge_intents, and hash-chained ledger_events
- policy.py: fleet.toml loader, policy hash, hard floor, human-confirmed grants, pure evaluate()
- analysis.py: CODEOWNERS and Python import-graph analysis gates (ast, never executes code)
- adapters/: claude_code, codex, gemini, ollama (local, review-only), runner (scrubbed env, process-group timeout)
- adapters/versions.py + events.py: tested CLI versions; AdapterResult -> exit code, event, asset action
- doctor.py: `python3 -m fleet.doctor [--db fleet.db]` (CLI version drift, ledger chain)
- sandbox.py: Docker plan (internal network + egress sidecar, hardening, auth mounts, gates offline)
- bundles.py: in-lane prepare/export scripts; host-side quarantine import and checks
- lane.py: one lane end to end
- secrets_scan.py: exact-value and pattern scan of everything leaving a lane
- deps.py: lockfile-only dependency install plans + sealed read-only cache for offline gates
- gates.py: pinned `python -m pytest` argv, injected-test argv (--noconftest), baseline failure routing
- context.py: context pack built without a model (scope files, verified truths, ripgrep hits)
- tiers.py: fixed model-tier routing per phase, scout brief validation
- roles.py: lane roles (kept apart so gate code never imports adapters)
- status.py: `python3 -m fleet.status [--db fleet.db]` (missions, cost per merged mission by tier)
- egress.py: logging/enforcing CONNECT proxy (standalone; the sidecar runs it); `python3 -m fleet.egress probe -- <cmd>` (see EGRESS.md)

truths/ (never imports fleet)
- schema.py: frozen Fact schema v1
- reports.py: GateReport plus an HMAC ReportSigner
- api.py: TruthStore; record() accepts only sealed gate reports

tests/contract/: test_store, test_scenarios, test_policy, test_truths, test_adapters, test_sandbox, test_deps, test_tiers (fixtures/ holds real CLI output)

Docker integration tests (on the Mac):

    docker build -f docker/lane.Dockerfile -t fleet-lane:1 .
    FLEET_DOCKER_TESTS=1 python3 -m unittest tests.contract.test_sandbox tests.contract.test_deps -v

Works under both `python3 -m unittest discover -s tests/contract` and `pytest tests/contract`.
