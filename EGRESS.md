# Egress hosts per CLI

Fill this in with `python3 -m fleet.egress probe` while signed in. Exact hosts only. A
host goes into `fleet.toml` only after it shows up in a signed-in run that did real work.

## Measured signed out (fleet sandbox, 2026-12-20)
| CLI | Version | Hosts contacted | Exit |
|---|---|---|---|
| claude | 2.1.353 | api.anthropic.com | 1 (not logged in) |
| codex | codex-cli 0.179.0 | ab.chatgpt.com, github.com | 1 (not logged in) |
| gemini | 0.74.1 | none | 41 (no auth method) |

Codex's two hosts look like analytics and a version check. Neither belongs on a lane allowlist
unless a signed-in run proves the CLI needs it.

## Measured signed in (macOS, claude, first of two runs)
14 hosts. Only `api.anthropic.com` belongs on the allowlist. The other 13 look like your own setup, not the
CLI: MCP servers (Atlassian, Datadog, GitHub Copilot, GitKraken, Linear, Notion, PagerDuty, Slack,
`mcp-proxy.anthropic.com`), telemetry, and `registry.npmjs.org`. Lanes load none of your settings or MCP
servers. Not yet confirmed by a signed-in run inside a lane.

## Run on your Mac (signed in), in a scratch git repo with a small Python file
Each command makes the CLI read a file and run one shell command, because some hosts only
show up on tool use.

    python3 -m fleet.egress probe --out claude-1.json -- claude -p "Read app.py, run 'python3 app.py', and tell me the output" --output-format json --permission-mode acceptEdits --allowedTools Bash
    python3 -m fleet.egress probe --out codex-1.json  -- codex exec --json --ephemeral --sandbox workspace-write "Read app.py, run 'python3 app.py', and tell me the output"
    echo "Read app.py, run 'python3 app.py', and tell me the output" | python3 -m fleet.egress probe --out gemini-1.json -- gemini --output-format json --approval-mode yolo --skip-trust

Run the set twice, a day apart, so the login token actually refreshes between runs (refresh
hosts differ). Send me the JSON files and I'll set the allowlists. The probe only sees
traffic that honors HTTPS_PROXY. In step 5's lane network there is no other route out, so
a host the probe missed shows up as a blocked connection, not as a silent leak.
