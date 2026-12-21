"""Codex adapter: `codex exec --json`.

Verified against codex-cli 0.179.0 `exec --help` and the non-interactive docs (2026-12-20):
- JSONL events: thread.started (thread_id), turn.completed (usage), turn.failed (error),
  error, item.completed (agent_message text).
- The stream does not report the model, so model_source is "requested" (our explicit -m).
- `--ephemeral`: no session files. No `--trust`: project config and project MCP servers only
  load for trusted projects, and a lane clone is never trusted.
- Prompt goes over stdin (`exec -`), so it never shows in `ps` and can't be parsed as a flag.
- Failures carry only a message string, so classification reads error *events* only
  (classified_from = error_event_text), never the agent's answer.
"""

from __future__ import annotations

import re

from fleet.adapters.base import AdapterResult, Outcome, Request, Role, as_int, json_lines, sha256

RE_QUOTA = re.compile(r"usage limit|quota|insufficient_quota|plan limit", re.I)
RE_RATE = re.compile(r"\b429\b|rate.?limit|too many requests", re.I)
RE_AUTH = re.compile(r"\b401\b|\b403\b|unauthori[sz]ed|not logged in|login|auth", re.I)
RE_RETRY = re.compile(r"try again in\s+(?:(\d+)\s*h(?:ours?)?)?\s*(?:(\d+)\s*m(?:in(?:utes?)?)?)?\s*(?:(\d+)\s*s)?", re.I)


class CodexAdapter:
    cli = "codex"
    vendor = "openai"
    env_denylist = frozenset({"OPENAI_API_KEY", "CODEX_API_KEY"})
    prompt_via_stdin = True

    def argv(self, req: Request) -> list[str]:
        sandbox = "read-only" if req.role is Role.REVIEW else "workspace-write"
        return [self.cli, "exec", "--json", "--ephemeral", "-m", req.model, "--sandbox", sandbox,
                "-C", req.workdir, "-"]

    def parse(self, stdout: str, stderr: str, exit_code: int | None, duration_ms: int,
              timed_out: bool, probed_version: str, requested_model: str, now: float | None = None) -> AdapterResult:
        events = json_lines(stdout)
        thread = next((e.get("thread_id") for e in events if e.get("type") == "thread.started"), None)
        messages = [e["item"].get("text", "") for e in events
                    if e.get("type") == "item.completed" and isinstance(e.get("item"), dict)
                    and e["item"].get("type") == "agent_message"]
        completed = [e for e in events if e.get("type") == "turn.completed"]
        failures = [e for e in events if e.get("type") in ("turn.failed", "error")]
        in_tok = sum(as_int((e.get("usage") or {}).get("input_tokens")) or 0 for e in completed) or None
        out_tok = sum(as_int((e.get("usage") or {}).get("output_tokens")) or 0 for e in completed) or None
        cached = sum(as_int((e.get("usage") or {}).get("cached_input_tokens")) or 0 for e in completed) or None  # inside input_tokens
        base = dict(cli=self.cli, vendor=self.vendor, cli_version=probed_version, model_id=requested_model,
                    model_source="requested", exit_code=exit_code, duration_ms=duration_ms, session_id=thread,
                    stdout_hash=sha256(stdout), stderr_hash=sha256(stderr), text=messages[-1] if messages else "",
                    input_tokens=in_tok, output_tokens=out_tok, cached_input_tokens=cached)

        if timed_out:
            return AdapterResult(outcome=Outcome.TIMEOUT, classified_from="process", **base)
        if failures:
            last = failures[-1]
            msg = str((last.get("error") or {}).get("message") if isinstance(last.get("error"), dict)
                      else last.get("message") or "")
            outcome, retry = Outcome.API_ERROR, None
            if RE_QUOTA.search(msg):
                outcome = Outcome.QUOTA_EXHAUSTED
            elif RE_RATE.search(msg):
                outcome = Outcome.RATE_LIMITED
            elif RE_AUTH.search(msg):
                outcome = Outcome.AUTH_FAILED
            m = RE_RETRY.search(msg)
            if m and any(m.groups()):
                h, mi, s = (int(x) if x else 0 for x in m.groups())
                retry = float(h * 3600 + mi * 60 + s)
            return AdapterResult(outcome=outcome, retry_after_s=retry, error_detail=msg[:500],
                                 classified_from="error_event_text", **base)
        if completed and exit_code == 0:
            return AdapterResult(outcome=Outcome.OK, **base)
        if not events:
            # Startup failures go to stderr before any JSON (seen on 0.179.0:
            # "Error: Not logged in. Run `codex login` or set CODEX_API_KEY.").
            err_line = next((l for l in reversed(stderr.strip().splitlines()) if l.startswith("Error:")), "")
            outcome = Outcome.MALFORMED if stdout.strip() else Outcome.CRASHED
            if exit_code == 2:
                outcome = Outcome.BAD_REQUEST  # clap usage error
            elif err_line and RE_AUTH.search(err_line):
                outcome = Outcome.AUTH_FAILED
            if err_line:
                return AdapterResult(outcome=outcome, classified_from="error_event_text",
                                     error_detail=err_line[:500], **base)
            return AdapterResult(outcome=outcome, classified_from="exit_code",
                                 error_detail=(stderr.strip().splitlines() or [""])[-1][:500] or None, **base)
        return AdapterResult(outcome=Outcome.CRASHED, classified_from="process",
                             error_detail="stream ended without turn.completed", **base)
