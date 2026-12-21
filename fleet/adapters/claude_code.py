"""Claude Code adapter: `claude -p --output-format stream-json --verbose`.

Verified against Claude Code 2.1.353 `--help` and the headless/Agent SDK docs (2026-12-20):
- stream-json gives `system/init` (claude_code_version, model), `system/api_retry`
  (error category, error_status, usage_limit.resets_at) and a final `result`
  (is_error, subtype, api_error_status, total_cost_usd, usage, modelUsage, session_id).
- An API error (failed sign-in, rate limit) sets `is_error: true` while `subtype` stays
  "success", so is_error decides, never the result text.
- The prompt goes over stdin, never argv (128 KB per-argument limit on Linux; `ps` visibility).
- No `--bare`: bare mode ignores the claude.ai subscription login. Instead
  `--setting-sources user` skips project/local settings (and their hooks) and
  `--strict-mcp-config` skips the repo's .mcp.json, which bare mode would otherwise do for us.
"""

from __future__ import annotations

import time
from typing import Any

from fleet.adapters.base import AdapterResult, Outcome, Request, Role, as_int, json_lines, sha256

AUTH_CATEGORIES = {"authentication_failed", "oauth_org_not_allowed", "account_on_hold", "no_credential"}
QUOTA_CATEGORIES = {"billing_error"}
SUBTYPE_OUTCOMES = {
    "error_max_turns": Outcome.TURN_LIMIT,
    "error_max_budget_usd": Outcome.BUDGET_EXCEEDED,
    "error_max_structured_output_retries": Outcome.API_ERROR,
    "error_during_execution": Outcome.API_ERROR,
}


class ClaudeCodeAdapter:
    cli = "claude"
    vendor = "anthropic"
    # Never forward an API key: if ANTHROPIC_API_KEY is set, Claude Code bills the API
    # instead of the subscription the asset was configured for.
    env_denylist = frozenset({"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"})
    # Prompt on stdin: Linux caps one argv string at 128 KB (MAX_ARG_STRLEN), and a review
    # prompt (mission + diff + truths slice) can pass that. Also keeps prompts out of `ps`.
    # Checked on 2.1.353: a 200 KB stdin prompt gets past argument parsing.
    prompt_via_stdin = True

    def argv(self, req: Request) -> list[str]:
        args = [self.cli, "-p", "--output-format", "stream-json", "--verbose",
                "--model", req.model,
                "--setting-sources", "user",
                "--strict-mcp-config",
                "--permission-prompts", "none"]
        if req.role is Role.REVIEW:
            args += ["--permission-mode", "plan"]
        else:
            args += ["--permission-mode", "acceptEdits"]
            if req.sandboxed:  # shell only inside the lane container
                args += ["--allowedTools", "Bash"]
        if req.max_budget_usd is not None:
            args += ["--max-budget-usd", f"{req.max_budget_usd:.2f}"]
        return args

    def parse(self, stdout: str, stderr: str, exit_code: int | None, duration_ms: int,
              timed_out: bool, probed_version: str, requested_model: str, now: float | None = None) -> AdapterResult:
        events = json_lines(stdout)
        init: dict[str, Any] = next((e for e in events if e.get("type") == "system" and e.get("subtype") == "init"), {})
        retries = [e for e in events if e.get("type") == "system" and e.get("subtype") == "api_retry"]
        results = [e for e in events if e.get("type") == "result"]
        result = results[-1] if results else None

        version = init.get("claude_code_version") or probed_version
        model_ids = tuple(sorted((result or {}).get("modelUsage", {}) or {}))
        model = init.get("model") or (model_ids[0] if model_ids else requested_model)
        source = "reported" if (init.get("model") or model_ids) else "requested"
        base = dict(cli=self.cli, vendor=self.vendor, cli_version=version, model_id=model, model_source=source,
                    model_ids=model_ids or ((model,) if source == "reported" else ()), exit_code=exit_code,
                    duration_ms=duration_ms, stdout_hash=sha256(stdout), stderr_hash=sha256(stderr),
                    session_id=(result or init).get("session_id"))

        if result is None:
            if timed_out:
                return AdapterResult(outcome=Outcome.TIMEOUT, text="", classified_from="process", **base)
            outcome = Outcome.MALFORMED if stdout.strip() and not events else Outcome.CRASHED
            return AdapterResult(outcome=outcome, text="", classified_from="process",
                                 error_detail=(stderr.strip().splitlines() or [""])[-1][:500] or None, **base)

        usage = result.get("usage") or {}
        raw_in = as_int(usage.get("input_tokens"))
        c_write, c_read = as_int(usage.get("cache_creation_input_tokens")), as_int(usage.get("cache_read_input_tokens"))
        # Anthropic's input_tokens is only the uncached remainder; in an agent loop most of the
        # prompt is cache reads, so input_tokens alone undercounts by 10-100x.
        total_in = None if raw_in is None and c_write is None and c_read is None else (raw_in or 0) + (c_write or 0) + (c_read or 0)
        common = dict(text=result.get("result") or "", input_tokens=total_in, cached_input_tokens=c_read,
                      output_tokens=as_int(usage.get("output_tokens")),
                      cost_usd=result.get("total_cost_usd") if isinstance(result.get("total_cost_usd"), (int, float)) else None)

        subtype = result.get("subtype")
        if subtype in SUBTYPE_OUTCOMES:
            errs = result.get("errors") or []
            return AdapterResult(outcome=SUBTYPE_OUTCOMES[subtype], error_detail="; ".join(map(str, errs))[:500] or subtype,
                                 **common, **base)
        if not result.get("is_error"):
            return AdapterResult(outcome=Outcome.OK, **common, **base)

        # is_error with subtype "success": an API error ended the run.
        # Category, most specific first: the result's api_error, then the last assistant
        # api-error message (seen on 2.1.353: error="authentication_failed", api_error="no_credential"),
        # then the last api_retry event.
        last_retry = retries[-1] if retries else {}
        api_msgs = [e for e in events if e.get("type") == "assistant" and e.get("is_api_error_message")]
        status = as_int(result.get("api_error_status")) or as_int(last_retry.get("error_status"))
        categories = {c for c in (result.get("api_error"), (api_msgs[-1] if api_msgs else {}).get("error"),
                                  last_retry.get("error")) if isinstance(c, str)}
        category = next((c for c in (result.get("api_error"), (api_msgs[-1] if api_msgs else {}).get("error"),
                                     last_retry.get("error")) if isinstance(c, str)), None)
        retry_after = None
        outcome = Outcome.API_ERROR
        usage_limit = last_retry.get("usage_limit")
        if isinstance(usage_limit, dict) and isinstance(usage_limit.get("resets_at"), (int, float)):
            outcome = Outcome.QUOTA_EXHAUSTED
            retry_after = max(0.0, usage_limit["resets_at"] - (now if now is not None else time.time()))
        elif categories & AUTH_CATEGORIES or status in (401, 403):
            outcome = Outcome.AUTH_FAILED
        elif categories & QUOTA_CATEGORIES:
            outcome = Outcome.QUOTA_EXHAUSTED
        elif "rate_limit" in categories or status == 429:
            outcome = Outcome.RATE_LIMITED
            delay = as_int(last_retry.get("retry_delay_ms"))
            retry_after = delay / 1000 if delay is not None else None
        elif categories & {"invalid_request", "model_not_found"} or status == 400:
            outcome = Outcome.BAD_REQUEST
        detail = f"status={status} category={category}" if (status or category) else (common["text"][:200] or None)
        return AdapterResult(outcome=outcome, retry_after_s=retry_after, error_detail=detail, **common, **base)
