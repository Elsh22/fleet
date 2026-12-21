"""Gemini CLI adapter: `gemini --output-format json`, prompt on stdin.

Verified against Gemini CLI 0.74.1 `--help` and docs/cli/headless.md (2026-12-20):
- JSON output: {response, stats, error?}; stats carries per-model token usage, so the model
  id is reported (stats.models keys).
- Exit codes: 0 ok, 1 general/API error, 42 input error, 53 turn limit. Also seen on 0.74.1:
  41 for missing auth, with the JSON error object written to *stderr*, not stdout.
- In an untrusted folder Gemini silently overrides --approval-mode back to "default"
  (stderr: 'Approval mode overridden to "default" ...'). Inside the sandboxed lane we pass
  `--skip-trust` so the mode holds (`.gemini/**` is a protected path, so a lane can't plant
  settings). Outside a sandbox we don't, and the result is flagged approval_mode_overridden:
  review isolation must then come from a read-only mount, not from the CLI.
- The prompt goes over stdin (non-TTY stdin runs headless), never argv: Linux caps one
  argument at 128 KB, and stdin keeps prompts out of `ps`.
- Review runs use `--approval-mode plan` (read-only). Build runs use `yolo` only inside the
  sandboxed lane container, `auto_edit` otherwise.
"""

from __future__ import annotations

from fleet.adapters.base import AdapterResult, Outcome, Request, Role, as_int, last_json_object, sha256


class GeminiAdapter:
    cli = "gemini"
    vendor = "google"
    env_denylist = frozenset({"GEMINI_API_KEY", "GOOGLE_API_KEY"})
    prompt_via_stdin = True  # non-TTY stdin runs headless; checked on 0.74.1 with a 200 KB prompt

    def argv(self, req: Request) -> list[str]:
        if req.role is Role.REVIEW:
            mode = "plan"
        else:
            mode = "yolo" if req.sandboxed else "auto_edit"
        trust = ["--skip-trust"] if req.sandboxed else []
        return [self.cli, "--output-format", "json", "--model", req.model, "--approval-mode", mode, *trust]

    def parse(self, stdout: str, stderr: str, exit_code: int | None, duration_ms: int,
              timed_out: bool, probed_version: str, requested_model: str, now: float | None = None) -> AdapterResult:
        obj = last_json_object(stdout)
        if obj is None:
            obj = last_json_object(stderr)
        overridden = "Approval mode overridden" in stderr
        stats = (obj or {}).get("stats") or {}
        models = stats.get("models") if isinstance(stats.get("models"), dict) else {}
        model_ids = tuple(sorted(models))
        in_tok = out_tok = cached = None
        for m in models.values():
            tokens = (m or {}).get("tokens") or {}
            p, c = as_int(tokens.get("prompt")), as_int(tokens.get("candidates"))
            ca = as_int(tokens.get("cached"))  # inside prompt
            cached = (cached or 0) + ca if ca is not None else cached
            in_tok = (in_tok or 0) + (p or 0) if p is not None else in_tok
            out_tok = (out_tok or 0) + (c or 0) if c is not None else out_tok
        base = dict(cli=self.cli, vendor=self.vendor, cli_version=probed_version,
                    model_id=model_ids[0] if model_ids else requested_model,
                    model_source="reported" if model_ids else "requested", model_ids=model_ids,
                    exit_code=exit_code, duration_ms=duration_ms, stdout_hash=sha256(stdout), stderr_hash=sha256(stderr),
                    session_id=(obj or {}).get("session_id"), input_tokens=in_tok, output_tokens=out_tok,
                    cached_input_tokens=cached,
                    text=str((obj or {}).get("response") or ""),
                    extras={"approval_mode_overridden": True} if overridden else {})

        if timed_out:
            return AdapterResult(outcome=Outcome.TIMEOUT, classified_from="process", **base)
        err = (obj or {}).get("error")
        if isinstance(err, dict):
            code = as_int(err.get("code"))
            etype = str(err.get("type") or "")
            outcome = Outcome.API_ERROR
            if code == 429:
                outcome = Outcome.RATE_LIMITED
            elif code in (401, 403, 41) or exit_code == 41:
                outcome = Outcome.AUTH_FAILED
            elif code == 400 or exit_code == 42:
                outcome = Outcome.BAD_REQUEST
            elif exit_code == 53:
                outcome = Outcome.TURN_LIMIT
            return AdapterResult(outcome=outcome, error_detail=f"{etype} {code}: {err.get('message', '')}"[:500], **base)
        if exit_code == 41:
            return AdapterResult(outcome=Outcome.AUTH_FAILED, classified_from="exit_code", **base)
        if exit_code == 53:
            return AdapterResult(outcome=Outcome.TURN_LIMIT, classified_from="exit_code", **base)
        if exit_code == 42:
            return AdapterResult(outcome=Outcome.BAD_REQUEST, classified_from="exit_code", **base)
        if obj is None:
            outcome = Outcome.MALFORMED if stdout.strip() else Outcome.CRASHED
            return AdapterResult(outcome=outcome, classified_from="process",
                                 error_detail=(stderr.strip().splitlines() or [""])[-1][:500] or None, **base)
        if exit_code == 0:
            return AdapterResult(outcome=Outcome.OK, **base)
        return AdapterResult(outcome=Outcome.API_ERROR, classified_from="exit_code", **base)
