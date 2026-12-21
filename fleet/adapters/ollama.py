"""Local model adapter (Ollama HTTP API), review-only.

The local model is the "second vendor" that lets a one-subscription setup reach L2.
It is not an agent (it can't edit files or run commands), so it only serves Role.REVIEW.
It talks JSON over loopback: POST /api/generate (stream=false) returns model, response,
prompt_eval_count, eval_count, done_reason; GET /api/version returns the server version.
Shaped from Ollama's API docs; not yet run against a real server.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from fleet.adapters.base import AdapterResult, Outcome, Request, Role, as_int, sha256

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class OllamaAdapter:
    cli = "ollama"
    vendor = "local"

    def __init__(self, base_url: str = "http://127.0.0.1:11434"):
        host = urlparse(base_url).hostname
        if host not in LOOPBACK:
            raise ValueError("the local adapter only talks to a loopback Ollama; a remote one is another vendor")
        self.base_url = base_url.rstrip("/")
        # Loopback never goes through HTTP(S)_PROXY, even when the environment sets one.
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

    def _get(self, path: str, timeout: float) -> dict:
        with self._open(self.base_url + path, timeout=timeout) as r:
            return json.loads(r.read().decode())

    def version(self) -> str:
        try:
            return "ollama " + str(self._get("/api/version", 5).get("version", "unknown"))
        except (OSError, ValueError):
            return "unknown"

    def call(self, req: Request) -> AdapterResult:
        if req.role is not Role.REVIEW:
            raise ValueError("the local model is review-only")
        version = self.version()
        body = json.dumps({"model": req.model, "prompt": req.prompt, "stream": False}).encode()
        t0 = time.monotonic()
        base = dict(cli=self.cli, vendor=self.vendor, cli_version=version, exit_code=None, stderr_hash=sha256(""))
        try:
            rq = urllib.request.Request(self.base_url + "/api/generate", data=body,
                                        headers={"Content-Type": "application/json"})
            with self._open(rq, timeout=req.timeout_s) as r:
                raw = r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            outcome = Outcome.BAD_REQUEST if e.code in (400, 404) else Outcome.API_ERROR
            return AdapterResult(outcome=outcome, text="", model_id=req.model, model_source="requested",
                                 duration_ms=int((time.monotonic() - t0) * 1000), stdout_hash=sha256(raw),
                                 error_detail=f"HTTP {e.code}: {raw[:300]}", **base)
        except TimeoutError:
            return AdapterResult(outcome=Outcome.TIMEOUT, text="", model_id=req.model, model_source="requested",
                                 duration_ms=int((time.monotonic() - t0) * 1000), stdout_hash=sha256(""),
                                 classified_from="process", **base)
        except OSError as e:
            return AdapterResult(outcome=Outcome.API_ERROR, text="", model_id=req.model, model_source="requested",
                                 duration_ms=int((time.monotonic() - t0) * 1000), stdout_hash=sha256(""),
                                 error_detail=str(e)[:300], classified_from="process", **base)
        duration = int((time.monotonic() - t0) * 1000)
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            obj = None
        if not isinstance(obj, dict) or "response" not in obj:
            return AdapterResult(outcome=Outcome.MALFORMED, text="", model_id=req.model, model_source="requested",
                                 duration_ms=duration, stdout_hash=sha256(raw), **base)
        model = obj.get("model") or req.model
        return AdapterResult(outcome=Outcome.OK, text=str(obj["response"]), model_id=model,
                             model_source="reported" if obj.get("model") else "requested",
                             model_ids=(model,), duration_ms=duration, stdout_hash=sha256(raw),
                             input_tokens=as_int(obj.get("prompt_eval_count")), output_tokens=as_int(obj.get("eval_count")),
                             cost_usd=0.0, extras={"done_reason": obj.get("done_reason")}, **base)
