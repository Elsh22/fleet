"""Contract tests for adapters (step 4) and the egress proxy.

Fixtures named <cli>_<version>_*.* were captured from the real CLIs (claude 2.1.353,
codex-cli 0.179.0, gemini 0.74.1) running unauthenticated on 2026-12-20. The others are
shaped from each CLI's documented JSON schema.
"""

from __future__ import annotations

import json
import os
import socket
import stat
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path

from fleet.adapters import ClaudeCodeAdapter, CodexAdapter, GeminiAdapter, OllamaAdapter, Outcome, Request, Role, disposition, run
from fleet.adapters.base import AdapterResult
from fleet.doctor import check_cli_versions
from fleet.adapters.runner import build_env
from fleet.egress import EgressProxy

FIX = Path(__file__).parent / "fixtures"
CLAUDE, CODEX, GEMINI = ClaudeCodeAdapter(), CodexAdapter(), GeminiAdapter()
SCARY = ["429 Too Many Requests", "rate limit exceeded", "401 Unauthorized", "usage limit reached",
         "quota exceeded", "Not logged in", "overloaded_error", "Error: try again in 2h"]


def jl(*objs) -> str:
    return "\n".join(json.dumps(o) for o in objs) + "\n"


def claude_ok(text="done", **result_extra) -> str:
    return jl({"type": "system", "subtype": "init", "session_id": "s1", "model": "claude-sonnet-5-5",
               "claude_code_version": "2.1.353"},
              {"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}},
              {"type": "result", "subtype": "success", "is_error": False, "result": text, "session_id": "s1",
               "total_cost_usd": 0.0123, "usage": {"input_tokens": 1200, "output_tokens": 340},
               "modelUsage": {"claude-sonnet-5-5": {}, "claude-haiku-5": {}}, **result_extra})


def codex_ok(text="done") -> str:
    return jl({"type": "thread.started", "thread_id": "t1"}, {"type": "turn.started"},
              {"type": "item.completed", "item": {"id": "i1", "type": "agent_message", "text": text}},
              {"type": "turn.completed", "usage": {"input_tokens": 900, "cached_input_tokens": 800, "output_tokens": 50}})


def gemini_ok(text="done") -> str:
    return json.dumps({"session_id": "g1", "response": text,
                       "stats": {"models": {"gemini-2.5-pro": {"tokens": {"prompt": 700, "candidates": 40}}}}}, indent=2)


def parse(adapter, stdout="", stderr="", code=0, timed_out=False, model="m-requested"):
    return adapter.parse(stdout, stderr, code, 10, timed_out, "probed 1.0", model, now=1_000.0)


class TestRealFixtures(unittest.TestCase):
    def test_claude_not_logged_in(self):
        r = parse(CLAUDE, (FIX / "claude_2.1.353_not_logged_in.stream.jsonl").read_text(), code=1)
        self.assertEqual(r.outcome, Outcome.AUTH_FAILED)
        self.assertEqual((r.cli_version, r.model_id, r.model_source), ("2.1.353", "claude-sonnet-5-5", "reported"))
        self.assertTrue(r.needs_human)

    def test_codex_not_logged_in(self):
        r = parse(CODEX, "", (FIX / "codex_0.179.0_not_logged_in.stderr").read_text(), code=1)
        self.assertEqual(r.outcome, Outcome.AUTH_FAILED)
        self.assertEqual(r.model_source, "requested")

    def test_gemini_no_auth_json_on_stderr_and_trust_override(self):
        r = parse(GEMINI, "", (FIX / "gemini_0.74.1_no_auth.stderr").read_text(), code=41)
        self.assertEqual(r.outcome, Outcome.AUTH_FAILED)
        self.assertTrue(r.extras.get("approval_mode_overridden"))
        r2 = parse(GEMINI, "", (FIX / "gemini_0.74.1_no_auth_skip_trust.stderr").read_text(), code=41)
        self.assertEqual(r2.outcome, Outcome.AUTH_FAILED)
        self.assertFalse(r2.extras.get("approval_mode_overridden"))


class TestAnswerTextNeverClassifies(unittest.TestCase):
    """The '429 mentioned in a successful answer' contract, for every adapter and many words."""

    def test_success_mentioning_errors_is_ok(self):
        for word in SCARY:
            with self.subTest(word=word):
                self.assertEqual(parse(CLAUDE, claude_ok(f"Fixed it. The {word} handler now backs off.")).outcome, Outcome.OK)
                self.assertEqual(parse(CODEX, codex_ok(f"Handled {word}.")).outcome, Outcome.OK)
                self.assertEqual(parse(GEMINI, gemini_ok(f"Handled {word}.")).outcome, Outcome.OK)

    def test_stderr_noise_on_success_is_ok(self):
        self.assertEqual(parse(CODEX, codex_ok(), "WARN 429 from telemetry, ignoring").outcome, Outcome.OK)
        self.assertEqual(parse(GEMINI, gemini_ok(), "Error: rate limit on update check").outcome, Outcome.OK)


class TestClaude(unittest.TestCase):
    def test_ok_records_version_models_usage(self):
        r = parse(CLAUDE, claude_ok())
        self.assertEqual((r.outcome, r.cli_version, r.model_id), (Outcome.OK, "2.1.353", "claude-sonnet-5-5"))
        self.assertEqual(r.model_ids, ("claude-haiku-5", "claude-sonnet-5-5"))
        self.assertEqual((r.input_tokens, r.output_tokens, r.cost_usd, r.session_id), (1200, 340, 0.0123, "s1"))

    def test_rate_limit_from_retry_events(self):
        out = jl({"type": "system", "subtype": "init", "model": "claude-sonnet-5-5", "claude_code_version": "2.1.353"},
                 {"type": "system", "subtype": "api_retry", "attempt": 3, "max_retries": 3, "retry_delay_ms": 30000,
                  "error_status": 429, "error": "rate_limit"},
                 {"type": "result", "subtype": "success", "is_error": True, "result": "API Error", "modelUsage": {}})
        r = parse(CLAUDE, out, code=1)
        self.assertEqual((r.outcome, r.retry_after_s), (Outcome.RATE_LIMITED, 30.0))
        self.assertTrue(r.infra)

    def test_claude_input_tokens_include_cache(self):
        out = jl({"type": "system", "subtype": "init", "model": "claude-sonnet-4-5", "claude_code_version": "2.1.353"},
                 {"type": "result", "subtype": "success", "is_error": False, "result": "ok",
                  "usage": {"input_tokens": 12, "cache_creation_input_tokens": 3_000, "cache_read_input_tokens": 85_000,
                            "output_tokens": 900}})
        r = ClaudeCodeAdapter().parse(out, "", 0, 10, False, "2.1.353", "sonnet")
        self.assertEqual((r.input_tokens, r.cached_input_tokens, r.output_tokens), (88_012, 85_000, 900))
        self.assertEqual(r.to_ledger()["cached_input_tokens"], 85_000)

    def test_usage_limit_parks_until_reset(self):
        out = jl({"type": "system", "subtype": "api_retry", "error_status": 429, "error": "rate_limit",
                  "usage_limit": {"resets_at": 4_600, "rate_limit_type": "seven_day"}},
                 {"type": "result", "subtype": "success", "is_error": True, "result": "limit"})
        r = parse(CLAUDE, out, code=1)
        self.assertEqual((r.outcome, r.retry_after_s), (Outcome.QUOTA_EXHAUSTED, 3600.0))

    def test_status_401_and_budget_and_turns(self):
        out = jl({"type": "result", "subtype": "success", "is_error": True, "api_error_status": 401, "result": "x"})
        self.assertEqual(parse(CLAUDE, out, code=1).outcome, Outcome.AUTH_FAILED)
        for sub, want in (("error_max_budget_usd", Outcome.BUDGET_EXCEEDED), ("error_max_turns", Outcome.TURN_LIMIT)):
            out = jl({"type": "result", "subtype": sub, "is_error": True, "errors": ["cap"]})
            self.assertEqual(parse(CLAUDE, out, code=1).outcome, want)

    def test_truncated_garbage_timeout(self):
        init_only = jl({"type": "system", "subtype": "init", "model": "claude-sonnet-5-5", "claude_code_version": "2.1.353"})
        self.assertEqual(parse(CLAUDE, init_only, "segfault", code=139).outcome, Outcome.CRASHED)
        self.assertEqual(parse(CLAUDE, "Here is plain text, not JSON", code=0).outcome, Outcome.MALFORMED)
        self.assertEqual(parse(CLAUDE, init_only, timed_out=True, code=None).outcome, Outcome.TIMEOUT)
        self.assertEqual(parse(CLAUDE, "", "", code=None).cli_version, "probed 1.0")


class TestCodexGemini(unittest.TestCase):
    def test_codex_failures(self):
        rl = codex_ok("partial") + jl({"type": "turn.failed", "error": {"message": "stream error: exceeded retry limit, last status: 429 Too Many Requests"}})
        self.assertEqual(parse(CODEX, rl, code=1).outcome, Outcome.RATE_LIMITED)
        q = jl({"type": "error", "message": "You've hit your usage limit. Try again in 2h 5m."})
        r = parse(CODEX, q, code=1)
        self.assertEqual((r.outcome, r.retry_after_s, r.classified_from), (Outcome.QUOTA_EXHAUSTED, 7500.0, "error_event_text"))
        r = parse(CODEX, codex_ok())
        self.assertEqual((r.outcome, r.input_tokens, r.output_tokens, r.session_id, r.cached_input_tokens), (Outcome.OK, 900, 50, "t1", 800))
        self.assertEqual(parse(CODEX, jl({"type": "thread.started", "thread_id": "t"}), code=0).outcome, Outcome.CRASHED)
        self.assertEqual(parse(CODEX, "", "error: unexpected argument '--bogus'", code=2).outcome, Outcome.BAD_REQUEST)

    def test_gemini(self):
        r = parse(GEMINI, gemini_ok())
        self.assertEqual((r.outcome, r.model_id, r.model_source, r.input_tokens), (Outcome.OK, "gemini-2.5-pro", "reported", 700))
        err = json.dumps({"error": {"type": "ApiError", "message": "Resource exhausted", "code": 429}})
        self.assertEqual(parse(GEMINI, err, code=1).outcome, Outcome.RATE_LIMITED)
        self.assertEqual(parse(GEMINI, gemini_ok(), code=53).outcome, Outcome.TURN_LIMIT)
        self.assertEqual(parse(GEMINI, "", "", code=42).outcome, Outcome.BAD_REQUEST)


class TestArgv(unittest.TestCase):
    EVIL = "--dangerously-skip-permissions; rm -rf ~"

    def req(self, role=Role.BUILD, sandboxed=True):
        return Request(prompt=self.EVIL, workdir="/lane", model="m1", role=role, sandboxed=sandboxed)

    def test_prompts_never_in_argv(self):
        big = "x" * 140_000  # > Linux MAX_ARG_STRLEN (128 KB per argument)
        for adapter in (CLAUDE, CODEX, GEMINI):
            with self.subTest(cli=adapter.cli):
                self.assertTrue(adapter.prompt_via_stdin)
                for prompt in (self.EVIL, big):
                    argv = adapter.argv(Request(prompt=prompt, workdir="/lane", model="m1"))
                    self.assertFalse(any(prompt in a for a in argv))
                    self.assertLess(max(map(len, argv)), 4096)

    def test_claude(self):
        a = CLAUDE.argv(self.req())
        self.assertNotIn("--bare", a, "bare mode drops the subscription login")
        for flag in ("--setting-sources", "--strict-mcp-config", "--permission-prompts"):
            self.assertIn(flag, a)
        self.assertEqual(a[a.index("--setting-sources") + 1], "user")
        review = CLAUDE.argv(self.req(Role.REVIEW))
        self.assertEqual(review[review.index("--permission-mode") + 1], "plan")
        self.assertNotIn("Bash", review)
        self.assertNotIn("Bash", CLAUDE.argv(self.req(sandboxed=False)))

    def test_codex(self):
        a = CODEX.argv(self.req())
        self.assertNotIn(self.EVIL, a)
        self.assertTrue(CODEX.prompt_via_stdin)
        self.assertEqual(a[-1], "-")
        self.assertNotIn("--trust", a)
        self.assertIn("--ephemeral", a)
        self.assertNotIn("danger-full-access", a)
        r = CODEX.argv(self.req(Role.REVIEW))
        self.assertEqual(r[r.index("--sandbox") + 1], "read-only")

    def test_gemini(self):
        a = GEMINI.argv(self.req())
        self.assertFalse(any(x.startswith(("--prompt", "-p")) for x in a))
        self.assertIn("--skip-trust", a)
        unsandboxed = GEMINI.argv(self.req(sandboxed=False))
        self.assertNotIn("--skip-trust", unsandboxed)
        self.assertEqual(unsandboxed[unsandboxed.index("--approval-mode") + 1], "auto_edit")
        r = GEMINI.argv(self.req(Role.REVIEW))
        self.assertEqual(r[r.index("--approval-mode") + 1], "plan")

    def test_every_result_carries_provenance(self):
        for adapter, out in ((CLAUDE, claude_ok()), (CODEX, codex_ok()), (GEMINI, gemini_ok())):
            led = parse(adapter, out).to_ledger()
            for k in ("cli", "vendor", "cli_version", "model_id", "model_source", "outcome", "stdout_hash", "text_hash"):
                self.assertTrue(led.get(k), (adapter.cli, k))
            self.assertNotIn("text", led)


class TestVersionDrift(unittest.TestCase):
    def malformed(self, version):
        return AdapterResult(cli="claude", vendor="anthropic", cli_version=version, model_id="m", model_source="requested",
                             outcome=Outcome.MALFORMED, text="", exit_code=0, duration_ms=1)

    def test_malformed_from_untested_version_is_infra_not_an_attempt(self):
        d = disposition(self.malformed("2.2.0 (Claude Code)"))
        self.assertEqual((d.exit_code, d.building_event, d.asset_action), (40, "infra_error", "park_until_human"))
        d = disposition(self.malformed("2.1.353 (Claude Code)"))
        self.assertEqual((d.exit_code, d.building_event), (60, "build_failed"))
        self.assertEqual(disposition(self.malformed("unknown")).building_event, "infra_error")

    def test_every_outcome_maps_to_a_real_event(self):
        from fleet.transitions import MissionEvent
        names = {e.value for e in MissionEvent}
        for o in Outcome:
            r = AdapterResult(cli="codex", vendor="openai", cli_version="0.179.0", model_id="m", model_source="requested",
                              outcome=o, text="", exit_code=0, duration_ms=1)
            d = disposition(r)
            for ev in (d.building_event, d.reviewing_event):
                self.assertTrue(ev is None or ev in names, (o, ev))
            self.assertEqual(d.building_event is None, o is Outcome.OK)

    def test_doctor_warns_on_untested_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "claude"
            p.write_text(f"#!{sys.executable}\nprint('2.9.0 (Claude Code)')\n")
            p.chmod(0o755)
            q = Path(tmp) / "codex"
            q.write_text(f"#!{sys.executable}\nprint('codex-cli 0.179.0')\n")
            q.chmod(0o755)
            f = {x.check: x for x in check_cli_versions({"PATH": tmp})}
            self.assertEqual(f["cli:claude"].level, "warn")
            self.assertIn("2.9.0", f["cli:claude"].message)
            self.assertEqual(f["cli:codex"].level, "ok")
            self.assertEqual(f["cli:gemini"].message, "not installed")


class TestRunner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.bin = Path(self.tmp.name) / "bin"
        self.bin.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def fake(self, name: str, body: str) -> str:
        p = self.bin / name
        p.write_text(f"#!{sys.executable}\n" + textwrap.dedent(body))
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
        return str(p)

    def test_env_scrubbed_and_result_parsed(self):
        cli = self.fake("claude", """
            import json, os, sys
            if "--version" in sys.argv: print("2.1.353 (Claude Code)"); raise SystemExit
            leaked = sorted(k for k in os.environ if "KEY" in k or "TOKEN" in k or k == "SECRET")
            print(json.dumps({"type": "system", "subtype": "init", "model": "claude-x", "claude_code_version": "2.1.353"}))
            print(json.dumps({"type": "result", "subtype": "success", "is_error": False,
                              "result": ",".join(leaked) or "clean", "modelUsage": {"claude-x": {}}}))
        """)
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": self.tmp.name, "ANTHROPIC_API_KEY": "sk-live",
               "SECRET": "s", "GITHUB_TOKEN": "g", "HTTPS_PROXY": "http://127.0.0.1:9"}
        r = run(CLAUDE, Request("hi", self.tmp.name, "sonnet"), binary=cli, source_env=env)
        self.assertEqual((r.outcome, r.text, r.model_id), (Outcome.OK, "clean", "claude-x"))
        self.assertNotIn("ANTHROPIC_API_KEY", build_env(CLAUDE, env, passthrough=["ANTHROPIC_API_KEY"]))
        self.assertIn("ANTHROPIC_API_KEY", build_env(CLAUDE, env, passthrough=["ANTHROPIC_API_KEY"], api_key_ok=True))
        self.assertEqual(build_env(CLAUDE, env)["HTTPS_PROXY"], "http://127.0.0.1:9")

    def test_large_prompt_reaches_claude_on_stdin(self):
        cli = self.fake("claude", """
            import json, sys
            if "--version" in sys.argv: print("2.1.353 (Claude Code)"); raise SystemExit
            n = len(sys.stdin.read())
            print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": str(n)}))
        """)
        r = run(CLAUDE, Request("y" * 500_000, self.tmp.name, "sonnet"), binary=cli, source_env={"PATH": "/usr/bin:/bin"})
        self.assertEqual((r.outcome, r.text), (Outcome.OK, "500000"))

    def test_codex_prompt_arrives_on_stdin(self):
        cli = self.fake("codex", """
            import json, sys
            if "--version" in sys.argv: print("codex-cli 0.179.0"); raise SystemExit
            prompt = sys.stdin.read()
            print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": prompt}}))
            print(json.dumps({"type": "turn.completed", "usage": {}}))
        """)
        r = run(CODEX, Request("-rf secret prompt", self.tmp.name, "gpt-5"), binary=cli,
                source_env={"PATH": "/usr/bin:/bin"})
        self.assertEqual((r.outcome, r.text, r.cli_version), (Outcome.OK, "-rf secret prompt", "codex-cli 0.179.0"))

    @unittest.skipIf(os.name == "nt", "process groups")
    def test_timeout_kills_the_whole_group(self):
        pidfile = Path(self.tmp.name) / "child.pid"
        cli = self.fake("gemini", f"""
            import subprocess, sys, time
            if "--version" in sys.argv: print("0.74.1"); raise SystemExit
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            open({str(pidfile)!r}, "w").write(str(child.pid))
            time.sleep(60)
        """)
        t0 = time.monotonic()
        r = run(GEMINI, Request("hi", self.tmp.name, "g", timeout_s=1.0), binary=cli,
                source_env={"PATH": "/usr/bin:/bin"}, grace_s=0.5)
        self.assertEqual(r.outcome, Outcome.TIMEOUT)
        self.assertLess(time.monotonic() - t0, 10)
        child = int(pidfile.read_text())
        time.sleep(0.2)
        with self.assertRaises(ProcessLookupError):
            for _ in range(20):
                os.kill(child, 0)
                time.sleep(0.1)
                try:
                    os.waitpid(child, os.WNOHANG)
                except ChildProcessError:
                    pass
            raise AssertionError("grandchild survived")

    def test_missing_binary(self):
        r = run(CLAUDE, Request("hi", self.tmp.name, "s"), binary=str(self.bin / "nope"), source_env={"PATH": "/usr/bin"})
        self.assertEqual(r.outcome, Outcome.CRASHED)


class TestOllama(unittest.TestCase):
    def serve(self, routes):
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class H(BaseHTTPRequestHandler):
            def _send(self):
                code, body = routes.get(self.path, (404, "{}"))
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body.encode())

            def do_GET(self):
                self._send()

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                self._send()

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return OllamaAdapter(f"http://127.0.0.1:{srv.server_address[1]}")

    def test_review_ok_with_version_and_model(self):
        a = self.serve({"/api/version": (200, '{"version":"0.13.0"}'),
                        "/api/generate": (200, json.dumps({"model": "qwen3-coder:30b", "response": "VERDICT: 429 handled",
                                                           "prompt_eval_count": 900, "eval_count": 60, "done_reason": "stop"}))})
        r = a.call(Request("review this", "/lane", "qwen3-coder:30b", role=Role.REVIEW))
        self.assertEqual((r.outcome, r.cli_version, r.model_id, r.input_tokens, r.cost_usd),
                         (Outcome.OK, "ollama 0.13.0", "qwen3-coder:30b", 900, 0.0))

    def test_missing_model_and_build_role(self):
        a = self.serve({"/api/generate": (404, '{"error":"model not found"}')})
        r = a.call(Request("x", "/lane", "nope", role=Role.REVIEW))
        self.assertEqual((r.outcome, r.cli_version), (Outcome.BAD_REQUEST, "unknown"))
        with self.assertRaises(ValueError):
            a.call(Request("x", "/lane", "m", role=Role.BUILD))

    def test_loopback_only(self):
        with self.assertRaises(ValueError):
            OllamaAdapter("http://10.0.0.5:11434")


class TestEgressProxy(unittest.TestCase):
    def setUp(self):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen()
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._echo, daemon=True).start()

    def tearDown(self):
        self.srv.close()

    def _echo(self):
        try:
            while True:
                c, _ = self.srv.accept()
                c.sendall(c.recv(100))
                c.close()
        except OSError:
            pass

    def connect(self, proxy: EgressProxy, target: str) -> bytes:
        h, p = proxy._server.server_address[:2]
        with socket.create_connection((h, p), timeout=5) as s:
            s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            head = s.recv(200)
            if b" 200 " in head:
                s.sendall(b"ping")
                return head + s.recv(100)
            return head

    def test_probe_mode_logs_and_tunnels(self):
        with EgressProxy() as px:
            out = self.connect(px, f"127.0.0.1:{self.port}")
            self.assertIn(b"ping", out)
            self.assertEqual(px.hosts(), ["127.0.0.1"])

    def test_enforce_mode_blocks_unlisted_and_plain_http(self):
        with EgressProxy(allow=["api.anthropic.com"]) as px:
            self.assertIn(b"403", self.connect(px, f"127.0.0.1:{self.port}"))
            h, p = px._server.server_address[:2]
            with socket.create_connection((h, p), timeout=5) as s:
                s.sendall(b"GET http://api.anthropic.com/x HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n")
                self.assertIn(b"403", s.recv(200))
            self.assertEqual([e["allowed"] for e in px.events], [False, False])

    def test_bare_host_means_443_only(self):
        px = EgressProxy(allow=["api.anthropic.com", "127.0.0.1:%d" % self.port])
        try:
            self.assertTrue(px.allows("api.anthropic.com", 443))
            for port in (22, 80, 8443):
                self.assertFalse(px.allows("api.anthropic.com", port), port)
            self.assertTrue(px.allows("127.0.0.1", self.port))
            self.assertFalse(px.allows("127.0.0.1", 443))
        finally:
            px._server.server_close()

    def test_explicit_port_tunnels_other_ports_blocked(self):
        with EgressProxy(allow=[f"127.0.0.1:{self.port}"]) as px:
            self.assertIn(b"ping", self.connect(px, f"127.0.0.1:{self.port}"))
        with EgressProxy(allow=["127.0.0.1"]) as px:  # bare host: 443 only, so the echo port is refused
            self.assertIn(b"403", self.connect(px, f"127.0.0.1:{self.port}"))

    def test_allowlist_is_exact_hosts(self):
        for bad in ("*", "*.anthropic.com", "", "api.anthropic.com:ssh"):
            with self.assertRaises(ValueError):
                EgressProxy(allow=[bad])


if __name__ == "__main__":
    unittest.main()
