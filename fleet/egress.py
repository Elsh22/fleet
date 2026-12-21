"""Egress proxy: log mode settles the allowlist, enforce mode applies it (step 5 reuses this).

    python3 -m fleet.egress probe --out claude-hosts.json -- claude -p "say hi" --output-format json
    python3 -m fleet.egress serve --port 8899 --allow api.anthropic.com,statsig.anthropic.com

The proxy only sees traffic from programs that honor HTTPS_PROXY. That is fine for a probe
(the CLIs here do) and for enforcement *only* when the lane container has no other route
out: step 5 puts lanes on a network whose only reachable host is this proxy, so a program
that ignores the proxy simply gets no network.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import socket
import socketserver
import subprocess
import sys
import threading
import time
from typing import Iterable

PROXY_VARS = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy")


class _Handler(socketserver.StreamRequestHandler):
    server: "EgressProxy._Server"

    def handle(self) -> None:
        line = self.rfile.readline(8192).decode("latin-1").strip()
        while True:  # drain headers
            h = self.rfile.readline(8192)
            if not h or h in (b"\r\n", b"\n"):
                break
        parts = line.split()
        if len(parts) < 2:
            return
        method, target = parts[0].upper(), parts[1]
        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            host, port_n = host.strip("[]").lower(), int(port or 443)
        else:  # plain-HTTP absolute URI: log it, never forward cleartext
            rest = target.split("://", 1)[-1]
            hostport = rest.split("/", 1)[0]
            host, _, port = hostport.partition(":")
            host, port_n = host.lower(), int(port or 80)
        allowed = self.server.proxy.allows(host, port_n) and method == "CONNECT"
        self.server.proxy.record(host, port_n, method, allowed)
        if not allowed:
            self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        try:
            upstream = socket.create_connection((host, port_n), timeout=15)
        except OSError:
            self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()
        client = self.connection
        socks = [client, upstream]
        try:
            while True:
                r, _, x = select.select(socks, [], socks, 120)
                if x or not r:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (upstream if s is client else client).sendall(data)
        except OSError:
            pass
        finally:
            upstream.close()


class EgressProxy:
    """allow=None: log-only probe (every CONNECT tunnels).
    allow=set: exact hosts. A bare host allows port 443 only; `host:port` allows that port."""

    class _Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True
        proxy: "EgressProxy"

    def __init__(self, allow: Iterable[str] | None = None, host: str = "127.0.0.1", port: int = 0):
        self.allow = None if allow is None else {a.lower() for a in allow}
        for a in self.allow or ():
            h, _, pt = a.rpartition(":") if ":" in a else (a, "", "")
            if "*" in a or not h or (pt and not pt.isdigit()):
                raise ValueError(f"egress allowlist takes exact hosts or host:port, not {a!r}")
        self.events: list[dict] = []
        self._lock = threading.Lock()
        self._server = self._Server((host, port), _Handler)
        self._server.proxy = self
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        h, p = self._server.server_address[:2]
        return f"http://{h}:{p}"

    def allows(self, host: str, port: int) -> bool:
        if self.allow is None:
            return True
        return f"{host}:{port}" in self.allow or (port == 443 and host in self.allow)

    def record(self, host: str, port: int, method: str, allowed: bool) -> None:
        with self._lock:
            self.events.append({"host": host, "port": port, "method": method, "allowed": allowed, "t": time.time()})

    def hosts(self) -> list[str]:
        with self._lock:
            return sorted({e["host"] for e in self.events})

    def __enter__(self) -> "EgressProxy":
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()


def proxy_env(url: str, base: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(base if base is not None else os.environ)
    for v in PROXY_VARS:
        env[v] = url
    env.pop("NO_PROXY", None)
    env.pop("no_proxy", None)
    env["NODE_USE_ENV_PROXY"] = "1"  # Node 22.21+/24: make fetch() honor the proxy vars
    return env


def probe(cmd: list[str], timeout: float = 300) -> dict:
    with EgressProxy() as px:
        t0 = time.time()
        try:
            p = subprocess.run(cmd, env=proxy_env(px.url), capture_output=True, text=True, timeout=timeout,
                               stdin=None)  # inherit: lets you pipe a prompt into the probed CLI
            code = p.returncode
        except subprocess.TimeoutExpired:
            code = None
        return {"command": cmd[0], "exit_code": code, "seconds": round(time.time() - t0, 1),
                "hosts": px.hosts(), "connections": px.events}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m fleet.egress")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("probe", help="run a command through a logging proxy and list every host it contacts")
    p.add_argument("--out")
    p.add_argument("--timeout", type=float, default=300)
    p.add_argument("command", nargs=argparse.REMAINDER)
    s = sub.add_parser("serve", help="enforcing proxy")
    s.add_argument("--port", type=int, default=8899)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--allow", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "probe":
        cmd = a.command[1:] if a.command[:1] == ["--"] else a.command
        if not cmd:
            ap.error("probe needs a command after --")
        res = probe(cmd, a.timeout)
        text = json.dumps(res, indent=2)
        if a.out:
            open(a.out, "w").write(text + "\n")
        print("\n".join(res["hosts"]) or "(no proxied connections)")
        return 0
    with EgressProxy(a.allow.split(","), a.host, a.port) as px:
        print(f"enforcing egress proxy on {px.url}", file=sys.stderr)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
