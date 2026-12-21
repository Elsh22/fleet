"""Find secrets in bytes leaving a lane (diff blobs, commit messages, paths, agent text).

Exact values first: fleet knows the lane's tokens, so a match is never a false positive.
Each known value is also checked in common encodings (base64, urlsafe base64, hex,
percent-encoding, reversed). A lane that encrypts or XORs a token defeats any scanner;
the real limit is that lanes hold only short-lived, single-CLI credentials (SPEC 5.1).
Patterns for well-known token formats catch secrets fleet doesn't know about.
Reports carry a label, never the secret.
"""

from __future__ import annotations

import base64
import re
import urllib.parse
from dataclasses import dataclass
from typing import Iterable, Mapping

MIN_SECRET_LEN = 12
PATTERNS: dict[str, re.Pattern[bytes]] = {
    "anthropic key/token": re.compile(rb"sk-ant-[A-Za-z0-9_\-]{20,}"),
    "openai key": re.compile(rb"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}"),
    "github token": re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"),
    "aws access key": re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "google api key": re.compile(rb"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "slack token": re.compile(rb"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    "private key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    "jwt": re.compile(rb"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
}


@dataclass(frozen=True)
class Hit:
    label: str
    where: str


def _variants(value: str) -> list[tuple[str, bytes]]:
    raw = value.encode()
    out = [("", raw), (" (base64)", base64.b64encode(raw)), (" (base64url)", base64.urlsafe_b64encode(raw)),
           (" (hex)", raw.hex().encode()), (" (url-encoded)", urllib.parse.quote(value, safe="").encode()),
           (" (reversed)", raw[::-1])]
    # base64 of a value embedded at an unknown offset: match the stable middle of each alignment
    for shift in (1, 2):
        enc = base64.b64encode(b"\0" * shift + raw)[4:-4]
        if len(enc) >= MIN_SECRET_LEN:
            out.append((" (base64, offset)", enc))
    return [(s, v) for s, v in out if len(v) >= MIN_SECRET_LEN]


class SecretScanner:
    def __init__(self, known: Mapping[str, str] | None = None, patterns: bool = True):
        """known: label -> exact secret value (e.g. {"CLAUDE_CODE_OAUTH_TOKEN": "..."})."""
        self._needles: list[tuple[str, bytes]] = []
        for label, value in (known or {}).items():
            if value and len(value) >= MIN_SECRET_LEN:
                for suffix, needle in _variants(value):
                    self._needles.append((label + suffix, needle))
        self.patterns = patterns

    def scan(self, data: bytes, where: str) -> list[Hit]:
        hits = [Hit(label, where) for label, needle in self._needles if needle in data]
        if self.patterns:
            hits += [Hit(label, where) for label, rx in PATTERNS.items() if rx.search(data)]
        return hits


def known_secrets_from_json(label: str, text: str) -> dict[str, str]:
    """Credential-looking string values in a JSON login file: any value under a key that names a
    token, key, secret or password (>= 16 chars), or any value >= 40 chars. Timestamps and
    account ids under other keys are skipped, so they can't cause false positives."""
    import json
    out: dict[str, str] = {}

    def walk(obj, path):
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, f"{path}.{k}")
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                walk(v, f"{path}[{i}]")
        elif isinstance(obj, str):
            key = path.rsplit(".", 1)[-1].lower()
            if (re.search(r"token|key|secret|password|credential", key) and len(obj) >= 16) or len(obj) >= 40:
                out[f"{label}{path}"] = obj
    try:
        walk(json.loads(text), "")
    except ValueError:
        pass
    return out


def merge(*maps: Iterable[tuple[str, str]] | Mapping[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in maps:
        out.update(dict(m))
    return out
