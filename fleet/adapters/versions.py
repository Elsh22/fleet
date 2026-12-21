"""CLI versions each adapter's parser was tested against (real output captured as fixtures).

An auto-update can change a CLI's JSON. Output fleet can't parse from an *untested* version
is an infra problem with the asset, not a failed attempt by the mission: it parks the asset
and never burns mission attempts. `fleet doctor` warns when an installed CLI isn't listed.
"""

from __future__ import annotations

import re

TESTED_VERSIONS: dict[str, frozenset[str]] = {
    "claude": frozenset({"2.1.353"}),
    "codex": frozenset({"0.179.0"}),
    "gemini": frozenset({"0.74.1"}),
}

_SEMVER = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?")


def normalize(version: str) -> str | None:
    m = _SEMVER.search(version or "")
    return m.group(0) if m else None


def is_tested(cli: str, version: str) -> bool:
    v = normalize(version)
    return v is not None and v in TESTED_VERSIONS.get(cli, frozenset())
