"""Test results from pytest's JUnit XML, the only thing fleet reads outcomes from (v0.4.17).

Not stdout: `-rA` cuts and mixes ids with failure text, and replays whatever the tests printed.
The report is still written by the process that ran lane code, so it's parsed as untrusted data:
a size cap, no DTDs, no symlinks or devices.

JUnit has no test id. pytest writes `tests/a.b/test_x.py::TestC::test_d[p q]` as
classname="tests.a.b.test_x.TestC" name="test_d[p q]", so the file is found by matching the
classname against the files that exist in the tree. A name that matches no file, or two, becomes
an id under `/`, which `TestResults.bad_ids` refuses: the run can't be judged.

No model is ever called from here, and nothing here imports fleet.adapters.
"""
from __future__ import annotations

import os
import re
import stat
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable

MAX_BYTES = 64 * 1024 * 1024
_WORST = ("passed", "skipped", "xfail", "failed", "error")     # a test reported twice keeps the later one


def read_report(path: Path) -> bytes | None:
    """The report's bytes, or None when it's missing, too big or not a regular file."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
        os.close(fd)
        return None
    with os.fdopen(fd, "rb") as f:
        return f.read(MAX_BYTES)


def _outcome(case: ET.Element) -> str:
    kinds = {c.tag: c for c in case}
    if "error" in kinds:
        return "error"
    if "failure" in kinds:
        return "failed"
    if "skipped" in kinds:
        return "xfail" if kinds["skipped"].get("type") == "pytest.xfail" else "skipped"
    return "passed"


def parse_junit(data: bytes, files: Iterable[str]) -> tuple[dict[str, str], int] | None:
    """({test id: outcome}, tests reported), or None when it isn't a report. Skipped tests count but
    have no outcome, so a lane that skips a test it broke shows up as missing it."""
    if re.search(rb"<!(?:DOCTYPE|ENTITY)", data, re.I):
        return None
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return None
    if root.tag not in ("testsuites", "testsuite"):
        return None
    by_module: dict[str, list[str]] = {}
    for f in files:
        by_module.setdefault(re.sub(r"\.py$", "", f.replace("/", ".")), []).append(f)

    def test_id(classname: str, name: str) -> str:
        if not classname:                   # a collection error: the file is the name
            found = by_module.get(name, [])
            return found[0] if len(found) == 1 else f"/unknown/{name}"
        parts = classname.split(".")
        for i in range(len(parts), 0, -1):
            found = by_module.get(".".join(parts[:i]))
            if found:
                return "::".join([found[0], *parts[i:], name]) if len(found) == 1 else f"/ambiguous/{classname}::{name}"
        return f"/unknown/{classname}::{name}"

    seen: dict[str, str] = {}
    for case in root.iter("testcase"):
        t, o = test_id(case.get("classname", ""), case.get("name", "")), _outcome(case)
        seen[t] = max(seen.get(t, o), o, key=_WORST.index)
    return {t: o for t, o in seen.items() if o != "skipped"}, len(seen)
