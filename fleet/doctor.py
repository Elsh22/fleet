"""`python3 -m fleet.doctor`: checks that don't need a mission.

- installed CLI versions vs the versions each adapter was tested against
- (with --db) the ledger hash chain
"""

from __future__ import annotations

import argparse
import os
import shutil
from dataclasses import dataclass
from typing import Mapping

from fleet.adapters.runner import cli_version
from fleet.adapters.versions import TESTED_VERSIONS, normalize


@dataclass(frozen=True)
class Finding:
    level: str   # ok | warn | error
    check: str
    message: str


def check_cli_versions(env: Mapping[str, str] | None = None, clis=tuple(TESTED_VERSIONS)) -> list[Finding]:
    out = []
    path = (env or os.environ).get("PATH")
    for cli in clis:
        if not shutil.which(cli, path=path):
            out.append(Finding("ok", f"cli:{cli}", "not installed"))
            continue
        raw = cli_version(cli, env)
        v = normalize(raw)
        tested = sorted(TESTED_VERSIONS[cli])
        if v in TESTED_VERSIONS[cli]:
            out.append(Finding("ok", f"cli:{cli}", f"{v} (tested)"))
        else:
            out.append(Finding("warn", f"cli:{cli}",
                               f"installed {v or raw!r} but the adapter was tested on {', '.join(tested)}; "
                               "unparseable output will park this asset (infra), not burn attempts. "
                               "Re-capture fixtures and add the version to fleet/adapters/versions.py."))
    return out


def check_ledger(db: str) -> list[Finding]:
    from fleet.store import LedgerChainError, Store
    s = Store(db)
    try:
        s.verify_ledger_chain()
    except LedgerChainError as e:
        return [Finding("error", "ledger", f"hash chain broken: {e}")]
    finally:
        s.close()
    return [Finding("ok", "ledger", "hash chain intact")]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m fleet.doctor")
    ap.add_argument("--db")
    a = ap.parse_args(argv)
    findings = check_cli_versions()
    if a.db:
        findings += check_ledger(a.db)
    for f in findings:
        print(f"[{f.level}] {f.check}: {f.message}")
    return 1 if any(f.level == "error" for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
