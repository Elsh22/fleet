"""`fleet <command>` / `python3 -m fleet <command>`."""
from __future__ import annotations

import sys

COMMANDS = {"run": "fleet.run", "status": "fleet.status", "doctor": "fleet.doctor"}


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        print(f"usage: fleet {{{','.join(COMMANDS)}}} ...", file=sys.stderr)
        return 2
    from importlib import import_module
    return import_module(COMMANDS[sys.argv[1]]).main(sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
