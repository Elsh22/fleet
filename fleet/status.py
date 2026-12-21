"""`python3 -m fleet.status [--db fleet.db]`: missions, then cost per merged mission by model tier."""

from __future__ import annotations

import argparse
import sys

from fleet.store import Store


def render(store: Store) -> str:
    lines = ["Missions:"]
    rows = store.list_status()
    if not rows:
        lines.append("  (none)")
    for r in rows:
        lines.append(f"  {r['id']:<8} {r['state']:<16} attempts={r['attempts']} {r['last_reason'] or ''}".rstrip())
    c = store.cost_by_tier()
    lines += ["", f"Spend by tier: all runs (abandoned missions too) / {c['merged_missions']} merged mission(s)",
              f"  {'TIER':<10} {'RUNS':>5} {'COSTED':>7} {'COST $':>10} {'$/MERGED':>10} {'TOK/MERGED':>11}"]
    order = {"scout": 0, "build": 1, "strong": 2}
    for tier in sorted(c["tiers"], key=lambda t: order.get(t, 9)):
        t = c["tiers"][tier]
        per = "-" if t["cost_per_merged_mission_usd"] is None else f"{t['cost_per_merged_mission_usd']:.4f}"
        tok = "-" if t["tokens_per_merged_mission"] is None else f"{t['tokens_per_merged_mission']:.0f}"
        lines.append(f"  {tier:<10} {t['runs']:>5} {t['runs_with_cost']:>7} {t['cost_usd']:>10.4f} {per:>10} {tok:>11}")
    total = c["cost_per_merged_mission_usd"]
    tok = c["tokens_per_merged_mission"]
    lines.append(f"  {'total':<10} {c['runs']:>5} {c['runs_with_cost']:>7} {'':>10} "
                 f"{('-' if total is None else f'{total:.4f}'):>10} {('-' if tok is None else f'{tok:.0f}'):>11}")
    if c["runs"] and c["runs_with_cost"] < c["runs"]:
        lines.append(f"  note: {c['runs'] - c['runs_with_cost']} run(s) reported no cost (Codex, Gemini); "
                     "compare tiers by tokens. Claude's cost is a client estimate.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m fleet.status")
    ap.add_argument("--db", default="fleet.db")
    a = ap.parse_args(argv)
    store = Store(a.db)
    try:
        print(render(store))
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
