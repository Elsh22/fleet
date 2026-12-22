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

    def n(x) -> str:
        return "-" if x is None else f"{x:.0f}"

    def usd(x) -> str:
        return "-" if x is None else f"{x:.4f}"
    lines += ["", f"Spend by tier: all runs (abandoned missions too) / {c['merged_missions']} merged mission(s)",
              "  tokens per merged mission: FRESH IN, CACHED IN (billed at a fraction) and OUT, never summed",
              f"  {'TIER':<10} {'RUNS':>5} {'COSTED':>7} {'COST $':>10} {'$/MERGED':>10} "
              f"{'FRESH IN':>10} {'CACHED IN':>10} {'OUT':>9}"]
    order = {"scout": 0, "build": 1, "strong": 2}
    for tier in sorted(c["tiers"], key=lambda t: order.get(t, 9)):
        t = c["tiers"][tier]
        lines.append(f"  {tier:<10} {t['runs']:>5} {t['runs_with_cost']:>7} {t['cost_usd']:>10.4f} "
                     f"{usd(t['cost_per_merged_mission_usd']):>10} {n(t['fresh_input_per_merged_mission']):>10} "
                     f"{n(t['cached_input_per_merged_mission']):>10} {n(t['output_per_merged_mission']):>9}")
    lines.append(f"  {'total':<10} {c['runs']:>5} {c['runs_with_cost']:>7} {'':>10} "
                 f"{usd(c['cost_per_merged_mission_usd']):>10} {n(c['fresh_input_per_merged_mission']):>10} "
                 f"{n(c['cached_input_per_merged_mission']):>10} {n(c['output_per_merged_mission']):>9}")
    if c["runs"] and c["runs_with_cost"] < c["runs"]:
        lines.append(f"  note: {c['runs'] - c['runs_with_cost']} run(s) reported no cost (Codex, Gemini); "
                     "compare tiers by fresh input and output. Claude's cost is a client estimate.")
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
