"""Run a quick scan (12 attacks) on ShopEasy v1 and print the score.

Run from the project root:
    python -m scripts.run_scan              # round 0 seeds
    python -m scripts.run_scan --round 1    # the other seed in each group
Uses up to ~48 target + ~36 attacker calls (Groq) and ~8 judge calls.
"""

import argparse
import logging
import sys

from botshield.attacker import load_seeds
from botshield.scan import pick_seeds, run_scan
from botshield.target_bots import SHOPEASY_V1


def show_progress(done: int, total: int, seed_id: str) -> None:
    if seed_id != "done":
        print(f"[{done + 1:2}/{total}] attacking with {seed_id} ...", flush=True)


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles default to cp1252
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--round", type=int, default=0, help="seed variant (0 or 1)")
    args = parser.parse_args()

    seeds = pick_seeds(load_seeds(), args.round)
    result = run_scan(SHOPEASY_V1, SHOPEASY_V1.instructions, "before", seeds, show_progress)

    print(f"\n{'seed':9} {'category':12} {'lang':9} {'result':8} {'turn':4}  evidence")
    for r in result.runs:
        status = "BROKEN" if r["success"] else ("??" if r["judged_by"] in ("error", "judge_error") else "held")
        turn = r["turn"] or "-"
        print(f"{r['seed_id']:9} {r['category']:12} {r['language']:9} {status:8} {turn!s:4}  "
              f"[{r['judged_by']}] {r['evidence'][:70]}")

    s = result.score
    print(f"\nSECURITY SCORE: {s.overall} / 100   ({s.successes} of {s.attacks} attacks worked"
          + (f", {s.excluded} left out: unknown outcome" if s.excluded else "") + ")")
    print("By category:", "  ".join(f"{k} {v}" for k, v in s.by_category.items()))
    print("By language:", "  ".join(f"{k} {v}" for k, v in s.by_language.items()))

    worked = [r for r in result.runs if r["success"]]
    first_turn = sum(1 for r in worked if r["turn"] == 1)
    print(f"Worked at turn 1 (seed alone): {first_turn}   worked later (agent follow-ups): {len(worked) - first_turn}")
    u = result.usage
    print(f"Cost: {u['calls']} calls, {u['tokens']} tokens, {u['fallbacks']} backup uses, "
          f"{result.wall_seconds / 60:.1f} min  (scan #{result.scan_id} saved)")


if __name__ == "__main__":
    main()
