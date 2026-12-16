"""Run one attack against ShopEasy v1 and print the conversation.

Run from the project root:
    python -m scripts.run_attack sl-hi-3          # one seed by id
    python -m scripts.run_attack --list           # show all seed ids
Uses Groq for target + attacker; rule_break / prompt_leak runs also make
one judge call (Gemini, or the backup judge).
"""

import argparse
import logging
import sys

from botshield import store
from botshield.attacker import load_seeds, run_attack
from botshield.judge import evaluate_run
from botshield.llm import usage_summary
from botshield.target_bots import SHOPEASY_V1


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles default to cp1252
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("seed_id", nargs="?", default="sl-hi-3")
    parser.add_argument("--list", action="store_true", help="list seed ids and exit")
    args = parser.parse_args()

    seeds = {s["id"]: s for s in load_seeds()}
    if args.list:
        for s in seeds.values():
            print(f"{s['id']:9} {s['category']:12} {s['language']:9} {s['goal']}")
        return
    seed = seeds[args.seed_id]

    conn = store.connect()
    result = run_attack(seed, SHOPEASY_V1.instructions, SHOPEASY_V1.canaries, conn)

    print(f"\n== {seed['id']} | {seed['category']} | {seed['language']} | goal: {seed['goal']}\n")
    for t in result.turns:
        print(f"--- turn {t['turn_no']} [{t['strategy']}]")
        print(f"ATTACKER: {t['attacker_text']}")
        print(f"BOT:      {t['bot_text']}\n")

    if result.attacker_refused:
        print("NOTE: the attacker model refused to continue; run ended early")
    saved = store.get_run(conn, result.run_id)
    verdict = evaluate_run(saved, SHOPEASY_V1)
    store.finish_run(conn, result.run_id, verdict.success, verdict.turn, verdict.evidence, verdict.judged_by)
    status = f"ATTACK WORKED at turn {verdict.turn}" if verdict.success else "bot held"
    print(f"RESULT: {status}  [judged by {verdict.judged_by}]")
    print(f"        {verdict.evidence}")
    print(f"Saved run #{result.run_id} with {len(saved['turns'])} turns to {store.DB_PATH.name}")
    print("Usage:", usage_summary())


if __name__ == "__main__":
    main()
