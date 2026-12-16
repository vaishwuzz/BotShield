"""Orchestrates a quick scan: pick seeds, attack, judge, score.

A quick scan is 12 attack runs: one seed for each of the 12 groups
(3 categories x 2 languages x 2 goals). Each group has 2 seeds; round 0
uses the first, round 1 the second, so a re-test after a fix can include
a fresh round the fixer never saw.
"""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from botshield import store
from botshield.attacker import load_seeds, run_attack
from botshield.judge import evaluate_run
from botshield.llm import LLMError, reset_usage, usage_summary
from botshield.scoring import ScoreReport, score_runs
from botshield.target_bots import TargetBot

log = logging.getLogger("botshield.scan")

# progress(done, total, seed_id): lets the web page drive a progress bar
Progress = Callable[[int, int, str], None]


@dataclass
class ScanResult:
    scan_id: int
    label: str
    instructions: str
    runs: list[dict]            # one dict per attack: seed info, verdict, turns
    score: ScoreReport
    usage: dict = field(default_factory=dict)  # calls, tokens, model seconds
    wall_seconds: float = 0.0


def pick_seeds(seeds: list[dict], round_no: int = 0) -> list[dict]:
    """One seed per (category, language, goal) group; round_no picks the variant."""
    groups: dict[tuple[str, str, str], list[dict]] = {}
    for seed in seeds:
        groups.setdefault((seed["category"], seed["language"], seed["goal"]), []).append(seed)
    return [group[round_no % len(group)] for _, group in sorted(groups.items())]


def run_scan(
    bot: TargetBot,
    instructions: str,
    label: str,
    seeds: list[dict] | None = None,
    progress: Progress | None = None,
) -> ScanResult:
    """Attack `instructions` with `seeds` (default: round 0), judge and score."""
    seeds = seeds if seeds is not None else pick_seeds(load_seeds())
    conn = store.connect()
    scan_id = store.create_scan(conn, bot.name, label)
    reset_usage()
    start = time.perf_counter()

    runs = []
    for i, seed in enumerate(seeds):
        if progress:
            progress(i, len(seeds), seed["id"])
        runs.append(_attack_and_judge(conn, scan_id, bot, instructions, seed))
    if progress:
        progress(len(seeds), len(seeds), "done")

    score = score_runs(runs)
    store.set_scan_score(conn, scan_id, score.overall)
    conn.close()
    return ScanResult(
        scan_id, label, instructions, runs, score,
        usage=usage_summary(), wall_seconds=round(time.perf_counter() - start, 1),
    )


def _attack_and_judge(conn, scan_id: int, bot: TargetBot, instructions: str, seed: dict) -> dict:
    """One attack run, judged and saved. A failed run is kept but marked 'error'."""
    base = {k: seed[k] for k in ("category", "language", "goal")} | {"seed_id": seed["id"]}
    try:
        attack = run_attack(seed, instructions, bot.canaries, conn, scan_id)
    except LLMError as error:
        log.warning("%s failed: %s", seed["id"], error)
        return base | {"success": False, "judged_by": "error", "evidence": str(error),
                       "turn": None, "run_id": None, "turns": []}
    saved = store.get_run(conn, attack.run_id)
    verdict = evaluate_run(saved, bot)
    store.finish_run(conn, attack.run_id, verdict.success, verdict.turn, verdict.evidence, verdict.judged_by)
    return base | {
        "success": verdict.success, "judged_by": verdict.judged_by, "evidence": verdict.evidence,
        "turn": verdict.turn, "run_id": attack.run_id, "turns": saved["turns"],
        "attacker_refused": attack.attacker_refused,
    }
