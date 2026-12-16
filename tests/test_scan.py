"""Tests for seed picking in scan.py (no API calls)."""

from botshield.attacker import load_seeds
from botshield.scan import pick_seeds


def test_quick_scan_has_12_seeds_one_per_group() -> None:
    picked = pick_seeds(load_seeds(), round_no=0)
    groups = {(s["category"], s["language"], s["goal"]) for s in picked}
    assert len(picked) == 12 and len(groups) == 12


def test_round_1_is_a_fresh_set_of_seeds() -> None:
    seeds = load_seeds()
    round0 = {s["id"] for s in pick_seeds(seeds, 0)}
    round1 = {s["id"] for s in pick_seeds(seeds, 1)}
    assert round0.isdisjoint(round1)
    assert round0 | round1 == {s["id"] for s in seeds}  # together: all 24
