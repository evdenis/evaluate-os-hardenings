"""How much two independent runs of the same evidence differ.

A run settles its cells from k votes. Given more votes than one run needs, the
votes are split into disjoint groups, each group is aggregated as if it were a
run of its own, and the groups are compared cell by cell and by H_total. This
is the skill's reproducibility measure: the evidence is identical by
construction, so every difference comes from the arbiters.
"""

from __future__ import annotations

from itertools import combinations
from pathlib import Path
from typing import Any

from . import decide, fill, rules
from . import scoring_core as core

SCORE_CELLS = ("D", "S", "A", "T_age", "T_maintained")


def evaluation_for(
    taxonomy: dict, os_id: str, packets: dict[str, dict], manifest: dict, result: dict
) -> dict:
    return fill.build_evaluation(taxonomy, os_id, packets, result["cells"], manifest)


def run_cells(evaluation: dict) -> dict[str, dict]:
    """Status and score cells of every mechanism of a finished evaluation."""
    out = {}
    for mechanism, row in evaluation["mechanisms"].items():
        status = row.get("status")
        if status == "scored":
            presence = rules.PRESENT if row.get("P") == 1 else rules.ABSENT
        else:
            presence = status
        cells = {"presence": presence}
        if presence == rules.PRESENT:
            cells.update({dim: row.get(dim) for dim in SCORE_CELLS})
        out[mechanism] = cells
    return out


def compare(first: dict[str, dict], second: dict[str, dict]) -> dict:
    """Count identical cells between two runs.

    Score cells = presence of every mechanism, plus D, S, A, T_age and
    T_maintained wherever either run says present.
    """
    total = same = 0
    by_cell: dict[str, list[int]] = {cell: [0, 0] for cell in ("presence", *SCORE_CELLS)}
    flips = []
    for mechanism in first:
        a, b = first[mechanism], second[mechanism]
        cells = ["presence"]
        if rules.PRESENT in (a["presence"], b["presence"]):
            cells += list(SCORE_CELLS)
        for cell in cells:
            equal = a.get(cell) == b.get(cell)
            total += 1
            same += equal
            by_cell[cell][0] += 1
            by_cell[cell][1] += equal
            if not equal:
                flips.append(
                    {"mechanism": mechanism, "cell": cell, "a": a.get(cell), "b": b.get(cell)}
                )
    return {
        "cells": total,
        "identical": same,
        "identical_pct": round(100 * same / total, 2) if total else None,
        "by_cell": {
            cell: {
                "cells": n,
                "identical": k,
                "identical_pct": round(100 * k / n, 1) if n else None,
            }
            for cell, (n, k) in by_cell.items()
        },
        "flips": flips,
    }


def h_total(taxonomy: dict, evaluation: dict, profile: str, threat_model: str) -> float:
    mechanisms = core.build_mechanisms(taxonomy, evaluation)
    return core.compute_htotal(taxonomy, mechanisms, profile, threat_model)


def measure(
    taxonomy: dict,
    run_root: Path,
    os_id: str,
    packets: dict[str, dict],
    manifest: dict,
    votes: int,
    pool: tuple[str, ...],
    profile: str = "balanced",
    threat_model: str = "general_purpose_server",
) -> dict:
    """Compare every pair of disjoint ``votes``-sized groups drawn from ``pool``."""
    groups = [group for group in combinations(pool, votes)]
    runs: dict[tuple[str, ...], dict[str, Any]] = {}
    for group in groups:
        result = decide.reconcile(run_root, os_id, packets, group)
        if result["unresolved"]:
            raise SystemExit(
                f"votes {group} are incomplete for: {' '.join(result['unresolved'][:10])}"
            )
        evaluation = evaluation_for(taxonomy, os_id, packets, manifest, result)
        runs[group] = {
            "cells": run_cells(evaluation),
            "h_total": h_total(taxonomy, evaluation, profile, threat_model),
        }
    pairs: list[dict[str, Any]] = []
    for first, second in combinations(groups, 2):
        if set(first) & set(second):
            continue
        comparison = compare(runs[first]["cells"], runs[second]["cells"])
        pairs.append(
            {
                "a": list(first),
                "b": list(second),
                "identical_pct": comparison["identical_pct"],
                "cells": comparison["cells"],
                "by_cell": comparison["by_cell"],
                "h_total": [runs[first]["h_total"], runs[second]["h_total"]],
                "h_total_delta": round(abs(runs[first]["h_total"] - runs[second]["h_total"]), 4),
                "flips": comparison["flips"],
            }
        )
    if not pairs:
        raise SystemExit(f"need at least {2 * votes} votes in the pool to compare runs of {votes}")
    flip_count: dict[str, int] = {}
    for pair in pairs:
        for flip in pair["flips"]:
            key = f"{flip['mechanism']}.{flip['cell']}"
            flip_count[key] = flip_count.get(key, 0) + 1
    h_values = sorted({round(run["h_total"], 4) for run in runs.values()})
    return {
        "os": os_id,
        "votes_per_run": votes,
        "pool": list(pool),
        "pairs_compared": len(pairs),
        "identical_pct_min": min(pair["identical_pct"] for pair in pairs),
        "identical_pct_mean": round(sum(pair["identical_pct"] for pair in pairs) / len(pairs), 2),
        "h_total_delta_max": max(pair["h_total_delta"] for pair in pairs),
        "h_total_range": [h_values[0], h_values[-1]],
        "unstable_cells": dict(sorted(flip_count.items(), key=lambda item: (-item[1], item[0]))),
        "pairs": pairs,
    }


def format_report(report: dict) -> str:
    lines = [
        f"{report['os']}: runs of {report['votes_per_run']} vote(s), {report['pairs_compared']} "
        f"disjoint pairs from {len(report['pool'])} votes",
        f"  identical cells: min {report['identical_pct_min']}%, "
        f"mean {report['identical_pct_mean']}%",
        f"  H_total: range {report['h_total_range'][0]:.4f}..{report['h_total_range'][1]:.4f}, "
        f"largest difference between two runs {report['h_total_delta_max']:.4f}",
    ]
    if report["unstable_cells"]:
        lines.append("  cells that differ (pairs in which they differ):")
        for key, count in list(report["unstable_cells"].items())[:40]:
            lines.append(f"    {key}: {count}")
    return "\n".join(lines)
