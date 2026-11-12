"""Zero-model check of the status rules against reference evaluations.

For every reference system with a known target this predicts which mechanisms
are "not applicable" from the architecture table alone (``requires_hw`` versus
what the target architecture provides) and compares that with the reference.
No source tree is read.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from . import goldset, probes


def hardware_na(
    taxonomy: dict, eval_dir: Path, probes_dir: Path, known: Mapping[str, Mapping]
) -> dict:
    catalogue = probes.load_probes(probes_dir)
    systems: dict[str, dict] = {}
    totals = {"reference_na": 0, "predicted_na": 0, "right": 0, "false_na": 0, "missed_na": 0}
    for os_id in goldset.golden_os_ids(eval_dir, taxonomy):
        if os_id not in known:
            continue
        profile = probes.load_profile(probes_dir, known[os_id]["arch"])
        gold = goldset.load_gold(eval_dir, taxonomy, os_id)
        false_na, missed = [], []
        right = 0
        for mechanism, tax in taxonomy["mechanisms"].items():
            if tax.get("xref_target"):
                continue
            ok, _ = probes.applicable(catalogue.get(mechanism, {}), profile)
            reference = gold[mechanism].presence
            if not ok and reference == "na":
                right += 1
            elif not ok:
                false_na.append(f"{mechanism}({reference})")
            elif reference == "na":
                missed.append(mechanism)
        row = {
            "arch": profile.arch,
            "right": right,
            "false_na": false_na,
            "missed_na": missed,
        }
        systems[os_id] = row
        totals["right"] += right
        totals["false_na"] += len(false_na)
        totals["missed_na"] += len(missed)
        totals["reference_na"] += right + len(missed)
        totals["predicted_na"] += right + len(false_na)
    return {"totals": totals, "systems": systems}


def format_report(report: dict) -> str:
    t = report["totals"]
    lines = [
        f"hardware N/A rule vs reference: {t['right']} of {t['reference_na']} reference N/A cells "
        f"predicted, {t['false_na']} false, {t['missed_na']} left to the surface rule"
    ]
    for os_id, row in report["systems"].items():
        lines.append(
            f"  {os_id:<10} {row['arch']:<10} right {row['right']:>2}  "
            f"false {' '.join(row['false_na']) or '-'}  missed {' '.join(row['missed_na']) or '-'}"
        )
    return "\n".join(lines)
