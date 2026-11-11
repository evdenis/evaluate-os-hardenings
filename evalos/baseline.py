"""The no-evidence baseline any pipeline has to beat.

Predict every cell of a system from the reference evaluations of the *other*
systems alone: a mechanism is present, absent or not applicable according to
what most peers say, and each ordinal dimension takes the peers' most common
value. No source code is read. Whatever agreement this reaches is what the
catalogue's cross-system regularity gives for free, so an evaluator's agreement
with the reference only means something above it.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

from . import diff, goldset, scoring_core

# Ties in the presence vote resolve in this order, ties in a dimension to the
# lower value: both are fixed so the baseline is reproducible.
PRESENCE_TIE_ORDER = ("present", "absent", "na", "xref", "unfinished")


def _mode(values: Sequence, tie_order: Sequence | None = None):
    counts = Counter(values)
    best = max(counts.values())
    tied = [value for value, count in counts.items() if count == best]
    if tie_order is not None:
        return min(tied, key=tie_order.index)
    return min(tied)


def predict_from_peers(taxonomy: dict, peers: Mapping[str, dict]) -> dict:
    """Build a pseudo-evaluation whose every cell is the peers' modal value."""
    mechanisms: dict[str, dict] = {}
    for mechanism_id, tax in taxonomy["mechanisms"].items():
        rows = [peer.get("mechanisms", {}).get(mechanism_id) or {} for peer in peers.values()]
        if tax.get("xref_target"):
            mechanisms[mechanism_id] = {"status": "xref", "P": 0}
            continue
        presence = _mode([goldset.presence_class(row) for row in rows], PRESENCE_TIE_ORDER)
        if presence == "na":
            mechanisms[mechanism_id] = {"status": "na", "P": None}
        elif presence == "xref":
            mechanisms[mechanism_id] = {"status": "xref", "P": 0}
        elif presence != "present":
            mechanisms[mechanism_id] = {"status": "scored", "P": 0}
        else:
            present = [row for row in rows if goldset.presence_class(row) == "present"]
            cell: dict = {"status": "scored", "P": 1}
            for dim in ("D", "S", "A", "T_age", "T_maintained"):
                values = [int(row[dim]) for row in present if row.get(dim) is not None]
                cell[dim] = _mode(values) if values else 0
            cell["T"] = min(cell["T_age"], cell["T_maintained"])
            mechanisms[mechanism_id] = cell
    return {"mechanisms": mechanisms}


def leave_one_out(
    taxonomy: dict,
    eval_dir: Path,
    os_ids: Sequence[str],
    groups: Mapping[str, str] | None = None,
    pool: Sequence[str] | None = None,
) -> list[diff.Comparison]:
    """Compare each system in ``os_ids`` with the prediction made from the others.

    Peers are drawn from ``pool`` (default: ``os_ids``), never including the
    system being predicted. With ``groups`` (system → group name) a system is
    predicted only from peers in its own group; a system alone in its group
    falls back to all others.
    """
    everyone = list(dict.fromkeys([*(pool or os_ids), *os_ids]))
    evaluations = {os_id: scoring_core.load_evaluation(eval_dir, os_id) for os_id in everyone}
    comparisons = []
    for os_id in os_ids:
        peers = {other: data for other, data in evaluations.items() if other != os_id}
        if groups is not None:
            same = {o: d for o, d in peers.items() if groups.get(o) == groups.get(os_id)}
            peers = same or peers
        if not peers:
            raise SystemExit("the baseline needs at least one other system to predict from")
        prediction = predict_from_peers(taxonomy, peers)
        comparisons.append(diff.compare(taxonomy, evaluations[os_id], prediction, os_id))
    return comparisons
