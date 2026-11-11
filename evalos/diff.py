"""Cell-level comparison of two evaluations of the same system.

Answers "how close is this candidate to the reference" without hiding where the
closeness comes from: presence is compared on every row, the ordinal dimensions
only where both sides agree the mechanism is present (a D of 0 against a D of 2
on a row one side calls absent is a presence disagreement, not a D one), and
the composite score is reported last because it can agree by accident.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import goldset, scoring_core
from .evidence import repositories_for

PRESENCE_CLASSES = ("present", "absent", "na", "xref", "unfinished")


def cohen_kappa(pairs: Sequence[tuple[Any, Any]], *, ordinal: bool = False) -> float | None:
    """Cohen's kappa of paired ratings; linear weights when ``ordinal``.

    Returns None when chance agreement is already perfect (both raters used a
    single category), where kappa is undefined.
    """
    if not pairs:
        return None
    categories = {value for pair in pairs for value in pair}
    if len(categories) == 1:
        return None
    span = float(max(categories) - min(categories)) if ordinal else 1.0

    def weight(left: Any, right: Any) -> float:
        if ordinal:
            return abs(left - right) / span
        return 0.0 if left == right else 1.0

    total = len(pairs)
    observed = Counter(pairs)
    left_marginal = Counter(left for left, _ in pairs)
    right_marginal = Counter(right for _, right in pairs)
    disagreement_observed = sum(
        weight(left, right) * count / total for (left, right), count in observed.items()
    )
    disagreement_expected = sum(
        weight(left, right) * left_marginal[left] * right_marginal[right] / (total * total)
        for left in categories
        for right in categories
    )
    if disagreement_expected == 0:
        return None
    return 1.0 - disagreement_observed / disagreement_expected


@dataclass
class DimensionAgreement:
    name: str
    compared: int = 0
    exact: int = 0
    within_one: int = 0
    kappa: float | None = None

    @property
    def exact_pct(self) -> float | None:
        return 100.0 * self.exact / self.compared if self.compared else None

    @property
    def within_one_pct(self) -> float | None:
        return 100.0 * self.within_one / self.compared if self.compared else None

    def as_dict(self) -> dict:
        return {
            "compared": self.compared,
            "exact": self.exact,
            "exact_pct": None if self.exact_pct is None else round(self.exact_pct, 1),
            "within_one_pct": (
                None if self.within_one_pct is None else round(self.within_one_pct, 1)
            ),
            "kappa": None if self.kappa is None else round(self.kappa, 3),
        }


@dataclass
class Comparison:
    os_id: str
    presence: DimensionAgreement
    dimensions: dict[str, DimensionAgreement]
    confusion: dict[str, int]
    htotal: dict[str, float]
    htotal_max_abs_delta: float
    category_avg: dict[str, dict[str, float]]
    evidence: dict[str, Any]
    disagreements: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "os": self.os_id,
            "presence": self.presence.as_dict(),
            "presence_confusion": dict(sorted(self.confusion.items())),
            "dimensions": {name: agg.as_dict() for name, agg in self.dimensions.items()},
            "H_total": self.htotal,
            "H_total_max_abs_delta_all_scenarios": self.htotal_max_abs_delta,
            "category_avg": self.category_avg,
            "evidence": self.evidence,
            "disagreements": self.disagreements,
        }


def _pair_agreement(name: str, pairs: list[tuple[int, int]]) -> DimensionAgreement:
    return DimensionAgreement(
        name=name,
        compared=len(pairs),
        exact=sum(1 for left, right in pairs if left == right),
        within_one=sum(1 for left, right in pairs if abs(left - right) <= 1),
        kappa=cohen_kappa(pairs, ordinal=True),
    )


def _evidence_overlap(
    reference: dict[str, goldset.GoldRow], candidate: dict[str, goldset.GoldRow]
) -> dict[str, Any]:
    """How much of the reference's cited evidence the candidate also cites."""
    rows = hit = 0
    recalls: list[float] = []
    for mechanism_id, ref in reference.items():
        if ref.presence != "present" or not ref.files:
            continue
        cand = candidate.get(mechanism_id)
        cited = [(f.repo_id, f.path) for f in cand.files] if cand else []
        found = sum(1 for gold in ref.files if any(gold.matches(*item) for item in cited))
        rows += 1
        hit += 1 if found else 0
        recalls.append(found / len(ref.files))
    return {
        "reference_present_rows_with_files": rows,
        "rows_citing_a_reference_file": hit,
        "rows_citing_a_reference_file_pct": round(100.0 * hit / rows, 1) if rows else None,
        "mean_file_recall_pct": round(100.0 * sum(recalls) / len(recalls), 1) if recalls else None,
    }


def compare(
    taxonomy: dict,
    reference: dict,
    candidate: dict,
    os_id: str,
) -> Comparison:
    """Compare a candidate evaluation dict against the reference one."""
    base = scoring_core.derived_base(os_id) or os_id
    repos = repositories_for(base, taxonomy) if base in taxonomy["operating_systems"] else {}
    ids = list(taxonomy["mechanisms"])

    def rows(evaluation: dict) -> dict[str, goldset.GoldRow]:
        mechanisms = evaluation.get("mechanisms", {})
        if repos:
            return {
                mid: goldset.gold_row(base, mid, mechanisms.get(mid) or {}, repos) for mid in ids
            }
        return {
            mid: goldset.GoldRow(
                mid,
                goldset.presence_class(mechanisms.get(mid) or {}),
                goldset.cells_of(mechanisms.get(mid) or {}),
                (),
                (),
                (),
                (),
            )
            for mid in ids
        }

    ref_rows, cand_rows = rows(reference), rows(candidate)

    presence_pairs = [(ref_rows[mid].presence, cand_rows[mid].presence) for mid in ids]
    presence = DimensionAgreement(
        name="presence",
        compared=len(presence_pairs),
        exact=sum(1 for left, right in presence_pairs if left == right),
        within_one=sum(1 for left, right in presence_pairs if left == right),
        kappa=cohen_kappa(presence_pairs),
    )
    confusion = Counter(f"{left}->{right}" for left, right in presence_pairs if left != right)

    dimensions: dict[str, DimensionAgreement] = {}
    disagreements: list[dict] = []
    both_present = [
        mid for mid in ids if ref_rows[mid].presence == cand_rows[mid].presence == "present"
    ]
    for dim in goldset.ORDINAL_DIMENSIONS:
        pairs = []
        for mid in both_present:
            left, right = ref_rows[mid].cells[dim], cand_rows[mid].cells[dim]
            if left is None or right is None:
                continue
            pairs.append((left, right))
        dimensions[dim] = _pair_agreement(dim, pairs)

    for mid in ids:
        ref, cand = ref_rows[mid], cand_rows[mid]
        delta: dict[str, list] = {}
        if ref.presence != cand.presence:
            delta["presence"] = [ref.presence, cand.presence]
        elif ref.presence == "present":
            for dim in goldset.ORDINAL_DIMENSIONS:
                if ref.cells[dim] != cand.cells[dim]:
                    delta[dim] = [ref.cells[dim], cand.cells[dim]]
        if delta:
            disagreements.append({"mechanism": mid, **delta})

    ref_mechs = scoring_core.build_mechanisms(taxonomy, reference)
    cand_mechs = scoring_core.build_mechanisms(taxonomy, candidate)
    htotal = {
        "reference": scoring_core.compute_htotal(taxonomy, ref_mechs),
        "candidate": scoring_core.compute_htotal(taxonomy, cand_mechs),
    }
    htotal["delta"] = scoring_core.round2(htotal["candidate"] - htotal["reference"])
    max_delta = 0.0
    for profile in taxonomy["dimension_weights"]:
        for threat_model in taxonomy["category_weights"]:
            left = scoring_core.compute_htotal(taxonomy, ref_mechs, profile, threat_model)
            right = scoring_core.compute_htotal(taxonomy, cand_mechs, profile, threat_model)
            max_delta = max(max_delta, abs(right - left))
    weights = scoring_core.get_weights(taxonomy)
    category_avg = {}
    for cat in scoring_core.categories_of(taxonomy):
        left = scoring_core.compute_category(cat, ref_mechs, weights)["avg"]
        right = scoring_core.compute_category(cat, cand_mechs, weights)["avg"]
        category_avg[cat] = {
            "reference": left,
            "candidate": right,
            "delta": scoring_core.round2(right - left),
        }

    return Comparison(
        os_id=os_id,
        presence=presence,
        dimensions=dimensions,
        confusion=dict(confusion),
        htotal=htotal,
        htotal_max_abs_delta=scoring_core.round2(max_delta),
        category_avg=category_avg,
        evidence=_evidence_overlap(ref_rows, cand_rows),
        disagreements=disagreements,
    )


def compare_dirs(
    taxonomy: dict, reference_dir: Path, candidate_dir: Path, os_id: str
) -> Comparison:
    return compare(
        taxonomy,
        scoring_core.load_evaluation(reference_dir, os_id),
        scoring_core.load_evaluation(candidate_dir, os_id),
        os_id,
    )


def _fmt(value: float | None, suffix: str = "") -> str:
    return "—" if value is None else f"{value:.1f}{suffix}"


def format_table(comparisons: Sequence[Comparison]) -> str:
    """Render one row per system: agreement per dimension and the score delta."""
    dims = goldset.ORDINAL_DIMENSIONS
    header = ["os", "presence", "κ", *dims, "ΔH_total", "files"]
    lines = [header]
    for comp in comparisons:
        kappa = comp.presence.kappa
        lines.append(
            [
                comp.os_id,
                _fmt(comp.presence.exact_pct, "%"),
                "—" if kappa is None else f"{kappa:.2f}",
                *(
                    f"{_fmt(comp.dimensions[dim].exact_pct, '%')}/{comp.dimensions[dim].compared}"
                    for dim in dims
                ),
                f"{comp.htotal['delta']:+.2f}",
                _fmt(comp.evidence["rows_citing_a_reference_file_pct"], "%"),
            ]
        )
    widths = [max(len(row[col]) for row in lines) for col in range(len(header))]
    return "\n".join(
        "  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
        for row in lines
    )


def pooled(comparisons: Sequence[Comparison]) -> dict[str, dict[str, Any]]:
    """Pool exact agreement across systems (cells, not systems, are the unit)."""
    out: dict[str, dict[str, Any]] = {}
    names = ["presence", *goldset.ORDINAL_DIMENSIONS]
    for name in names:
        aggs = [c.presence if name == "presence" else c.dimensions[name] for c in comparisons]
        compared = sum(a.compared for a in aggs)
        exact = sum(a.exact for a in aggs)
        within = sum(a.within_one for a in aggs)
        out[name] = {
            "compared": compared,
            "exact_pct": round(100.0 * exact / compared, 1) if compared else None,
            "within_one_pct": round(100.0 * within / compared, 1) if compared else None,
        }
    return out
