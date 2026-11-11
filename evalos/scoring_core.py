"""Canonical scoring arithmetic and validation for OS hardening evaluations.

This module is pure: it knows nothing about where the data lives. Callers pass
the parsed taxonomy and evaluation dicts (or a directory to load them from), so
the same code scores the golden evaluations of a research repository and the
candidate evaluations a pipeline run produces.

    H(M) = P × (w_d·D + w_s·S + w_a·A + w_t·T)

Two published ports mirror this arithmetic digit for digit (the viewer's
``compute.ts`` and the standalone ``score.py`` bundle). The rounding order below
is therefore part of the contract: ``compute_category`` rounds the category sum
before dividing, ``compute_implemented_quality`` does not, and merging the two
changes published numbers.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml

# "needs_evidence" mechanisms are genuinely unscored — excluded from computation.
SCORABLE_STATUSES = {"scored"}
ALL_STATUSES = {"scored", "na", "xref", "needs_evidence", "not_started"}

# Suffix of the supplementary AArch64 scoring columns: "{base}-arm64" is built by
# deep-merging each mechanism's ``arm64:`` overlay over the base evaluation.
ARM64_SUFFIX = "-arm64"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Mechanism:
    """A single mechanism's evaluation data for one OS."""

    id: str
    category: str
    status: str
    P: int | None  # None = N/A
    D: int
    S: int
    A: int
    T: int
    T_age: int | None
    T_maintained: int | None
    dependencies: tuple[str, ...]
    xref_target: str | None


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def category_from_id(mech_id: str) -> str:
    """Extract category from mechanism ID: 'C1a.3' → 'C1', 'C4.2' → 'C4'."""
    return mech_id.split(".")[0].rstrip("abcdefghijklmnopqrstuvwxyz")


def categories_of(taxonomy: dict) -> list[str]:
    """Return the taxonomy's categories in canonical (numeric) order.

    Aggregates sum per-category terms in this order, and floating-point sums are
    order-sensitive, so every consumer must iterate the same sequence.
    """
    found = {data["category"] for data in taxonomy.get("mechanisms", {}).values()}
    return sorted(found, key=lambda cat: (int(cat[1:]) if cat[1:].isdigit() else 0, cat))


def load_yaml(path: Path) -> dict:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_taxonomy(path: Path) -> dict:
    """Load a taxonomy.yaml and return the parsed dict."""
    return load_yaml(path)


def derived_base(os_id: str) -> str | None:
    """Return the base OS of a derived column id, or None for a real OS."""
    if os_id.endswith(ARM64_SUFFIX):
        return os_id.removesuffix(ARM64_SUFFIX)
    return None


def apply_arm64_overlay(evaluation: dict, os_id: str) -> dict:
    """Turn a base evaluation into its derived AArch64 column, in place.

    Each mechanism's ``arm64:`` overlay replaces the matching x86 fields (the
    ``arm64`` key itself is dropped) and the arm64 baseline/comparator config
    strings are swapped in. The result is shaped exactly like a normal per-OS
    evaluation, so building, validation and scoring need no special case.
    """
    merged_mechs = {}
    for mech_id, mech_data in evaluation.get("mechanisms", {}).items():
        merged = dict(mech_data)
        overlay = merged.pop("arm64", None)
        if overlay:
            merged.update(overlay)
        merged_mechs[mech_id] = merged
    evaluation["mechanisms"] = merged_mechs

    evaluation["os"] = os_id
    arm64_default = evaluation.pop("arm64_default_config", None)
    arm64_comparators = evaluation.pop("arm64_comparator_configs", None)
    if arm64_default:
        evaluation["default_config"] = arm64_default
    if arm64_comparators is not None:
        evaluation["comparator_configs"] = arm64_comparators

    return evaluation


def load_evaluation(eval_dir: Path, os_id: str, base_os_id: str | None = None) -> dict:
    """Load ``evaluation-{os}.yaml`` from ``eval_dir`` and return the parsed dict.

    A derived column has no file of its own: pass ``base_os_id`` (or rely on the
    ``-arm64`` suffix convention) and the base file is loaded and overlaid.
    """
    base = base_os_id if base_os_id is not None else derived_base(os_id)
    if base is None:
        return load_yaml(eval_dir / f"evaluation-{os_id}.yaml")
    return apply_arm64_overlay(load_yaml(eval_dir / f"evaluation-{base}.yaml"), os_id)


def build_mechanisms(taxonomy: dict, evaluation: dict) -> list[Mechanism]:
    """Build Mechanism list from taxonomy + evaluation data."""
    tax_mechs = taxonomy["mechanisms"]
    eval_mechs = evaluation.get("mechanisms", {})

    mechanisms = []
    for mech_id, tax_data in tax_mechs.items():
        category = tax_data["category"]
        eval_data = eval_mechs.get(mech_id, {})

        status = eval_data.get("status", "not_started")

        # For na status, P is stored as null (None) in YAML
        raw_p = eval_data.get("P")
        if status == "na":
            p = None
        elif raw_p is None:
            p = 0
        else:
            p = int(raw_p)

        mechanisms.append(
            Mechanism(
                id=mech_id,
                category=category,
                status=status,
                P=p,
                D=int(eval_data.get("D") or 0),
                S=int(eval_data.get("S") or 0),
                A=int(eval_data.get("A") or 0),
                T=int(eval_data.get("T") or 0),
                T_age=eval_data.get("T_age"),
                T_maintained=eval_data.get("T_maintained"),
                dependencies=tuple(tax_data.get("dependencies", ())),
                xref_target=tax_data.get("xref_target"),
            )
        )

    return mechanisms


# ---------------------------------------------------------------------------
# Computation
# ---------------------------------------------------------------------------


def get_weights(taxonomy: dict, profile: str = "balanced") -> tuple[float, float, float, float]:
    """Get dimension weights for a given profile."""
    w = taxonomy["dimension_weights"][profile]
    return w["w_d"], w["w_s"], w["w_a"], w["w_t"]


def get_category_weights(
    taxonomy: dict, threat_model: str = "general_purpose_server"
) -> dict[str, float]:
    """Get category weights for a given threat model."""
    return taxonomy["category_weights"][threat_model]


def compute_effective_s(m: Mechanism, mech_map: dict[str, Mechanism]) -> int:
    """Compute dependency-capped Strength per research spec §4.7.

    A mechanism may be at most one strength level above its weakest hard
    prerequisite; an absent one (P=0 or raw S=0) caps it at S=1. YAML ``S``
    remains the raw, mechanism-in-isolation assessment.

    A prerequisite that is N/A, a cross-reference, or not yet scored is skipped
    rather than treated as absent: N/A means the prerequisite's threat surface
    does not exist on that OS, so the property M depends on cannot be
    undermined. Capping on it would invert the semantics — Fuchsia's C3d.1 is
    N/A because no dmesg/kallsyms surface exists, which makes its CFI harder to
    defeat by target leakage, not easier.
    """
    if m.P != 1 or not m.dependencies:
        return m.S

    effective = m.S
    for dependency_id in m.dependencies:
        dependency = mech_map.get(dependency_id)
        if dependency is None or dependency.status not in SCORABLE_STATUSES:
            continue
        cap = 1 if (dependency.P != 1 or dependency.S == 0) else dependency.S + 1
        effective = min(effective, cap)
    return effective


def capping_dependencies(m: Mechanism, mech_map: dict[str, Mechanism]) -> list[str]:
    """Return the prerequisite ids that actually hold ``m``'s effective S down."""
    effective = compute_effective_s(m, mech_map)
    if effective >= m.S:
        return []

    capping = []
    for dependency_id in m.dependencies:
        dependency = mech_map.get(dependency_id)
        if dependency is None or dependency.status not in SCORABLE_STATUSES:
            continue
        cap = 1 if (dependency.P != 1 or dependency.S == 0) else dependency.S + 1
        if cap <= effective:
            capping.append(dependency_id)
    return capping


def compute_hm(
    m: Mechanism,
    w_d: float,
    w_s: float,
    w_a: float,
    w_t: float,
    effective_s: int | None = None,
) -> float:
    """Compute H(M) using raw S or an explicitly supplied effective S."""
    p = 0 if m.P is None else m.P
    strength = m.S if effective_s is None else effective_s
    return p * (w_d * m.D + w_s * strength + w_a * m.A + w_t * m.T)


def round2(x: float) -> float:
    return round(x, 2)


def round3(x: float) -> float:
    return round(x, 3)


def compute_category(
    cat: str,
    mechs: list[Mechanism],
    w: tuple,
    *,
    eligible_ids: set[str] | None = None,
    use_effective_strength: bool = True,
) -> dict:
    """Compute category aggregates for scorable mechanisms."""
    w_d, w_s, w_a, w_t = w
    mech_map = {m.id: m for m in mechs}
    scorable = [
        m
        for m in mechs
        if m.category == cat
        and m.status in SCORABLE_STATUSES
        and (eligible_ids is None or m.id in eligible_ids)
    ]
    hm_values = [
        round2(
            compute_hm(
                m,
                w_d,
                w_s,
                w_a,
                w_t,
                compute_effective_s(m, mech_map) if use_effective_strength else m.S,
            )
        )
        for m in scorable
    ]
    count = len(scorable)
    cat_sum = round2(sum(hm_values))
    avg = round2(cat_sum / count) if count > 0 else 0.0
    return {"count": count, "sum": cat_sum, "avg": avg}


def category_has_applicable_surface(
    cat: str, mechs: list[Mechanism], eligible_ids: set[str] | None = None
) -> bool:
    """Return whether a category should retain weight in H_total.

    A category is removed from cross-category normalization only when every
    independent mechanism in it is truly N/A. Unfinished mechanisms keep the
    category applicable so incomplete data is not hidden by renormalization.
    """
    return any(
        m.category == cat
        and m.status not in {"na", "xref"}
        and (eligible_ids is None or m.id in eligible_ids)
        for m in mechs
    )


def get_effective_category_weights(
    taxonomy: dict,
    mechs: list[Mechanism],
    threat_model: str = "general_purpose_server",
    eligible_ids: set[str] | None = None,
    *,
    categories: Sequence[str] | None = None,
) -> dict[str, float]:
    """Get category weights renormalized over applicable categories."""
    cats = list(categories) if categories is not None else categories_of(taxonomy)
    base_weights = get_category_weights(taxonomy, threat_model)
    applicable = [cat for cat in cats if category_has_applicable_surface(cat, mechs, eligible_ids)]
    denominator = sum(base_weights[cat] for cat in applicable)
    if denominator <= 0:
        return {cat: 0.0 for cat in cats}
    if abs(denominator - 1.0) < 1e-12:
        return {cat: (base_weights[cat] if cat in applicable else 0.0) for cat in cats}
    return {cat: (base_weights[cat] / denominator if cat in applicable else 0.0) for cat in cats}


def compute_implemented_quality(
    taxonomy: dict,
    mechs: list[Mechanism],
    profile: str = "balanced",
    threat_model: str = "general_purpose_server",
    *,
    categories: Sequence[str] | None = None,
) -> float:
    """Return category-weighted H(M) quality over implemented mechanisms only.

    This is deliberately diagnostic rather than a replacement ranking: each
    category average excludes P=0 rows, and category weights are renormalized
    over categories with at least one present mechanism.
    """
    cats = list(categories) if categories is not None else categories_of(taxonomy)
    w = get_weights(taxonomy, profile)
    base_weights = get_category_weights(taxonomy, threat_model)
    mech_map = {m.id: m for m in mechs}
    present_by_category = {
        cat: [m for m in mechs if m.category == cat and m.status in SCORABLE_STATUSES and m.P == 1]
        for cat in cats
    }
    represented = [cat for cat in cats if present_by_category[cat]]
    denominator = sum(base_weights[cat] for cat in represented)
    if denominator <= 0:
        return 0.0

    w_d, w_s, w_a, w_t = w
    weighted_terms = []
    for cat in represented:
        values = [
            round2(
                compute_hm(
                    m,
                    w_d,
                    w_s,
                    w_a,
                    w_t,
                    compute_effective_s(m, mech_map),
                )
            )
            for m in present_by_category[cat]
        ]
        average = round2(sum(values) / len(values))
        weighted_terms.append(round3(base_weights[cat] / denominator * average))
    return round2(sum(weighted_terms))


def compute_derived_metrics(
    taxonomy: dict,
    mechs: list[Mechanism],
    profile: str = "balanced",
    threat_model: str = "general_purpose_server",
    *,
    categories: Sequence[str] | None = None,
) -> dict:
    """Compute breadth and implemented-mechanism diagnostics."""
    scorable = [m for m in mechs if m.status in SCORABLE_STATUSES]
    mech_map = {m.id: m for m in mechs}
    n = len(scorable)
    present = sum(1 for m in scorable if m.P == 1)
    default_on = sum(1 for m in scorable if m.P == 1 and m.D >= 2)
    mandatory = sum(1 for m in scorable if m.P == 1 and m.D == 3)
    strength_sum = sum(compute_effective_s(m, mech_map) for m in scorable if m.P == 1)
    strength_max = 3 * n if n > 0 else 1
    absent = sum(1 for m in scorable if m.P == 0)
    na_count = sum(1 for m in mechs if m.status == "na")
    independent_total = sum(1 for m in mechs if m.status != "xref")
    return {
        "total_scored": n,
        "present": present,
        "default_on": default_on,
        "strength_sum": strength_sum,
        "strength_max": strength_max,
        "absent": absent,
        "coverage_pct": round(present / n * 100) if n > 0 else 0,
        "default_pct": round(default_on / n * 100) if n > 0 else 0,
        "mandatory": mandatory,
        "mandatory_pct": round(mandatory / n * 100) if n > 0 else 0,
        "default_among_present_pct": round(default_on / present * 100) if present > 0 else 0,
        "strength_pct": round(strength_sum / strength_max * 100) if strength_max > 0 else 0,
        "implemented_quality": compute_implemented_quality(
            taxonomy, mechs, profile, threat_model, categories=categories
        ),
        "na_count": na_count,
        "na_pct": round(na_count / independent_total * 100) if independent_total > 0 else 0,
    }


def compute_htotal(
    taxonomy: dict,
    mechs: list[Mechanism],
    profile: str = "balanced",
    threat_model: str = "general_purpose_server",
    *,
    eligible_ids: set[str] | None = None,
    use_effective_strength: bool = True,
    categories: Sequence[str] | None = None,
) -> float:
    """Compute H_total for a given weight profile and threat model."""
    cats = list(categories) if categories is not None else categories_of(taxonomy)
    w = get_weights(taxonomy, profile)
    cat_weights = get_effective_category_weights(
        taxonomy, mechs, threat_model, eligible_ids, categories=cats
    )
    weighted_terms = []
    for cat in cats:
        data = compute_category(
            cat,
            mechs,
            w,
            eligible_ids=eligible_ids,
            use_effective_strength=use_effective_strength,
        )
        alpha = cat_weights[cat]
        weighted_terms.append(round3(alpha * data["avg"]))
    return round2(sum(weighted_terms))


def compute_shared_surface_htotals(
    taxonomy: dict,
    left: list[Mechanism],
    right: list[Mechanism],
    profile: str = "balanced",
    threat_model: str = "general_purpose_server",
    *,
    categories: Sequence[str] | None = None,
) -> tuple[float, float, int]:
    """Compute pairwise totals over mechanism IDs scored for both systems."""
    right_status = {m.id: m.status for m in right}
    shared_ids = {
        m.id
        for m in left
        if m.status in SCORABLE_STATUSES and right_status.get(m.id) in SCORABLE_STATUSES
    }
    return (
        compute_htotal(
            taxonomy, left, profile, threat_model, eligible_ids=shared_ids, categories=categories
        ),
        compute_htotal(
            taxonomy, right, profile, threat_model, eligible_ids=shared_ids, categories=categories
        ),
        len(shared_ids),
    )


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------


def fmt_ru(value: float, decimals: int = 2) -> str:
    """Format a number with Russian comma notation for LaTeX."""
    formatted = f"{value:.{decimals}f}"
    return formatted.replace(".", "{,}")


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def validate_taxonomy(
    taxonomy: dict, expected_category_counts: dict[str, int] | None = None
) -> list[str]:
    """Validate taxonomy structure.

    ``expected_category_counts`` is an optional redundancy check: a consumer that
    pins the catalogue size (a paper that prints "77 mechanisms") passes its own
    numbers and gets an error when the catalogue drifts from them.
    """
    errors = []

    mechs = taxonomy.get("mechanisms", {})

    if expected_category_counts is not None:
        expected_total = sum(expected_category_counts.values())
        if len(mechs) != expected_total:
            errors.append(f"Taxonomy has {len(mechs)} mechanisms, expected {expected_total}")

        # Verify per-category counts
        cat_counts: dict[str, int] = {}
        for _mech_id, data in mechs.items():
            cat = data["category"]
            cat_counts[cat] = cat_counts.get(cat, 0) + 1

        for cat, expected in expected_category_counts.items():
            actual = cat_counts.get(cat, 0)
            if actual != expected:
                errors.append(f"Taxonomy {cat}: {actual} mechanisms, expected {expected}")

    # Check ID-category consistency
    for mech_id, data in mechs.items():
        expected_cat = category_from_id(mech_id)
        if expected_cat != data["category"]:
            errors.append(f"{mech_id}: ID implies {expected_cat}, declared {data['category']}")

    # Check unique IDs
    ids = list(mechs.keys())
    if len(ids) != len(set(ids)):
        errors.append("Taxonomy has duplicate mechanism IDs")

    # xref_target must point to an existing mechanism (and not to itself)
    for mech_id, data in mechs.items():
        target = data.get("xref_target")
        if target is None:
            continue
        if target not in mechs:
            errors.append(f"{mech_id}: xref_target '{target}' is not a known mechanism id")
        elif target == mech_id:
            errors.append(f"{mech_id}: xref_target points to itself")

    # Strength dependencies must reference active, independent mechanisms.
    dependency_graph: dict[str, tuple[str, ...]] = {}
    for mech_id, data in mechs.items():
        dependencies = tuple(data.get("dependencies", ()))
        dependency_graph[mech_id] = dependencies
        for dependency_id in dependencies:
            if dependency_id not in mechs:
                errors.append(
                    f"{mech_id}: dependency '{dependency_id}' is not a known mechanism id"
                )
            elif dependency_id == mech_id:
                errors.append(f"{mech_id}: dependency points to itself")
            elif mechs[dependency_id].get("xref_target"):
                errors.append(f"{mech_id}: dependency '{dependency_id}' is a cross-reference")

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit_dependency(mech_id: str) -> None:
        if mech_id in visited:
            return
        if mech_id in visiting:
            errors.append(f"Dependency cycle contains '{mech_id}'")
            return
        visiting.add(mech_id)
        for dependency_id in dependency_graph.get(mech_id, ()):
            if dependency_id in dependency_graph:
                visit_dependency(dependency_id)
        visiting.remove(mech_id)
        visited.add(mech_id)

    for mech_id in dependency_graph:
        visit_dependency(mech_id)

    # Validate weight profiles
    for profile_name, weights in taxonomy.get("dimension_weights", {}).items():
        w_sum = sum(weights.values())
        if abs(w_sum - 1.0) > 1e-9:
            errors.append(f"Dimension weights '{profile_name}' sum to {w_sum}, expected 1.0")

    for model_name, weights in taxonomy.get("category_weights", {}).items():
        w_sum = sum(weights.values())
        if abs(w_sum - 1.0) > 1e-9:
            errors.append(f"Category weights '{model_name}' sum to {w_sum}, expected 1.0")

    return errors


def review_date_for(taxonomy: dict, os_id: str, base_os_id: str | None = None) -> str | None:
    """Return the review date every completed row of ``os_id`` must carry.

    A per-OS re-review (e.g. tracking a new upstream release) may stamp a later
    date than the catalogue-wide review: ``operating_systems.<os>.review_date``
    overrides the global ``evaluation_review_date`` for that OS and its derived
    columns.
    """
    base = base_os_id if base_os_id is not None else (derived_base(os_id) or os_id)
    os_meta = taxonomy.get("operating_systems", {}).get(base, {})
    return os_meta.get("review_date") or taxonomy.get("evaluation_review_date")


def validate_evaluation(
    taxonomy: dict,
    evaluation: dict,
    mechs: list[Mechanism],
    os_id: str,
    *,
    base_os_id: str | None = None,
    categories: Sequence[str] | None = None,
) -> list[str]:
    """Validate a per-OS evaluation file."""
    errors = []
    prefix = f"[{os_id}]"
    cats = list(categories) if categories is not None else categories_of(taxonomy)

    # All taxonomy mechanisms must be present
    tax_ids = set(taxonomy["mechanisms"].keys())
    eval_ids = set(evaluation.get("mechanisms", {}).keys())
    missing = tax_ids - eval_ids
    extra = eval_ids - tax_ids
    if missing:
        errors.append(f"{prefix} Missing mechanisms: {sorted(missing)}")
    if extra:
        errors.append(f"{prefix} Extra mechanisms not in taxonomy: {sorted(extra)}")

    review_date = review_date_for(taxonomy, os_id, base_os_id)
    raw_mechanisms = evaluation.get("mechanisms", {})
    mech_map = {candidate.id: candidate for candidate in mechs}

    for m in mechs:
        raw = raw_mechanisms.get(m.id, {})

        # Valid status
        if m.status not in ALL_STATUSES:
            errors.append(f"{prefix} {m.id}: invalid status '{m.status}'")
            continue

        # A repository-wide review is complete only when no unfinished rows
        # remain. Draft statuses stay schema-valid so researchers can use them
        # while editing, but the scoring check intentionally rejects them.
        if m.status in {"not_started", "needs_evidence"}:
            errors.append(f"{prefix} {m.id}: unfinished status '{m.status}'")
            continue

        if review_date and str(raw.get("last_updated")) != review_date:
            errors.append(
                f"{prefix} {m.id}: last_updated={raw.get('last_updated')!r}, "
                f"expected repository review date {review_date}"
            )

        if not raw.get("rationale"):
            errors.append(
                f"{prefix} {m.id}: completed row requires an explicit score/applicability rationale"
            )

        # na: P must be None, scores must be zero
        if m.status == "na":
            if m.P is not None:
                errors.append(f"{prefix} {m.id}: N/A mechanism must have P=null, got {m.P}")
            if (m.D, m.S, m.A, m.T) != (0, 0, 0, 0):
                errors.append(
                    f"{prefix} {m.id}: N/A mechanism must have D=S=A=T=0,"
                    f" got D={m.D} S={m.S} A={m.A} T={m.T}"
                )
            rationale = str(raw.get("rationale") or "")
            if not re.search(r"\bN\s*/?\s*A\b|\bnot applicable\b", rationale, re.IGNORECASE):
                errors.append(
                    f"{prefix} {m.id}: N/A rationale must explicitly state N/A/not applicable"
                )
            continue

        # xref: must have a target, scores zero
        if m.status == "xref":
            if not m.xref_target:
                errors.append(f"{prefix} {m.id}: xref mechanism must have xref_target")
            if (m.D, m.S, m.A, m.T) != (0, 0, 0, 0):
                errors.append(
                    f"{prefix} {m.id}: xref mechanism must have D=S=A=T=0,"
                    f" got D={m.D} S={m.S} A={m.A} T={m.T}"
                )
            continue

        # scored: validate ranges
        if m.P not in (0, 1):
            errors.append(f"{prefix} {m.id}: P={m.P} not in {{0, 1}}")

        for dim, val in [("D", m.D), ("S", m.S), ("A", m.A), ("T", m.T)]:
            if val < 0 or val > 3:
                errors.append(f"{prefix} {m.id}: {dim}={val} out of range [0, 3]")

        # P=0 implies all zeros
        if m.P == 0 and (m.D, m.S, m.A, m.T) != (0, 0, 0, 0):
            errors.append(
                f"{prefix} {m.id}: P=0 but D={m.D} S={m.S} A={m.A} T={m.T} (expected all zeros)"
            )
        if m.P == 0:
            implementation = raw.get("implementation") or {}
            if not (implementation.get("source_files") or implementation.get("config_options")):
                errors.append(
                    f"{prefix} {m.id}: P=0 requires source_files or config_options "
                    "that delimit the searched implementation surface"
                )
            rationale = str(raw.get("rationale") or "")
            if not re.search(r"\bP\s*=\s*0\b", rationale):
                errors.append(f"{prefix} {m.id}: absence rationale must explicitly state P=0")

        # P=1 implies some score
        if m.P == 1 and m.D + m.S + m.A + m.T == 0:
            errors.append(f"{prefix} {m.id}: P=1 but all dimensions zero")

        if m.P == 1:
            implementation = raw.get("implementation") or {}
            if not (implementation.get("source_files") or implementation.get("config_options")):
                errors.append(
                    f"{prefix} {m.id}: P=1 requires source_files or config_options evidence"
                )
            if m.T_age is None or m.T_maintained is None:
                errors.append(f"{prefix} {m.id}: P=1 requires both T_age and T_maintained")
            rationale = str(raw.get("rationale") or "")
            if not re.search(rf"\bS\s*=\s*{m.S}\b", rationale):
                errors.append(
                    f"{prefix} {m.id}: rationale must state the recorded strength S={m.S}"
                )

            # A dependency cap makes the published S differ from the S the
            # rationale argues for (§4.7). Without an explanation the table and
            # the prose contradict each other, so require the rationale to name
            # at least one capping prerequisite.
            effective_s = compute_effective_s(m, mech_map)
            if effective_s < m.S:
                capping = capping_dependencies(m, mech_map)
                if not any(re.search(rf"\b{re.escape(dep)}\b", rationale) for dep in capping):
                    errors.append(
                        f"{prefix} {m.id}: S_eff={effective_s} < S={m.S}; rationale must name a "
                        f"capping prerequisite ({', '.join(capping)}) and why it lowers strength"
                    )

        # T = min(T_age, T_maintained) check
        if m.T_age is not None and m.T_maintained is not None:
            expected_t = min(m.T_age, m.T_maintained)
            if expected_t != m.T:
                errors.append(
                    f"{prefix} {m.id}: T={m.T} but min(T_age={m.T_age},"
                    f" T_maintained={m.T_maintained})={expected_t}"
                )

    # H(M) range check
    w = get_weights(taxonomy)
    mech_map = {candidate.id: candidate for candidate in mechs}
    for m in mechs:
        if m.status != "scored":
            continue
        hm = round2(compute_hm(m, *w, compute_effective_s(m, mech_map)))
        if hm < 0.0 or hm > 3.0:
            errors.append(f"{prefix} {m.id}: H(M)={hm} out of range [0, 3]")

    # Category averages in range
    for cat in cats:
        data = compute_category(cat, mechs, w)
        if data["count"] > 0 and (data["avg"] < 0.0 or data["avg"] > 3.0):
            errors.append(f"{prefix} {cat}: avg={data['avg']} out of range [0, 3]")

    return errors
