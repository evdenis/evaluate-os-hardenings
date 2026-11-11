"""Generate the empty evaluation of a system straight from the catalogue.

Every catalogue mechanism gets a ``not_started`` row, in catalogue order, so the
skeleton cannot fall out of step with the catalogue the way a hand-maintained
template does.
"""

from __future__ import annotations

from . import yaml_io

HEADER_DEFAULTS = {
    "schema_version": 1,
    "baseline_class": "shipped-default",
    "default_config": "TBD",
    "comparator_configs": [],
}


def scaffold(taxonomy: dict, os_id: str, header: dict | None = None) -> dict:
    """Return an evaluation dict with one ``not_started`` row per mechanism."""
    evaluation: dict = {"os": os_id, **HEADER_DEFAULTS}
    for key, value in (header or {}).items():
        if key not in {"os", "mechanisms"}:
            evaluation[key] = value
    evaluation["mechanisms"] = {
        mechanism_id: {"status": "not_started"} for mechanism_id in taxonomy["mechanisms"]
    }
    return evaluation


def render(taxonomy: dict, os_id: str, header: dict | None = None) -> str:
    os_meta = taxonomy.get("operating_systems", {}).get(os_id, {})
    name = os_meta.get("name", os_id)
    comment = (
        f"{name} kernel hardening evaluation — generated skeleton.\n"
        "Rows are filled by `evalos fill`; do not edit scores by hand."
    )
    return yaml_io.render_evaluation(scaffold(taxonomy, os_id, header), comment)


def missing_and_extra(taxonomy: dict, evaluation: dict) -> tuple[list[str], list[str]]:
    """Return mechanism ids the evaluation lacks and ids the catalogue does not know."""
    wanted = list(taxonomy["mechanisms"])
    present = list(evaluation.get("mechanisms", {}))
    return (
        [mid for mid in wanted if mid not in present],
        [mid for mid in present if mid not in wanted],
    )
