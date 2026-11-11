"""Deterministic proposals derived from evidence.

Rules turn what the probes and the history stage found into proposed cell
values, each tagged with the rule that produced it and with how much it should
be trusted. A proposal is never a verdict: ``confidence`` says whether the
adjudicators only need to confirm it or have to decide it.

Strength (S) is deliberately absent — it is the one dimension no rule proposes.
"""

from __future__ import annotations

from collections.abc import Sequence

from .probes import ProbeResult, Profile

# Presence classes, as in goldset.presence_class.
PRESENT, ABSENT, NA, XREF = "present", "absent", "na", "xref"


def _in_target_files(
    results: Sequence[ProbeResult], role: str, spec: str | None = None
) -> set[str]:
    files: set[str] = set()
    for result in results:
        if result.probe.role != role or (spec is not None and result.probe.spec != spec):
            continue
        files.update(hit.path for hit in result.files if hit.in_target)
    return files


def propose_presence(
    tax: dict, entry: dict, profile: Profile, results: Sequence[ProbeResult]
) -> dict:
    """Propose whether a mechanism is present, absent or not applicable.

    R-XREF     the catalogue scores the mechanism under another id
    R-NA-HW    the target lacks hardware the mechanism requires
    R-P1-HIGH  a high-specificity presence or enablement probe hit in target
    R-P1-MULTI two different medium-specificity presence probes hit in target
    R-P0-OOT   presence evidence exists only for other architectures or boards
    R-P0-WEAK  only low-specificity or single medium evidence
    R-P0-NONE  no presence evidence at all in the searched tree

    Only a cross-reference is settled by rule. Every other proposal is a
    starting point the arbiters confirm or overturn: measured against reference
    evaluations, even high-specificity hits name the right presence class only
    about three times in four (a mechanism in the tree is not a mechanism on
    the target; a missing word is not a missing mechanism).
    """
    if tax.get("xref_target"):
        return {"value": XREF, "rule": "R-XREF", "confidence": "certain"}
    missing = [feature for feature in entry.get("requires_hw") or [] if feature not in profile.hw]
    if missing:
        return {
            "value": NA,
            "rule": "R-NA-HW",
            "confidence": "medium",
            "missing_hw": missing,
        }

    high = _in_target_files(results, "presence", "high") | _in_target_files(
        results, "enable", "high"
    )
    medium_probes = {
        result.probe.key
        for result in results
        if result.probe.role in ("presence", "enable")
        and result.probe.spec == "medium"
        and any(hit.in_target for hit in result.files)
    }
    any_in_target = any(
        hit.in_target
        for result in results
        if result.probe.role in ("presence", "enable")
        for hit in result.files
    )
    any_out_of_target = any(
        not hit.in_target
        for result in results
        if result.probe.role in ("presence", "enable")
        for hit in result.files
    )
    anti = _in_target_files(results, "anti")
    equivalents = bool(entry.get("equivalents"))

    proposal: dict
    if high:
        proposal = {
            "value": PRESENT,
            "rule": "R-P1-HIGH",
            "confidence": "low" if anti else "medium",
            "files": len(high),
        }
    elif len(medium_probes) >= 2:
        proposal = {"value": PRESENT, "rule": "R-P1-MULTI", "confidence": "low"}
    elif not any_in_target and any_out_of_target:
        proposal = {"value": ABSENT, "rule": "R-P0-OOT", "confidence": "medium"}
    elif any_in_target:
        proposal = {"value": ABSENT, "rule": "R-P0-WEAK", "confidence": "low"}
    else:
        proposal = {"value": ABSENT, "rule": "R-P0-NONE", "confidence": "medium"}

    if anti:
        proposal["anti_evidence_files"] = len(anti)
    if proposal["value"] == ABSENT and equivalents:
        proposal["confidence"] = "low"
        proposal["note"] = "functional equivalents exist that no lexical probe finds"
    return proposal


def needs_adjudication(proposal: dict) -> bool:
    return proposal["confidence"] not in ("certain", "high")
