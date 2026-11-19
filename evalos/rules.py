"""Deterministic verdicts and proposals derived from evidence.

Rules settle every cell that can be settled without judgement and say which
rule did it. What is left for the arbiters is narrow: whether hits that exist
in the evaluated target really are the mechanism as the catalogue defines it,
and two closed questions about its default state.

Settled by rule
  status     cross-references; "not applicable" from the target architecture
             or from a surface fact; "absent" when nothing in the evaluated
             target matches; "present" by a memory-safe implementation language
             for the mechanisms the catalogue marks
  S          the catalogue's nominal strength of the mechanism class
  A          from D (see ``depth``)
  T_age, T_maintained   from history (see ``packet``)
  D          derived from the arbiters' closed answers about switches whose
             state the program looked up (see ``default_state``, ``switches``)
"""

from __future__ import annotations

from collections.abc import Sequence

from .probes import ProbeResult, Profile

# Presence classes, as in goldset.presence_class.
PRESENT, ABSENT, NA, XREF = "present", "absent", "na", "xref"
CERTAIN, VOTE = "certain", "vote"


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
    tax: dict,
    entry: dict,
    profile: Profile,
    results: Sequence[ProbeResult],
    *,
    surface: dict | None = None,
    memory_safe: bool = False,
    found_in_target: bool = False,
) -> dict:
    """Settle or propose whether a mechanism is present, absent or not applicable.

    R-XREF        the catalogue scores the mechanism under another id
    R-NA-HW       the target architecture lacks hardware the mechanism requires
    R-NA-SURFACE  the surface the mechanism hardens does not exist (settled fact)
    R-P1-LANG     the kernel's memory-safe language provides it by construction
    R-P0-NONE     no presence or enablement evidence anywhere in the tree
    R-P0-OOT      such evidence exists only outside the evaluated target: for
                  other architectures or boards, or in user programs
    R-P0-FOUND    no probe hit in target, but a reader of the tree pointed at
                  lines there (``found_in_target``)
    R-P1-HIGH     a high-specificity presence or enablement probe hit in target
    R-P1-MULTI    two different medium-specificity probes hit in target
    R-P0-WEAK     only low-specificity or a single medium hit in target

    The first six are verdicts (``confidence: certain``). The others are
    proposals the arbiters confirm or overturn (``confidence: vote``): a hit in
    the evaluated target is evidence, not proof, and so is a line somebody
    pointed at.

    ``surface`` is the mechanism's surface fact as far as collection could
    settle it: ``{"fact": name, "answer": "yes" | "no" | None}``. A surface
    that does not exist makes the mechanism not applicable whatever its own
    probes hit. An answer of None means the arbiters decide the fact; the
    mechanism is voted on meanwhile and becomes "not applicable" afterwards if
    the fact comes out "no".
    """
    if tax.get("xref_target"):
        return {"value": XREF, "rule": "R-XREF", "confidence": CERTAIN}
    missing = [feature for feature in entry.get("requires_hw") or [] if feature not in profile.hw]
    if missing:
        return {"value": NA, "rule": "R-NA-HW", "confidence": CERTAIN, "missing_hw": missing}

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

    if surface is not None and surface.get("answer") == "no":
        return {
            "value": NA,
            "rule": "R-NA-SURFACE",
            "confidence": CERTAIN,
            "fact": surface["fact"],
        }
    if entry.get("language_safe") and memory_safe:
        return {
            "value": PRESENT,
            "rule": "R-P1-LANG",
            "confidence": CERTAIN,
            "D": 3,
            "S": int(entry["language_safe"]["S"]),
        }

    proposal: dict
    if not any_in_target and found_in_target:
        proposal = {"value": ABSENT, "rule": "R-P0-FOUND", "confidence": VOTE}
    elif not any_in_target:
        proposal = {
            "value": ABSENT,
            "rule": "R-P0-OOT" if any_out_of_target else "R-P0-NONE",
            "confidence": CERTAIN,
        }
    elif high:
        proposal = {"value": PRESENT, "rule": "R-P1-HIGH", "confidence": VOTE, "files": len(high)}
    elif len(medium_probes) >= 2:
        proposal = {"value": PRESENT, "rule": "R-P1-MULTI", "confidence": VOTE}
    else:
        proposal = {"value": ABSENT, "rule": "R-P0-WEAK", "confidence": VOTE}
    if anti:
        proposal["anti_evidence_files"] = len(anti)
    if surface is not None:
        proposal["fact"] = surface["fact"]
    return proposal


def needs_adjudication(proposal: dict) -> bool:
    return proposal["confidence"] != CERTAIN


def depth(default_state: int) -> int:
    """Architectural depth from the default state.

    A mechanism with no supported switch (D=3) is part of the design (A=3); one
    that can be configured is an in-tree option (A=2). A=1, a mechanism kept
    outside the kernel's own tree, cannot be seen from the tree and is not
    produced. Against 438 present reference rows this agrees on 82.9%, which is
    what two free-scoring arbiters reached, and it cannot vary between runs.
    """
    return 3 if default_state == 3 else 2


NOMINAL_STRENGTH = 2


def strength(entry: dict) -> int:
    """S of a present mechanism: the catalogue's nominal value for its class.

    Strength is not judged per implementation. Arbiters answering closed
    questions about enforcement and coverage from search hits agreed with
    reference evaluations on 18 of 36 cells where this constant agreed on 23,
    and their answers were the largest source of difference between two runs
    of the same tree. A mechanism the rubric fixes regardless of system
    (hardware-enforced access prevention, a language guarantee) carries its
    own value in the catalogue.
    """
    return int(entry.get("strength", NOMINAL_STRENGTH))


def default_state(switch: bool, active: bool, cap: dict | None = None) -> int:
    """D from closed answers about a mechanism that is present.

    3  nothing turns it off: no supported switch
    2  there is a switch and the mechanism is on in the evaluated baseline
    1  there is a switch and the baseline leaves it off

    ``cap`` carries the two ceilings the rubric states for every system: a
    mechanism that hardware gates is at most 2 (it is on only where the CPU
    has the feature), and so is one that is by nature a facility processes
    choose to use (it is scored on the kernel's own posture).

    Whether a mechanism that is built in still protects only what opts in was
    asked of the arbiters as a third question and is not scored: over 122 rows
    it changed three results, none of them towards the reference. What a
    search shows rarely settles it.
    """
    value = 3 if not switch else (2 if active else 1)
    if cap:
        value = min(value, int(cap["max"]))
    return value
