"""Adjudication records: validate, reconcile, measure agreement.

The cells no rule can settle are decided by two arbiters who each see the same
packet and never each other's answer. A decision is a small JSON file that
names the packet it was made on (by hash), so it is only ever applied to that
exact evidence; when the evidence is unchanged a later run reuses the decision
instead of asking again, which is what makes a re-run reproduce the first one.

Where the two arbiters agree the cell is settled. Where they differ a third
arbiter, shown both answers, decides; a cell nobody can settle is reported for a
human. Cohen's kappa between the first two is the run's inter-rater reliability.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import diff, packet, rules

SCHEMA = "evalos.decision/1"
PROTOCOL = 1
ARBITERS = ("A", "B")
TIEBREAK = "C"
CELLS = ("presence", "D", "S", "A", "T_age", "T_maintained")
PRESENCE_VALUES = (rules.PRESENT, rules.ABSENT, rules.NA)


def decision_path(run_root: Path, os_id: str, arbiter: str, mechanism: str) -> Path:
    return run_root / "decisions" / os_id / arbiter / f"{mechanism}.json"


def needs_decision(pkt: dict) -> bool:
    return bool(pkt["proposals"]["adjudicate"])


def validate(decision: dict, pkt: dict) -> list[str]:
    """Return every reason ``decision`` cannot be applied to ``pkt``."""
    errors: list[str] = []
    mechanism = pkt["key"]["mechanism"]
    if decision.get("schema") != SCHEMA:
        errors.append(f"schema must be {SCHEMA!r}")
    if decision.get("mechanism") != mechanism or decision.get("os") != pkt["key"]["os"]:
        errors.append("os/mechanism do not match the packet")
    if decision.get("packet_sha256") != pkt["sha256"]:
        errors.append("packet_sha256 does not match: the decision was made on other evidence")
    if decision.get("arbiter") not in (*ARBITERS, TIEBREAK):
        errors.append(f"arbiter must be one of {(*ARBITERS, TIEBREAK)}")

    presence = decision.get("presence")
    if presence not in PRESENCE_VALUES:
        errors.append(f"presence must be one of {PRESENCE_VALUES}")
        return errors
    reasons = decision.get("reasons") or {}
    if not str(reasons.get("presence") or "").strip():
        errors.append("reasons.presence is required")

    proposed = pkt["proposals"]["presence"]
    if proposed["value"] in (rules.XREF,):
        errors.append("the mechanism is a cross-reference; it takes no decision")
    if (
        proposed["rule"] == "R-NA-HW"
        and presence != rules.NA
        and not str((decision.get("overrides") or {}).get("presence") or "").strip()
    ):
        errors.append(
            "the target profile lacks hardware this mechanism requires "
            f"({', '.join(proposed.get('missing_hw', []))}); to score it anyway give "
            "overrides.presence with the reason"
        )

    known = {hit["hid"] for hit in pkt["hits"]}
    evidence = decision.get("evidence") or []
    unknown = [hid for hid in evidence if hid not in known]
    if unknown:
        errors.append(f"evidence cites hits that are not in the packet: {unknown}")

    if presence != rules.PRESENT:
        extra = [dim for dim in ("D", "S", "A") if decision.get(dim) not in (None, 0)]
        if extra:
            errors.append(f"{presence} rows score nothing; drop {extra}")
        return errors

    if not evidence:
        errors.append("a present mechanism must cite at least one hit id as evidence")
    for dim, low in (("D", 1), ("S", 1), ("A", 1)):
        value = decision.get(dim)
        if not isinstance(value, int) or not low <= value <= 3:
            errors.append(f"{dim} must be an integer in [{low}, 3] for a present mechanism")
        if not str(reasons.get(dim) or "").strip():
            errors.append(f"reasons.{dim} is required")
    if not str(decision.get("decisive_property") or "").strip():
        errors.append("decisive_property is required (the property that fixes S)")

    overrides = decision.get("overrides") or {}
    for dim in ("T_age", "T_maintained"):
        rule = pkt["proposals"].get(dim) or {}
        value = decision.get(dim, rule.get("value"))
        if not isinstance(value, int) or not 1 <= value <= 3:
            errors.append(f"{dim} must resolve to an integer in [1, 3]")
            continue
        interval = rule.get("interval")
        if rule.get("value") is not None and value != rule["value"]:
            if not str(overrides.get(dim) or "").strip():
                errors.append(
                    f"{dim}={value} differs from the computed {rule['value']}; "
                    f"give overrides.{dim} with the reason"
                )
        elif (
            interval is not None
            and not interval[0] <= value <= interval[1]
            and not str(overrides.get(dim) or "").strip()
        ):
            errors.append(
                f"{dim}={value} is outside the computed interval {interval}; "
                f"give overrides.{dim} with the reason"
            )
    return errors


def resolved_cells(decision: dict, pkt: dict) -> dict:
    """The cell values a decision settles, with computed T filled in."""
    presence = decision["presence"]
    if presence != rules.PRESENT:
        return {"presence": presence}
    cells = {"presence": presence, "D": decision["D"], "S": decision["S"], "A": decision["A"]}
    for dim in ("T_age", "T_maintained"):
        rule = pkt["proposals"].get(dim) or {}
        cells[dim] = decision.get(dim, rule.get("value"))
    return cells


def load(run_root: Path, os_id: str, arbiter: str, mechanism: str) -> dict | None:
    path = decision_path(run_root, os_id, arbiter, mechanism)
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def usable(decision: dict | None, pkt: dict) -> bool:
    return decision is not None and not validate(decision, pkt)


def pending(run_root: Path, os_id: str, packets: dict[str, dict]) -> dict[str, list[str]]:
    """Mechanisms each arbiter still has to decide (including stale decisions)."""
    out: dict[str, list[str]] = {arbiter: [] for arbiter in (*ARBITERS, TIEBREAK)}
    for mechanism, pkt in packets.items():
        if not needs_decision(pkt):
            continue
        decisions = {a: load(run_root, os_id, a, mechanism) for a in ARBITERS}
        for arbiter in ARBITERS:
            if not usable(decisions[arbiter], pkt):
                out[arbiter].append(mechanism)
        if all(usable(decisions[a], pkt) for a in ARBITERS):
            settled = [d for d in decisions.values() if d is not None]
            first, second = (resolved_cells(d, pkt) for d in settled)
            if first != second and not usable(load(run_root, os_id, TIEBREAK, mechanism), pkt):
                out[TIEBREAK].append(mechanism)
    return out


def reconcile(run_root: Path, os_id: str, packets: dict[str, dict]) -> dict:
    """Settle every adjudicated mechanism and report how the arbiters agreed."""
    final: dict[str, dict] = {}
    conflicts: list[dict] = []
    unresolved: list[str] = []
    needs_human: list[str] = []
    pairs: dict[str, list[tuple]] = {cell: [] for cell in CELLS}

    for mechanism, pkt in packets.items():
        if not needs_decision(pkt):
            continue
        decisions = {a: load(run_root, os_id, a, mechanism) for a in ARBITERS}
        if not all(usable(decisions[a], pkt) for a in ARBITERS):
            unresolved.append(mechanism)
            continue
        first, second = decisions["A"], decisions["B"]
        assert first is not None and second is not None
        cells_a, cells_b = resolved_cells(first, pkt), resolved_cells(second, pkt)
        pairs["presence"].append((cells_a["presence"], cells_b["presence"]))
        if cells_a["presence"] == cells_b["presence"] == rules.PRESENT:
            for cell in CELLS[1:]:
                if cells_a.get(cell) is not None and cells_b.get(cell) is not None:
                    pairs[cell].append((cells_a[cell], cells_b[cell]))

        chosen = first
        if cells_a != cells_b:
            differing = sorted(cell for cell in CELLS if cells_a.get(cell) != cells_b.get(cell))
            third = load(run_root, os_id, TIEBREAK, mechanism)
            record = {"mechanism": mechanism, "cells": differing, "A": cells_a, "B": cells_b}
            if usable(third, pkt):
                assert third is not None
                chosen = third
                record["C"] = resolved_cells(third, pkt)
            else:
                unresolved.append(mechanism)
                conflicts.append(record)
                continue
            conflicts.append(record)
        if chosen.get("needs_human") or first.get("needs_human") or second.get("needs_human"):
            needs_human.append(mechanism)
        final[mechanism] = chosen

    agreement = {}
    for cell, items in pairs.items():
        if not items:
            continue
        kappa = diff.cohen_kappa(items, ordinal=cell != "presence")
        agreement[cell] = {
            "compared": len(items),
            "exact_pct": round(100 * sum(a == b for a, b in items) / len(items), 1),
            "kappa": None if kappa is None else round(kappa, 3),
        }
    return {
        "final": final,
        "agreement": agreement,
        "conflicts": conflicts,
        "unresolved": sorted(set(unresolved)),
        "needs_human": sorted(set(needs_human)),
    }


def requested_probes(run_root: Path, os_id: str, packets: dict[str, dict]) -> dict[str, list[dict]]:
    """Probe requests carried by decisions that still apply to their packet."""
    out: dict[str, list[dict]] = {}
    for mechanism, pkt in packets.items():
        for arbiter in (*ARBITERS, TIEBREAK):
            found = load(run_root, os_id, arbiter, mechanism)
            if found is None or found.get("packet_sha256") != pkt["sha256"]:
                continue
            items = [item for item in found.get("requested_probes") or [] if item.get("pattern")]
            if items:
                out.setdefault(mechanism, []).extend(items)
    return out


def template(pkt: dict, arbiter: str) -> dict:
    """The decision skeleton an arbiter fills in for a packet."""
    return {
        "schema": SCHEMA,
        "os": pkt["key"]["os"],
        "mechanism": pkt["key"]["mechanism"],
        "arbiter": arbiter,
        "packet_sha256": pkt["sha256"],
        "presence": pkt["proposals"]["presence"]["value"],
        "D": None,
        "S": None,
        "A": None,
        "evidence": [],
        "decisive_property": "",
        "reasons": {"presence": "", "D": "", "S": "", "A": ""},
        "overrides": {},
        "needs_human": False,
        "requested_probes": [],
    }


def write(run_root: Path, decision: dict) -> Path:
    path = decision_path(run_root, decision["os"], decision["arbiter"], decision["mechanism"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(packet.canonical(decision), encoding="utf-8")
    return path
