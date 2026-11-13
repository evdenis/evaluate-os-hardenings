"""Adjudication: closed answers, validation, vote aggregation, agreement.

What no rule can settle is put to independent arbiters. Each arbiter is one
*vote*: it sees the same packets as every other vote and never another vote's
answer. An answer is closed — it picks from fixed options and cites hits of the
packet — and names the packet it was made on by hash, so it is only ever
applied to that exact evidence.

Two kinds of packet are voted on:

fact        does a surface exist in this kernel: ``yes`` or ``no``
mechanism   is it present as the catalogue defines it
default     for a mechanism that may be present: which of the switches and
            run-time settings the program found controls it, and is the
            mechanism on given the state shown

Scores are not asked for. D is computed from the default-state answers by a
fixed table (``rules.default_state``); S is the catalogue's nominal value, A
follows from D, T from history. A mechanism packet still carries the two
switch questions of an earlier protocol; they are no longer scored.
Votes are combined without any arbiter seeing another: the majority for
presence, the median for a score, and a surface is absent only if every vote
says so. Which packets go into which batch, their order, and the exact text
of each arbiter's task are all computed (see ``brief``).
"""

from __future__ import annotations

import json
from itertools import combinations
from pathlib import Path

from . import diff, packet, rules

SCHEMA = "evalos.decision/3"
SLOTS = tuple(f"v{index}" for index in range(1, 7))
DEFAULT_VOTES = 3
# Cells compared between votes.
VOTE_CELLS = ("answer", "presence", "D")
DEFAULT_PREFIX = packet.DEFAULT_PREFIX
DEFAULT_GAPS = ("none", "switch-not-shown", "state-not-shown")
# Default-state packets are small: more of them fit what one arbiter reads.
DEFAULT_BATCH_MAX_PACKETS = 40
DEFAULT_BATCH_MAX_BYTES = 150_000
YES, NO = "yes", "no"
# What an arbiter may report as missing from a packet. Collected for catalogue
# maintenance; never acted on inside a run.
GAPS = ("none", "implementation-not-shown", "default-not-shown")
# A batch is what one arbiter reads in one go.
# Measured cost is per arbiter far more than per packet, so batches are as
# large as an arbiter can read with care.
BATCH_MAX_PACKETS = 30
BATCH_MAX_BYTES = 300_000


def decision_path(run_root: Path, os_id: str, slot: str, item: str) -> Path:
    return run_root / "decisions" / os_id / slot / f"{item}.json"


def slots_for(votes: int) -> tuple[str, ...]:
    if not 1 <= votes <= len(SLOTS):
        raise SystemExit(f"votes must be between 1 and {len(SLOTS)}")
    return SLOTS[:votes]


def needs_decision(pkt: dict) -> bool:
    return bool(pkt["proposals"]["adjudicate"])


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _cited(decision: dict, pkt: dict, errors: list[str]) -> list[dict]:
    known = {hit["hid"]: hit for hit in pkt["hits"]}
    evidence = decision.get("evidence")
    if not isinstance(evidence, list):
        errors.append("evidence must be a list of hit ids")
        return []
    unknown = [hid for hid in evidence if hid not in known]
    if unknown:
        errors.append(f"evidence cites hits that are not in the packet: {unknown}")
    return [known[hid] for hid in evidence if hid in known]


def validate(decision: dict, pkt: dict) -> list[str]:
    """Return every reason ``decision`` cannot be applied to ``pkt``."""
    errors: list[str] = []
    if decision.get("schema") != SCHEMA:
        errors.append(f"schema must be {SCHEMA!r}")
    if decision.get("id") != pkt["key"]["id"] or decision.get("os") != pkt["key"]["os"]:
        errors.append("os/id do not match the packet")
    if decision.get("packet_sha256") != pkt["sha256"]:
        errors.append("packet_sha256 does not match: the answer was given on other evidence")
    if decision.get("arbiter") not in SLOTS:
        errors.append(f"arbiter must be one of {SLOTS}")
    if not needs_decision(pkt):
        errors.append("this packet is settled by rule; it takes no answer")
        return errors

    if pkt["kind"] == "default":
        return [*errors, *_validate_default(decision, pkt)]
    cited = _cited(decision, pkt, errors)

    if pkt["kind"] == "fact":
        if decision.get("answer") not in (YES, NO):
            errors.append('answer must be "yes" or "no"')
        elif decision["answer"] == YES and not any(hit["in_target"] for hit in cited):
            errors.append('"yes" must cite at least one hit that is in target')
        return errors

    present = decision.get("present")
    if not isinstance(present, bool):
        errors.append("present must be true or false")
        return errors
    if decision.get("gap", "none") not in GAPS:
        errors.append(f"gap must be one of {GAPS}")
    answers = ("switch", "baseline_on")
    if not present:
        extra = [name for name in answers if decision.get(name) is not None]
        if extra:
            errors.append(f"an absent mechanism takes no further answers; set {extra} to null")
        return errors

    if not any(hit["in_target"] for hit in cited):
        errors.append("a present mechanism must cite at least one hit that is in target")
    switch = decision.get("switch")
    if switch is not None and switch not in {hit["hid"] for hit in pkt["hits"]}:
        errors.append("switch must be null or the id of the hit that shows the switch")
    baseline_on = decision.get("baseline_on")
    if switch is None and baseline_on is not None:
        errors.append("baseline_on must be null when there is no switch")
    if switch is not None and not isinstance(baseline_on, bool):
        errors.append("baseline_on must be true or false when a switch is cited")
    return errors


def _validate_default(decision: dict, pkt: dict) -> list[str]:
    errors: list[str] = []
    known = (
        {item["sid"] for item in pkt["switches"]}
        | {item["rid"] for item in pkt["settings"]}
        | {hit["hid"] for hit in pkt["hits"]}
    )
    switch = decision.get("switch")
    if switch is not None and switch not in known:
        errors.append(
            "switch must be null, the id of a listed switch (s1, …), of a listed run-time "
            "setting (r1, …), or of a hit whose own lines show the switch"
        )
    active = decision.get("active")
    if switch is None and active is not None:
        errors.append("active must be null when there is no switch")
    if switch is not None and not isinstance(active, bool):
        errors.append("active must be true or false when a switch is given")
    if decision.get("gap", "none") not in DEFAULT_GAPS:
        errors.append(f"gap must be one of {DEFAULT_GAPS}")
    return errors


def resolved_cells(decision: dict, pkt: dict) -> dict:
    """The cell values one answer amounts to."""
    if pkt["kind"] == "fact":
        return {"answer": decision["answer"]}
    if pkt["kind"] == "default":
        return {
            "D": rules.default_state(
                decision["switch"] is not None,
                bool(decision["active"]),
                pkt["mechanism"].get("default_cap"),
            )
        }
    return {"presence": rules.PRESENT if decision["present"] else rules.ABSENT}


def load(run_root: Path, os_id: str, slot: str, item: str) -> dict | None:
    path = decision_path(run_root, os_id, slot, item)
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def usable(decision: dict | None, pkt: dict) -> bool:
    return decision is not None and not validate(decision, pkt)


def write(run_root: Path, decision: dict) -> Path:
    path = decision_path(run_root, decision["os"], decision["arbiter"], decision["id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(packet.canonical(decision), encoding="utf-8")
    return path


def submit(
    run_root: Path,
    os_id: str,
    slot: str,
    items: dict[str, dict],
    answers: list,
    briefs: dict[str, str] | None = None,
) -> dict:
    """Validate an arbiter's answers and store the ones that apply.

    Each answer is completed with the fields the arbiter does not choose
    (schema, slot, packet hash, the hash of the instructions for that kind of
    packet) before it is validated, so an arbiter cannot mislabel its answer.
    """
    stored: list[str] = []
    problems: dict[str, list[str]] = {}
    for answer in answers:
        if not isinstance(answer, dict) or answer.get("id") not in items:
            problems.setdefault("?", []).append(f"not an answer for this run: {answer!r:.120}")
            continue
        pkt = items[answer["id"]]
        decision = {
            **answer,
            "schema": SCHEMA,
            "os": os_id,
            "arbiter": slot,
            "packet_sha256": pkt["sha256"],
            "brief_sha256": (briefs or {}).get(batch_kind(pkt)),
        }
        errors = validate(decision, pkt)
        if errors:
            problems[answer["id"]] = errors
            continue
        write(run_root, decision)
        stored.append(answer["id"])
    return {"stored": sorted(stored), "problems": problems}


def import_answers(
    source_root: Path,
    source_items: dict[str, dict],
    run_root: Path,
    os_id: str,
    items: dict[str, dict],
    slots: tuple[str, ...],
    briefs: dict[str, str],
) -> dict[str, int]:
    """Carry over answers of another run that were given on identical evidence.

    An answer applies when the arbiter was shown exactly what a new one would
    be shown: the packet's evidence (everything but its pins) and the
    arbiters' instructions are both unchanged, and the answer was valid for
    the packet it was given on. Everything else stays pending. This is what
    makes a change to one probe, one definition or the profile cost only the
    votes on the packets it actually changes.
    """
    out = {"imported": 0, "stale": 0}
    for item, pkt in items.items():
        old = source_items.get(item)
        same = old is not None and packet.evidence_digest(old) == packet.evidence_digest(pkt)
        for slot in slots:
            if not needs_decision(pkt) or load(run_root, os_id, slot, item) is not None:
                continue
            found = load(source_root, os_id, slot, item)
            if found is None:
                continue
            unchanged = found.get("brief_sha256") == briefs.get(batch_kind(pkt))
            if same and unchanged and usable(found, old):
                carried = {
                    **found,
                    "packet_sha256": pkt["sha256"],
                    "carried_from": found.get("carried_from") or found["packet_sha256"],
                }
                write(run_root, carried)
                out["imported"] += 1
            else:
                out["stale"] += 1
    return out


# ---------------------------------------------------------------------------
# Batches
# ---------------------------------------------------------------------------


def batch_kind(pkt: dict) -> str:
    """Packets answered from the same instructions go in the same batches."""
    return "default" if pkt["kind"] == "default" else "presence"


def batches(items: dict[str, dict], sizes: dict[str, int]) -> list[list[str]]:
    """Split the packets that need answers into fixed batches.

    Facts come first, then mechanisms in catalogue order, then default-state
    packets, each kind packed up to its own limits; a batch never mixes
    presence and default-state packets, which have different instructions. The
    split depends only on the packets, never on which votes already exist.
    """
    out: list[list[str]] = []
    for kind, max_packets, max_bytes in (
        ("presence", BATCH_MAX_PACKETS, BATCH_MAX_BYTES),
        ("default", DEFAULT_BATCH_MAX_PACKETS, DEFAULT_BATCH_MAX_BYTES),
    ):
        current: list[str] = []
        current_bytes = 0
        for item, pkt in items.items():
            if not needs_decision(pkt) or batch_kind(pkt) != kind:
                continue
            size = sizes.get(item, 0)
            if current and (len(current) >= max_packets or current_bytes + size > max_bytes):
                out.append(current)
                current, current_bytes = [], 0
            current.append(item)
            current_bytes += size
        if current:
            out.append(current)
    return out


def possibly_present(run_root: Path, os_id: str, items: dict[str, dict], default_id: str) -> bool:
    """Whether a default-state packet can still matter.

    It cannot once presence votes are on file and none of them finds the
    mechanism: D is asked only about what may be present. With no presence
    vote yet the answer is yes, so both kinds can be voted on at once.
    """
    mechanism = default_id[len(DEFAULT_PREFIX) :]
    pkt = items.get(mechanism)
    if pkt is None:
        return True
    votes = [
        found
        for slot in SLOTS
        if usable(found := load(run_root, os_id, slot, mechanism), pkt) and found is not None
    ]
    return not votes or any(vote["present"] for vote in votes)


def pending(
    run_root: Path, os_id: str, items: dict[str, dict], slots: tuple[str, ...]
) -> dict[str, list[str]]:
    """Packets each vote still has to answer (including stale answers)."""
    out: dict[str, list[str]] = {slot: [] for slot in slots}
    for item, pkt in items.items():
        if not needs_decision(pkt):
            continue
        if pkt["kind"] == "default" and not possibly_present(run_root, os_id, items, item):
            continue
        for slot in slots:
            if not usable(load(run_root, os_id, slot, item), pkt):
                out[slot].append(item)
    return out


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def _median(values: list[int]) -> int:
    """Lower median: with an even number of votes the more conservative score."""
    ordered = sorted(values)
    return ordered[(len(ordered) - 1) // 2]


def settle_fact(pkt: dict, votes: list[dict]) -> dict:
    """A surface is absent only when collection or every vote says so."""
    proposal = pkt["proposals"]["fact"]
    if proposal["answer"] is not None:
        return {"answer": proposal["answer"], "rule": proposal["rule"]}
    answers = [vote["answer"] for vote in votes]
    answer = NO if answers and all(item == NO for item in answers) else YES
    return {"answer": answer, "rule": "R-FACT-VOTE", "yes_votes": answers.count(YES)}


def settle_default(pkt: dict, votes: list[dict]) -> dict:
    """D of a present mechanism from its default-state votes, with the switch
    most of the votes behind that value named."""
    values = [resolved_cells(vote, pkt)["D"] for vote in votes]
    settled = _median(values)
    behind: dict[str, int] = {}
    for vote, value in zip(votes, values, strict=True):
        if value == settled and vote["switch"] is not None:
            behind[vote["switch"]] = behind.get(vote["switch"], 0) + 1
    out: dict = {"D": settled}
    if behind:
        chosen = min(behind, key=lambda key: (-behind[key], key))
        out["switch"] = describe_switch(pkt, chosen)
    return out


def describe_switch(pkt: dict, chosen: str) -> dict:
    for item in pkt["switches"]:
        if item["sid"] == chosen:
            return {"name": item["name"], "state": item["state"], "why": item["why"]}
    for item in pkt["settings"]:
        if item["rid"] == chosen:
            name = item["name"] or item["text"][:60]
            return {
                "name": f"{item['kind']} {name} ({item['path']}:{item['line']})",
                "state": None,
                "why": "",
            }
    hit = next(hit for hit in pkt["hits"] if hit["hid"] == chosen)
    return {"name": f"a setting shown in {hit['path']}", "state": None, "why": ""}


def settle_mechanism(
    pkt: dict, votes: list[dict], fact: dict | None, default: dict | None = None
) -> dict:
    """Settle every cell of one mechanism from its packet, its votes, its fact
    and, when it is voted present, its settled default state."""
    proposals = pkt["proposals"]
    proposal = proposals["presence"]
    cells: dict = {"rule": proposal["rule"]}
    if fact is not None:
        cells["fact"] = pkt["surface"]["fact"]
    if proposal["confidence"] == rules.CERTAIN:
        presence = proposal["value"]
        if presence == rules.PRESENT:
            cells.update({"D": proposal["D"], "S": proposal["S"]})
    elif fact is not None and fact["answer"] == NO:
        # The surface does not exist: not applicable, whatever was voted.
        presence = rules.NA
        cells["rule"] = "R-NA-SURFACE"
    else:
        answers = [resolved_cells(vote, pkt) for vote in votes]
        yes = [cells_ for cells_ in answers if cells_["presence"] == rules.PRESENT]
        if 2 * len(yes) == len(answers):
            presence = proposal["value"]  # an even split falls back on the rule
        else:
            presence = rules.PRESENT if 2 * len(yes) > len(answers) else rules.ABSENT
        cells["present_votes"] = len(yes)
        if presence == rules.PRESENT:
            if default is None:
                raise LookupError("a mechanism voted present has no settled default state")
            cells.update(default)
            cells["S"] = proposals["S"]["value"]
            cells["rule"] = "R-P1-VOTE"
        else:
            cells["rule"] = "R-P0-VOTE"
    cells["presence"] = presence
    if presence == rules.PRESENT:
        cells["A"] = rules.depth(cells["D"])
        cells["T_age"] = proposals["T_age"]["value"]
        cells["T_maintained"] = proposals["T_maintained"]["value"]
    return cells


def reconcile(run_root: Path, os_id: str, items: dict[str, dict], slots: tuple[str, ...]) -> dict:
    """Settle every fact and mechanism and report how the votes agreed."""
    per_vote: dict[str, dict[str, dict]] = {slot: {} for slot in slots}
    votes_of: dict[str, list[dict]] = {}
    unresolved: list[str] = []
    gaps: list[dict] = []
    for item, pkt in items.items():
        if not needs_decision(pkt):
            continue
        decisions = [load(run_root, os_id, slot, item) for slot in slots]
        if not all(usable(decision, pkt) for decision in decisions):
            # A default-state packet is only owed votes if its mechanism turns
            # out present; that is checked below.
            if pkt["kind"] != "default":
                unresolved.append(item)
            continue
        found = [decision for decision in decisions if decision is not None]
        votes_of[item] = found
        for slot, decision in zip(slots, found, strict=True):
            per_vote[slot][item] = resolved_cells(decision, pkt)
            if decision.get("gap", "none") != "none":
                gaps.append({"id": item, "vote": slot, "gap": decision["gap"]})

    facts: dict[str, dict] = {}
    cells: dict[str, dict] = {}
    for item, pkt in items.items():
        if pkt["kind"] == "fact" and item not in unresolved:
            facts[pkt["fact"]["name"]] = settle_fact(pkt, votes_of.get(item, []))
    for item, pkt in items.items():
        if pkt["kind"] != "mechanism" or item in unresolved:
            continue
        surface = pkt.get("surface")
        fact = None
        if surface is not None:
            fact = facts.get(surface["fact"])
            if fact is None:  # its fact is still waiting for votes
                unresolved.append(item)
                continue
        default_id = DEFAULT_PREFIX + item
        default = None
        if default_id in votes_of:
            default = settle_default(items[default_id], votes_of[default_id])
        try:
            cells[item] = settle_mechanism(pkt, votes_of.get(item, []), fact, default)
        except LookupError:
            unresolved.append(default_id)

    split = []
    for item in votes_of:
        answers = {slot: per_vote[slot][item] for slot in slots}
        if len({json.dumps(value, sort_keys=True) for value in answers.values()}) > 1:
            split.append({"id": item, "votes": answers})
    return {
        "votes": list(slots),
        "facts": facts,
        "cells": cells,
        "agreement": pairwise_agreement(per_vote),
        "unanimous": unanimity(per_vote),
        "split": split,
        "gaps": gaps,
        "unresolved": sorted(set(unresolved)),
    }


def pairwise_agreement(per_vote: dict[str, dict[str, dict]]) -> dict:
    """Agreement between every pair of votes, pooled, per cell.

    Presence is compared on mechanism packets, D on default-state packets.
    """
    pairs: dict[str, list[tuple]] = {cell: [] for cell in VOTE_CELLS}
    for first, second in combinations(sorted(per_vote), 2):
        for item in per_vote[first]:
            if item not in per_vote[second]:
                continue
            a, b = per_vote[first][item], per_vote[second][item]
            for cell in VOTE_CELLS:
                if cell in a and cell in b:
                    pairs[cell].append((a[cell], b[cell]))
    out = {}
    for cell, found in pairs.items():
        if not found:
            continue
        kappa = diff.cohen_kappa(found, ordinal=cell == "D")
        out[cell] = {
            "compared": len(found),
            "exact_pct": round(100 * sum(a == b for a, b in found) / len(found), 1),
            "kappa": None if kappa is None else round(kappa, 3),
        }
    return out


def unanimity(per_vote: dict[str, dict[str, dict]]) -> dict:
    """Share of packets on which every vote gave the same answer, per cell."""
    slots = sorted(per_vote)
    if not slots:
        return {}
    out = {}
    shared = [item for item in per_vote[slots[0]] if all(item in per_vote[s] for s in slots)]
    for cell in VOTE_CELLS:
        total = same = 0
        for item in shared:
            values = [per_vote[slot][item] for slot in slots]
            if not any(cell in value for value in values):
                continue
            total += 1
            same += len({json.dumps(value.get(cell)) for value in values}) == 1
        if total:
            out[cell] = {"packets": total, "unanimous_pct": round(100 * same / total, 1)}
    return out
