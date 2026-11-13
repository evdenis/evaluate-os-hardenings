"""Offline checks of the default-state machinery against reference evaluations.

No model is called. Three questions, each answerable from a collected run, the
presence votes already on file and the reference evaluations:

state    where a reference names an option and says how it is set, does the
         resolver say the same?
recall   is the option a reference bases D on among the switches the program
         lists for that mechanism?
interim  what D would follow from the stored presence votes alone, reading
         their cited switch and evidence through the looked-up facts? This is
         the rule the default-state packets replace; it shows what the facts
         are worth before any new vote.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from pathlib import Path

from . import decide, goldset, probes, rules
from .config.resolve import OFF, ON, ConfigFacts

_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")
_OFF_RE = re.compile(
    r"not set|=\s*n\b|commented out|not in GENERIC|default[:=\s(]+(n|0|off|false)\b|opt-in|"
    r"\bdisabled\b|off by default|DEFAULT OFF|not enabled|is not\b",
    re.IGNORECASE,
)
_ON_RE = re.compile(
    r"=\s*[ym]\b|in GENERIC|default[:=\s(]+(y|1|on|true)\b|\benabled\b|DEFAULT ON|on by default|"
    r"=\s*1\b|is set\b",
    re.IGNORECASE,
)


def reference_options(facts: ConfigFacts, row: dict) -> list[tuple[str, str | None]]:
    """Settable options a reference row names, each with the state it states."""
    implementation = row.get("implementation") or {}
    entries = [str(item) for item in implementation.get("config_options") or []]
    entries.append(str(implementation.get("default_state") or ""))
    out: dict[str, str | None] = {}
    for entry in entries:
        for match in _TOKEN_RE.finditer(entry):
            option = facts.option(match.group(0))
            if option is None or not option.settable or option.key in out:
                continue
            tail = entry[match.end() : match.end() + 80]
            stated = None
            if _OFF_RE.search(tail):
                stated = OFF
            elif _ON_RE.search(tail):
                stated = ON
            out[option.key] = stated
    return list(out.items())


def interim_d(default: dict, votes: list[dict]) -> int | None:
    """D from presence votes read through the default-state packet's facts."""
    present = [vote for vote in votes if vote["present"]]
    if not present:
        return None
    by_hit: dict[str, list[tuple[dict, str | None]]] = {}
    for item in default["switches"]:
        for hid in item["named_in"]:
            by_hit.setdefault(hid, []).append((item, None))
        for gate in item["gates"]:
            by_hit.setdefault(gate["hid"], []).append((item, gate["when"]))

    def active(item: dict, when: str | None) -> bool | None:
        if item["state"] not in (ON, OFF):
            return None
        on = item["state"] == ON
        return on if when in (None, "set") else not on

    cap = default["mechanism"].get("default_cap")
    cited = [vote["switch"] for vote in present if vote.get("switch")]
    voted_on = sum(bool(vote.get("baseline_on")) for vote in present if vote.get("switch"))
    if 2 * len(cited) >= len(present):
        counts = Counter(cited)
        hid = min(counts, key=lambda key: (-counts[key], key))
        state = None
        for item, when in by_hit.get(hid, []):
            state = active(item, when)
            if state is not None:
                break
        if state is None:
            state = 2 * voted_on > len(cited)
        return rules.default_state(True, state, False, cap)
    support = Counter(hid for vote in present for hid in vote["evidence"])
    evidence = {hid for hid, count in support.items() if 2 * count >= len(present)}
    states = []
    for hid in sorted(evidence):
        gates = [active(item, when) for item, when in by_hit.get(hid, []) if when is not None]
        if gates:
            states.append(all(state is not False for state in gates))
    if not states:
        return rules.default_state(False, False, False, cap)
    return rules.default_state(True, any(states), False, cap)


def check_os(
    taxonomy: dict,
    eval_dir: Path,
    repo: Path,
    profile: probes.Profile,
    baseline: list[tuple[str, Path]],
    run_root: Path,
    os_id: str,
    items: Mapping[str, dict],
) -> dict:
    facts = ConfigFacts(repo, probes.tracked_files(repo), profile, baseline)
    gold = goldset.load_gold(eval_dir, taxonomy, os_id)
    reference = (__import__("yaml").safe_load((eval_dir / f"evaluation-{os_id}.yaml").read_text()))[
        "mechanisms"
    ]

    state_rows: list[dict] = []
    recall_rows: list[dict] = []
    d_rows: list[dict] = []
    for mechanism in taxonomy["mechanisms"]:
        row = gold[mechanism]
        if row.presence != "present":
            continue
        named = reference_options(facts, reference[mechanism])
        for key, stated in named:
            if stated is None:
                continue
            option = facts.option(key)
            assert option is not None
            state_rows.append(
                {
                    "mechanism": mechanism,
                    "option": key,
                    "reference": stated,
                    "resolved": facts.state(option).state,
                }
            )
        default = items.get(decide.DEFAULT_PREFIX + mechanism)
        if default is None:
            continue
        pkt = items[mechanism]
        votes = [
            found
            for slot in decide.SLOTS
            if (found := decide.load(run_root, os_id, slot, mechanism)) is not None
            and "present" in found
            and found.get("packet_sha256") == pkt["sha256"]
        ]
        if not votes or 2 * sum(vote["present"] for vote in votes) <= len(votes):
            continue  # D is only asked about what the run finds present
        if named and row.cells["D"] in (1, 2):
            listed = {item["name"] for item in default["switches"]}
            recall_rows.append(
                {
                    "mechanism": mechanism,
                    "named": [key for key, _ in named],
                    "listed": sorted(listed),
                    "found": bool(listed & {key for key, _ in named}),
                }
            )
        groups = {"all": votes}
        if len(votes) >= 6:
            groups.update({"first": votes[:3], "second": votes[3:6]})
        values = {name: interim_d(default, group) for name, group in groups.items()}
        d_rows.append(
            {
                "mechanism": mechanism,
                "reference": row.cells["D"],
                "interim": values["all"],
                "first": values.get("first"),
                "second": values.get("second"),
            }
        )

    def share(rows: list[dict], good) -> dict:
        hits = sum(1 for item in rows if good(item))
        return {
            "rows": len(rows),
            "match": hits,
            "pct": round(100 * hits / len(rows), 1) if rows else None,
        }

    return {
        "os": os_id,
        "baseline": facts.baseline_kinds,
        "state": share(state_rows, lambda item: item["reference"] == item["resolved"]),
        "recall": share(recall_rows, lambda item: item["found"]),
        "interim_d": share(d_rows, lambda item: item["reference"] == item["interim"]),
        "interim_flips": sum(
            1
            for item in d_rows
            if item["first"] is not None
            and item["second"] is not None
            and item["first"] != item["second"]
        ),
        "state_misses": [item for item in state_rows if item["reference"] != item["resolved"]],
        "recall_misses": [item for item in recall_rows if not item["found"]],
        "d_rows": d_rows,
    }


def format_report(results: list[dict]) -> str:
    lines = [
        "kernel      state match        switch recall      interim D (stored votes)   flips",
    ]
    totals = {key: [0, 0] for key in ("state", "recall", "interim_d")}
    for result in results:
        cells = []
        for key in ("state", "recall", "interim_d"):
            data = result[key]
            totals[key][0] += data["match"]
            totals[key][1] += data["rows"]
            cells.append(f"{data['match']:>3}/{data['rows']:<3} {data['pct'] or 0:5.1f}%")
        lines.append(
            f"{result['os']:<10}  {cells[0]:<18} {cells[1]:<18} {cells[2]:<26} "
            f"{result['interim_flips']}"
        )
    pooled = [
        f"{match:>3}/{rows:<3} {100 * match / rows if rows else 0:5.1f}%"
        for match, rows in totals.values()
    ]
    lines.append(f"{'pooled':<10}  {pooled[0]:<18} {pooled[1]:<18} {pooled[2]:<26}")
    return "\n".join(lines)
