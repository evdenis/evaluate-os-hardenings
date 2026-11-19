"""Turn packets and settled cells into evaluation rows.

Nothing here reads the source tree or asks a model: a row is a pure function of
its packet and its settled cells. Every sentence is assembled by this script
from the scores and the rule that produced them, and citations are the packet's
own ranking of hits — so two runs that settle the same cells write the same
bytes, and the phrases the validator requires ("P=0", "S=2", "N/A", the capping
prerequisite) are present by construction.
"""

from __future__ import annotations

import re

from . import rules, scoring_core

SAFE_PATH_RE = re.compile(r"^[^\s:*?\[\]]+$")


def _sentence(text: object) -> str:
    text = " ".join(str(text or "").split()).rstrip(".")
    return text + "." if text else ""


def _citation(hit: dict) -> str | None:
    """Render a packet hit as a ``source_files`` entry the evidence gate accepts."""
    path = hit["path"]
    if not SAFE_PATH_RE.match(path) or ".." in path.split("/"):
        return None
    note = ", ".join(probe.split(".", 1)[-1] for probe in hit["probes"])
    numbers = [line[0] for line in hit["lines"]]
    if numbers:
        first, last = min(numbers), max(numbers)
        span = f":{first}" if first == last else f":{first}-{last}"
    else:
        span = ""
    return f"{path}{span} ({note})"


def _citations(
    pkt: dict, hit_ids: list[str], fallback_roles: tuple[str, ...], limit: int
) -> list[str]:
    hits = {hit["hid"]: hit for hit in pkt["hits"]}
    chosen = [hits[hid] for hid in hit_ids if hid in hits]
    if not chosen:
        for role in fallback_roles:
            chosen += [
                hits[hid] for hid in pkt["hits_by_role"].get(role, []) if hits[hid]["in_target"]
            ]
    out: list[str] = []
    for hit in chosen:
        text = _citation(hit)
        if text is not None and text not in out:
            out.append(text)
    return out[:limit]


def _searched(pkt: dict) -> str:
    probes = [p for p in pkt["probes"] if p["role"] in ("presence", "enable")]
    in_target = sum(p["hits_in_target"] for p in probes)
    elsewhere = sum(p["hits"] - p["hits_in_target"] for p in probes)
    return (
        f"searched {len(probes)} presence/enablement probes at {pkt['pins']['repo']['ref'][:12]}: "
        f"{in_target} hits in the evaluated target, {elsewhere} outside it"
    )


def _zero(status: str, presence: int | None, t: int | None) -> dict:
    return {
        "status": status,
        "P": presence,
        "D": 0,
        "S": 0,
        "A": 0,
        "T": 0,
        "T_age": t,
        "T_maintained": t,
    }


D_TEXT = {
    3: "always on; no supported way to turn it off was found",
    2: "on in the evaluated baseline, and it can be turned off",
    1: "off in the evaluated baseline, or protecting only what opts in",
}
S_TEXT = "nominal strength of this mechanism class; not assessed per implementation"
S_TEXT_LANG = "guaranteed by the implementation language for all code written in it"
A_TEXT = {3: "part of the core design", 2: "an in-tree option or subsystem"}
ABSENT_TEXT = {
    "R-P0-NONE": "no probe for this mechanism matches anything in the tree",
    "R-P0-OOT": (
        "matches exist only outside the evaluated target: in code for other architectures "
        "or boards, or in user programs shipped beside the kernel"
    ),
    "R-P0-VOTE": (
        "the matches in the evaluated target were examined and do not implement this mechanism"
    ),
}


def row_for(pkt: dict, cells: dict | None, review_date: str, tree: dict) -> dict:
    """Build the evaluation row of one mechanism from its settled cells."""
    mech = pkt["mechanism"]
    base_impl = {"status": None, "config_options": [], "source_files": [], "default_state": None}
    tail = {
        "commits": [],
        "discussions": [],
        "references": [],
        "bypass_references": [],
        "fork_notes": None,
    }
    if cells is None:
        return {"status": "needs_evidence"}
    presence, rule = cells["presence"], cells["rule"]

    if presence == rules.XREF:
        return {
            **_zero("xref", 0, 0),
            "implementation": base_impl,
            **tail,
            "rationale": f"xref: scored under {mech['xref_target']}; not counted here.",
            "last_updated": review_date,
        }

    if presence == rules.NA:
        if rule == "R-NA-HW":
            missing = ", ".join(pkt["proposals"]["presence"].get("missing_hw", []))
            why = (
                f"the mechanism requires {missing}, which the evaluated target "
                f"({pkt['target']['arch']}) does not provide"
            )
        else:
            why = (
                f"the surface this mechanism hardens ({cells['fact']}) does not exist in the "
                "evaluated kernel"
            )
        return {
            **_zero("na", None, None),
            "implementation": {**base_impl, "status": "not applicable"},
            **tail,
            "rationale": f"N/A: {why}.",
            "last_updated": review_date,
        }

    if presence == rules.ABSENT:
        sources = (
            _citations(pkt, [], ("found", "presence", "enable"), 3) if rule == "R-P0-VOTE" else []
        )
        return {
            **_zero("scored", 0, 0),
            "implementation": {
                **base_impl,
                "status": "absent",
                "config_options": [] if sources else [_searched(pkt)],
                "source_files": sources,
            },
            **tail,
            "rationale": f"P=0: {ABSENT_TEXT[rule]} ({_searched(pkt)}).",
            "last_updated": review_date,
        }

    d, s, a = cells["D"], cells["S"], cells["A"]
    t_age, t_maintained = cells["T_age"], cells["T_maintained"]
    history = pkt.get("history") or {}
    commits = []
    for intro in history.get("introductions") or []:
        if intro.get("commit") and intro.get("date") and not intro.get("left_censored"):
            entry = {
                "hash": intro["commit"],
                "date": intro["date"],
                "description": intro.get("subject") or f"introduces {intro['path']}",
            }
            if entry["hash"] not in [c["hash"] for c in commits]:
                commits.append(entry)
    commits.sort(key=lambda item: (item["date"], item["hash"]))

    maintenance = history.get("maintenance") or {}
    window = history.get("window") or {}
    t_text = f"T_age={t_age}, T_maintained={t_maintained}"
    if maintenance:
        t_text += (
            f" ({maintenance['commits']} substantive commits on the cited files between "
            f"{window.get('since')} and {window.get('until')})"
        )
    else:
        t_text += " (from the history of the tree as a whole)"
    sources = _citations(pkt, [], ("found", "presence", "enable"), 8)
    options: list[str] = []
    switch = cells.get("switch")
    d_text = D_TEXT[d]
    if switch:
        described = switch["name"]
        if switch.get("state"):
            described += f" ({switch['state']} in the evaluated baseline: {switch['why']})"
        options = [described]
        d_text += f"; switch: {switch['name']}"
    if rule == "R-P1-LANG":
        share = tree["memory-safe-language"]["share_bp"] / 100
        how = (
            "provided by construction by the kernel's memory-safe implementation language "
            f"({share:.1f}% of its core code)"
        )
        if not sources:
            options = [f"memory-safe implementation language: {share:.1f}% of core code bytes"]
    else:
        how = "implemented in the evaluated target (see source_files)"
    rationale = (
        f"P=1: {how}. D={d}: {d_text}. S={s}; decisive property: "
        f"{S_TEXT_LANG if rule == 'R-P1-LANG' else S_TEXT}. "
        f"A={a}: {A_TEXT[a]}. {t_text}."
    )
    return {
        "status": "scored",
        "P": 1,
        "D": d,
        "S": s,
        "A": a,
        "T": min(t_age, t_maintained),
        "T_age": t_age,
        "T_maintained": t_maintained,
        "implementation": {
            **base_impl,
            "status": "present",
            "config_options": options,
            "source_files": sources,
            "default_state": D_TEXT[d],
        },
        **tail,
        "commits": commits,
        "rationale": rationale,
        "last_updated": review_date,
    }


def explain_caps(taxonomy: dict, evaluation: dict) -> None:
    """Name the capping prerequisite wherever effective Strength is below raw S.

    The cap is arithmetic over the finished table (spec §4.7), so the sentence
    is added after every row exists rather than asked of an arbiter.
    """
    mechanisms = scoring_core.build_mechanisms(taxonomy, evaluation)
    mech_map = {m.id: m for m in mechanisms}
    for m in mechanisms:
        if m.status != "scored" or m.P != 1:
            continue
        effective = scoring_core.compute_effective_s(m, mech_map)
        if effective >= m.S:
            continue
        parts = []
        for dep_id in scoring_core.capping_dependencies(m, mech_map):
            dep = mech_map[dep_id]
            state = "absent" if dep.P != 1 else f"S={dep.S}"
            parts.append(f"{dep_id} ({state})")
        row = evaluation["mechanisms"][m.id]
        row["rationale"] = (
            row["rationale"].rstrip()
            + f" Effective strength is capped at {effective} by its prerequisite "
            + ", ".join(parts)
            + "."
        )


def header_for(os_id: str, manifest: dict) -> dict:
    """The evaluation header, from the run's own inputs and nothing else."""
    pins = manifest["pins"]
    target = pins["target"]
    baseline = ", ".join(target["baseline"]) or "the tree's defaults"
    return {
        "os": os_id,
        "schema_version": 1,
        "baseline_class": "shipped-default",
        "default_config": (
            f"{os_id} @ {pins['repo']['ref']}, target {target['arch']}, baseline: {baseline}"
        ),
        "comparator_configs": [],
    }


def build_evaluation(
    taxonomy: dict,
    os_id: str,
    items: dict[str, dict],
    settled: dict[str, dict],
    manifest: dict,
) -> dict:
    """Assemble the whole candidate evaluation of a system."""
    review_date = manifest["pins"]["review_date"]
    evaluation: dict = header_for(os_id, manifest)
    rows = {}
    for mechanism in taxonomy["mechanisms"]:
        pkt = items.get(mechanism)
        if pkt is None:
            rows[mechanism] = {"status": "not_started"}
        else:
            rows[mechanism] = row_for(pkt, settled.get(mechanism), review_date, manifest["tree"])
    evaluation["mechanisms"] = rows
    explain_caps(taxonomy, evaluation)
    return evaluation
