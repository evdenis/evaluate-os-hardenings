"""Turn packets and settled decisions into evaluation rows.

Nothing here reads the source tree or asks a model: a row is a pure function of
its packet and its decision. The arbiter contributes the values and a sentence
per value; the script writes everything else — status, zeros, T, citations with
line ranges taken from the packet's hits, introducing commits, the review date —
and assembles the rationale so the phrases the validator requires ("P=0",
"S=2", "N/A", the capping prerequisite) are present by construction.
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
            chosen += [hits[hid] for hid in pkt["hits_by_role"].get(role, [])]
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


def row_for(pkt: dict, decision: dict | None, review_date: str) -> dict:
    """Build the evaluation row of one mechanism."""
    proposal = pkt["proposals"]["presence"]
    mech = pkt["mechanism"]
    base_impl = {"status": None, "config_options": [], "source_files": [], "default_state": None}
    tail = {
        "commits": [],
        "discussions": [],
        "references": [],
        "bypass_references": [],
        "fork_notes": None,
    }

    if proposal["value"] == rules.XREF:
        return {
            **_zero("xref", 0, 0),
            "implementation": base_impl,
            **tail,
            "rationale": f"xref: scored under {mech['xref_target']}; not counted here.",
            "last_updated": review_date,
        }

    if decision is None and proposal["rule"] == "R-NA-HW":
        missing = ", ".join(proposal.get("missing_hw", []))
        return {
            **_zero("na", None, None),
            "implementation": base_impl,
            **tail,
            "rationale": (
                f"N/A: the mechanism requires {missing}, which the evaluated target "
                f"({pkt['target']['arch']}) does not have; the threat surface it addresses "
                "does not exist on this platform."
            ),
            "last_updated": review_date,
        }

    if decision is None:
        return {"status": "needs_evidence"}

    reasons = decision.get("reasons") or {}
    presence = decision["presence"]
    if presence == rules.NA:
        return {
            **_zero("na", None, None),
            "implementation": {**base_impl, "status": _sentence(reasons.get("presence")) or None},
            **tail,
            "rationale": "N/A: " + _sentence(reasons.get("presence")),
            "last_updated": review_date,
        }

    if presence == rules.ABSENT:
        sources = _citations(pkt, decision.get("evidence") or [], ("surface", "presence"), 3)
        return {
            **_zero("scored", 0, 0),
            "implementation": {
                **base_impl,
                "status": "absent",
                "config_options": [] if sources else [_searched(pkt)],
                "source_files": sources,
            },
            **tail,
            "rationale": f"P=0: {_sentence(reasons.get('presence'))} ({_searched(pkt)}.)",
            "last_updated": review_date,
        }

    t_values = {}
    for dim in ("T_age", "T_maintained"):
        t_values[dim] = decision.get(dim, (pkt["proposals"].get(dim) or {}).get("value"))
    t_age, t_maintained = t_values["T_age"], t_values["T_maintained"]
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

    overrides = decision.get("overrides") or {}
    maintenance = history.get("maintenance") or {}
    window = history.get("window") or {}
    t_text = f"T_age={t_age}, T_maintained={t_maintained}"
    if maintenance:
        t_text += (
            f" ({maintenance['commits']} substantive commits on the cited files between "
            f"{window.get('since')} and {window.get('until')})"
        )
    for dim in ("T_age", "T_maintained"):
        if overrides.get(dim):
            t_text += f"; {dim} set by review: {_sentence(overrides[dim]).rstrip('.')}"
    rationale = " ".join(
        part
        for part in (
            f"P=1: {_sentence(reasons.get('presence'))}",
            f"D={decision['D']}: {_sentence(reasons.get('D'))}",
            f"S={decision['S']}; decisive property: {_sentence(decision.get('decisive_property'))}",
            _sentence(reasons.get("S")),
            f"A={decision['A']}: {_sentence(reasons.get('A'))}",
            t_text + ".",
        )
        if part
    )
    return {
        "status": "scored",
        "P": 1,
        "D": decision["D"],
        "S": decision["S"],
        "A": decision["A"],
        "T": min(t_age, t_maintained),
        "T_age": t_age,
        "T_maintained": t_maintained,
        "implementation": {
            **base_impl,
            "status": _sentence(reasons.get("presence")) or None,
            "source_files": _citations(pkt, decision.get("evidence") or [], ("presence",), 8),
            "default_state": _sentence(reasons.get("D")) or None,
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


def build_evaluation(
    taxonomy: dict,
    os_id: str,
    packets: dict[str, dict],
    decisions: dict[str, dict],
    header: dict | None = None,
) -> dict:
    """Assemble the whole candidate evaluation of a system."""
    review_date = scoring_core.review_date_for(taxonomy, os_id) or ""
    evaluation: dict = {
        "os": os_id,
        "schema_version": 1,
        "baseline_class": "shipped-default",
        "default_config": "TBD",
        "comparator_configs": [],
    }
    for key, value in (header or {}).items():
        if key not in {"os", "mechanisms"} and not key.startswith("arm64"):
            evaluation[key] = value
    rows = {}
    for mechanism in taxonomy["mechanisms"]:
        pkt = packets.get(mechanism)
        if pkt is None:
            rows[mechanism] = {"status": "not_started"}
        else:
            rows[mechanism] = row_for(pkt, decisions.get(mechanism), review_date)
    evaluation["mechanisms"] = rows
    explain_caps(taxonomy, evaluation)
    return evaluation
