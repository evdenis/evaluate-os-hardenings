"""The switches of a mechanism: what could turn it off, and how each is set.

Given the hits of a mechanism's packet and the tree's configuration facts,
this lists the user-settable options that either gate the hit lines (the code
is compiled only when the option is set, or only when it is not) or are named
on them (the hit is the option's own declaration, or a line that tests it).
Each comes with its state in the evaluated baseline.

The list is a statement of fact, not a verdict. Which of these switches, if
any, controls *this* mechanism is a question of meaning and is put to the
arbiters; whether it is on is not.
"""

from __future__ import annotations

from .config.resolve import ConfigFacts, Option

MAX_SWITCHES = 8
ROLES = ("presence", "enable", "anti")
# Guards are read off the best-ranked hits of each role: further down the
# ranking a file is less likely to be the mechanism and its build conditions
# belong to whatever subsystem it happens to sit in.
GUARD_HITS = {"presence": 5, "enable": 6, "anti": 2}


def analyse(facts: ConfigFacts, hits: list[dict]) -> tuple[list[dict], dict[str, list[dict]]]:
    """Return ``(switches, compiled)``.

    ``switches`` is the ranked list of candidate switches. ``compiled`` maps a
    hit id to the options that hit is compiled under, settable or not.
    """
    found: dict[str, dict] = {}
    compiled: dict[str, list[dict]] = {}

    def entry(option: Option) -> dict:
        return found.setdefault(option.key, {"option": option, "gates": {}, "named_in": []})

    seen: dict[str, int] = {}
    for hit in hits:
        if not hit["in_target"] or hit["role"] not in ROLES:
            continue
        seen[hit["role"]] = seen.get(hit["role"], 0) + 1
        numbers = [number for number, _ in hit["lines"]] or [1]
        under = []
        ranked_high = seen[hit["role"]] <= GUARD_HITS[hit["role"]]
        for guard in facts.guards(hit["path"], numbers) if ranked_high else ():
            option = facts.option(guard.option, hit["path"])
            if option is None:
                continue
            state = facts.state(option)
            under.append(
                {
                    "option": option.key,
                    "when": "set" if guard.polarity > 0 else "not set",
                    "settable": option.settable,
                    "state": state.state,
                    "via": guard.via,
                }
            )
            if option.settable:
                entry(option)["gates"][hit["hid"]] = guard.polarity
        if under:
            compiled[hit["hid"]] = under
        for option in facts.named(hit["path"], [(n, t) for n, t in hit["lines"]]):
            if option.settable:
                record = entry(option)
                if hit["hid"] not in record["named_in"]:
                    record["named_in"].append(hit["hid"])

    ranked = sorted(
        found.values(),
        key=lambda item: (-(len(item["gates"]) + len(item["named_in"])), item["option"].key),
    )[:MAX_SWITCHES]
    switches = []
    for index, item in enumerate(ranked, start=1):
        option: Option = item["option"]
        state = facts.state(option)
        switches.append(
            {
                "sid": f"s{index}",
                "name": option.key,
                "system": option.system,
                "declared": option.declared,
                "text": option.text,
                "default": option.default,
                "state": state.state,
                "why": state.why,
                "gates": [
                    {"hid": hid, "when": "set" if polarity > 0 else "not set"}
                    for hid, polarity in sorted(item["gates"].items())
                ],
                "named_in": sorted(item["named_in"]),
            }
        )
    return switches, compiled
