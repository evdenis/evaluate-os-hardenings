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
# "found": lines a finder pointed at (packet.FOUND); they come first in a packet.
ROLES = ("found", "presence", "enable", "anti")
DECLARATION = "declaration"
# Guards are read off the best-ranked hits of each role: further down the
# ranking a file is less likely to be the mechanism and its build conditions
# belong to whatever subsystem it happens to sit in.
GUARD_HITS = {"found": 5, "presence": 5, "enable": 6, "anti": 2}


MAX_SETTINGS = 8
SETTING_FILES = {"found": 5, "presence": 5, "enable": 3}
# A setting declared this many lines from a matched line is listed first.
NEAR_LINES = 40


def settings_near(facts: ConfigFacts, hits: list[dict]) -> list[dict]:
    """Run-time settings declared in the files of the best-ranked hits.

    A sysctl or boot parameter that switches a mechanism is usually declared
    in the file that implements it. Those nearest a matched line come first.
    """
    found: list[tuple[int, str, int, dict]] = []
    seen: dict[str, int] = {}
    paths: set[str] = set()
    for hit in hits:
        role = hit["role"]
        if not hit["in_target"] or role not in SETTING_FILES or hit["path"] in paths:
            continue
        seen[role] = seen.get(role, 0) + 1
        if seen[role] > SETTING_FILES[role]:
            continue
        paths.add(hit["path"])
        matched = [number for number, _ in hit["lines"]] or [1]
        for setting in facts.settings(hit["path"]):
            distance = min(abs(setting.line - number) for number in matched)
            found.append(
                (
                    distance,
                    hit["path"],
                    setting.line,
                    {
                        "kind": setting.kind,
                        "name": setting.name,
                        "path": hit["path"],
                        "line": setting.line,
                        "text": setting.text,
                        "initial": setting.initial,
                        "hid": hit["hid"],
                    },
                )
            )
    found.sort(key=lambda item: (item[0] > NEAR_LINES, item[0], item[1], item[2]))
    return [
        {"rid": f"r{index}", **item[3]} for index, item in enumerate(found[:MAX_SETTINGS], start=1)
    ]


def analyse(facts: ConfigFacts, hits: list[dict]) -> tuple[list[dict], dict[str, list[dict]]]:
    """Return ``(switches, compiled)``.

    ``switches`` is the ranked list of candidate switches. ``compiled`` maps a
    hit id to the options that hit is compiled under, settable or not. A hit
    with role ``declaration`` is a place where options are declared; only the
    options named on its lines are taken from it.
    """
    found: dict[str, dict] = {}
    compiled: dict[str, list[dict]] = {}

    def entry(option: Option) -> dict:
        return found.setdefault(option.key, {"option": option, "gates": {}, "named_in": []})

    seen: dict[str, int] = {}
    for hit in hits:
        if not hit["in_target"] or hit["role"] not in (*ROLES, DECLARATION):
            continue
        seen[hit["role"]] = seen.get(hit["role"], 0) + 1
        numbers = [number for number, _ in hit["lines"]] or [1]
        under = []
        ranked_high = seen[hit["role"]] <= GUARD_HITS.get(hit["role"], 0)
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
