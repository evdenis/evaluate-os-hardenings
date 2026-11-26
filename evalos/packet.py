"""Evidence packets: everything an adjudicator may use to score one mechanism.

A packet is built without judgement from pinned inputs — the catalogue, the
probe files, the checked-out tree at the evaluated ref, its history — and is
written as canonical JSON, so the same inputs give the same bytes and the
packet's hash identifies the evidence a decision was made on. Nothing in a
packet depends on when or where it was built: no timestamps, no absolute paths,
no host names.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path

from . import history, probes, rules, switches
from .config.resolve import ConfigFacts

SCHEMA = "evalos.packet/4"
FACT_SCHEMA = "evalos.fact/1"
DEFAULT_SCHEMA = "evalos.default/2"
DEFAULT_PREFIX = "D-"
# Hits restated in a default-state packet beyond those a switch touches.
DEFAULT_CONTEXT_HITS = 4
DEFAULT_DECLARATION_FILES = 5
DEFAULT_LINES = 3
DEFAULT_LINE_CHARS = 160
FACT_PREFIX = "F-"
FACT_TOP_FILES = {"surface": 10}
FACT_EXCERPT_FILES = {"surface": 5}
# T values of a tree whose history could not be read.
NO_TREE_HISTORY = {"T_age": 2, "T_maintained": 2}
# How much of each kind of evidence a packet carries (totals are always given).
TOP_FILES = {"presence": 12, "enable": 6, "anti": 5, "surface": 5}
HISTORY_FILES = 5
# The 18-month maintenance window ends at the pinned commit's own date. Of the
# anchors tried against reference evaluations this one agrees best (by a hair
# over "upstream branch until the review date"), and it is the only one that
# depends on nothing but the pinned ref.
WINDOW_ANCHOR = "ref-until-ref"


def canonical(data: object) -> str:
    """Serialise to the one byte sequence that represents ``data``."""
    return json.dumps(data, sort_keys=True, ensure_ascii=False, indent=1) + "\n"


def digest(data: object) -> str:
    return hashlib.sha256(canonical(data).encode("utf-8")).hexdigest()


def files_digest(paths: Sequence[Path]) -> str:
    """Hash of a set of input files (probe catalogue, profiles), order-independent."""
    hasher = hashlib.sha256()
    for path in sorted(paths):
        if path.is_file():
            hasher.update(path.name.encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
    return hasher.hexdigest()


# Source shown to the adjudicators, so that they need not (and may not) open
# the tree: for the best files of these roles, a window around each hit line.
EXCERPT_FILES = {"presence": 3, "enable": 2, "anti": 1}
# Lines a finder pointed at (see ``found_hits``): the role of the hits made
# from them, and how many files and lines of them a packet shows.
FOUND = "found"
FOUND_FILES = 6
FOUND_LINES = 6
# Files with lines that show what controls the mechanism, added to a
# default-state packet when the mechanism's own packet had no room for them.
CONTROL_FILES = 4
EXCERPT_CONTEXT = 12
EXCERPT_MAX_LINES = 45
EXCERPT_LINE_CHARS = 200


def mechanism_view(tax: dict, entry: dict) -> dict:
    """What a packet says about the mechanism itself.

    Only the catalogue's definition. Its ``scoring_notes`` and per-system hints
    are left out: they discuss how particular systems were scored.
    """
    return {
        "name": tax["name"],
        "definition": entry.get("definition"),
        "category": tax["category"],
        "vulnerability_class": tax.get("vulnerability_class"),
        "dependencies": list(tax.get("dependencies") or []),
        "xref_target": tax.get("xref_target"),
        "equivalents": list(entry.get("equivalents") or []),
        "requires_hw": list(entry.get("requires_hw") or []),
        "language_safe": entry.get("language_safe"),
        "strength": rules.strength(entry),
    }


def _excerpt(repo: Path, hit: dict) -> dict | None:
    """Fixed windows of source around a hit's lines, merged and capped."""
    numbers = [line[0] for line in hit["lines"]]
    path = repo / hit["path"]
    try:
        text = path.read_bytes().decode("utf-8", "replace").splitlines()
    except OSError:
        return None
    if not numbers:
        numbers = [1]
    spans: list[list[int]] = []
    for number in sorted(numbers):
        low, high = max(1, number - EXCERPT_CONTEXT), min(len(text), number + EXCERPT_CONTEXT)
        if spans and low <= spans[-1][1] + 1:
            spans[-1][1] = max(spans[-1][1], high)
        else:
            spans.append([low, high])
    out: list[dict] = []
    budget = EXCERPT_MAX_LINES
    for low, high in spans:
        if budget <= 0:
            break
        high = min(high, low + budget - 1)
        out.append(
            {
                "start": low,
                "lines": [line[:EXCERPT_LINE_CHARS].rstrip() for line in text[low - 1 : high]],
            }
        )
        budget -= high - low + 1
    return {"hid": hit["hid"], "path": hit["path"], "spans": out}


def _hits(
    results: Sequence[probes.ProbeResult], top_files: dict[str, int]
) -> tuple[list[dict], dict[str, list[str]]]:
    """The best files per role, with the lines that matched, in a fixed order."""
    hits: list[dict] = []
    by_role: dict[str, list[str]] = {}
    for role, limit in top_files.items():
        ranked = probes.rank_files(list(results), roles=(role,))
        lines_by_path: dict[str, list[tuple[int, str, str]]] = {}
        for result in results:
            if result.probe.role != role:
                continue
            for hit in result.files:
                for number, text in hit.lines:
                    lines_by_path.setdefault(hit.path, []).append((number, text, result.probe.key))
        ids = []
        for item in ranked[:limit]:
            hid = f"h{len(hits) + 1:02d}"
            lines = sorted(set(lines_by_path.get(item.path, [])))[: probes.MAX_LINES_PER_FILE]
            hits.append(
                {
                    "hid": hid,
                    "role": role,
                    "path": item.path,
                    "in_target": item.in_target,
                    "tier": item.tier,
                    "score": item.score,
                    "probes": sorted(set(item.probes)),
                    "lines": [[number, text] for number, text, _ in lines],
                }
            )
            ids.append(hid)
        by_role[role] = ids
    return hits, by_role


def _found_files(repo: Path, cites: Sequence[dict]) -> tuple[list[str], dict, dict, dict]:
    """Check the cites against the tree and order the files they name.

    Returns the files in the order packets take them, and for each file the
    lines pointed at, the parts they were pointed at for, and the parts for
    which a line was reported as showing what controls the mechanism.
    """
    lines_of: dict[str, set[int]] = {}
    parts_of: dict[str, set[int]] = {}
    control_of: dict[str, set[int]] = {}
    for cite in cites:
        path, number = cite["path"], cite["line"]
        try:
            text = (repo / path).read_bytes().decode("utf-8", "replace").splitlines()
        except OSError as error:
            raise ValueError(f"found line {path}:{number}: no such file in the tree") from error
        if not 1 <= number <= len(text):
            raise ValueError(f"found line {path}:{number}: the file has {len(text)} lines")
        wanted = " ".join(str(cite.get("text") or "").split())
        if wanted and wanted not in " ".join(text[number - 1].split()):
            raise ValueError(f"found line {path}:{number} does not contain {wanted!r}")
        lines_of.setdefault(path, set()).add(number)
        parts_of.setdefault(path, set()).add(int(cite.get("part") or 0))
        if cite.get("control"):
            control_of.setdefault(path, set()).add(int(cite.get("part") or 0))
    # A file belongs to the first part it was pointed at for.
    by_part: dict[int, list[str]] = {}
    for path in lines_of:
        by_part.setdefault(min(parts_of[path]), []).append(path)
    order: list[tuple[int, int, str]] = []
    for part, paths in by_part.items():
        paths.sort(key=lambda path: (-len(lines_of[path]), path))
        order += [(rank, part, path) for rank, path in enumerate(paths)]
    return [path for _, _, path in sorted(order)], lines_of, parts_of, control_of


def found_order(repo: Path, cites: Sequence[dict]) -> list[str]:
    """The files the cites name, in the order a packet takes them."""
    return _found_files(repo, cites)[0]


def _found_hit(
    repo: Path, profile: probes.Profile, index: int, path: str, lines: set[int], parts: set[int]
) -> dict:
    text = (repo / path).read_bytes().decode("utf-8", "replace").splitlines()
    return {
        "hid": f"f{index:02d}",
        "role": FOUND,
        "path": path,
        "in_target": profile.in_target(path),
        "tier": profile.tier(path),
        "score": 0,
        "probes": [],
        "parts": sorted(parts - {0}),
        "lines": [
            [number, text[number - 1].strip()[: probes.MAX_LINE_CHARS]]
            for number in sorted(lines)[:FOUND_LINES]
        ],
    }


def found_hits(repo: Path, profile: probes.Profile, cites: Sequence[dict]) -> list[dict]:
    """Hits for the lines a reader of the tree pointed at.

    A cite is ``{"path", "line"}``, optionally with ``"text"``, a piece of that
    line, ``"part"``, the number of the part of the definition it was pointed
    at for, and ``"control": true`` when it was reported as showing what
    switches that part. It is evidence only if the tree says the same: the
    file must be there, the line must exist, and the text, when given, must be
    on it.

    A packet shows a limited number of files. They are taken part by part: the
    best file of every part comes before the second-best file of any, so a
    part somebody found is never crowded out by another. Within a part a file
    with more lines pointed at comes first, then the path decides; the same
    cites give the same hits whatever order they come in.
    """
    order, lines_of, parts_of, _ = _found_files(repo, cites)
    return [
        _found_hit(repo, profile, index, path, lines_of[path], parts_of[path])
        for index, path in enumerate(order[:FOUND_FILES], start=1)
    ]


def control_hits(repo: Path, profile: probes.Profile, cites: Sequence[dict]) -> list[dict]:
    """Found files that show what controls the mechanism and that the
    mechanism's own packet had no room for.

    A default-state packet is about exactly those lines: the option's entry,
    its line in the baseline, the default a setting or a limit starts with.
    They are numbered on from the mechanism's own found hits and taken by the
    part they control, earliest first.
    """
    order, lines_of, parts_of, control_of = _found_files(repo, cites)
    left = [path for path in order[FOUND_FILES:] if path in control_of]
    left.sort(key=lambda path: (min(control_of[path]), order.index(path)))
    return [
        _found_hit(repo, profile, index, path, lines_of[path], parts_of[path])
        for index, path in enumerate(left[:CONTROL_FILES], start=FOUND_FILES + 1)
    ]


def _probe_summary(results: Sequence[probes.ProbeResult]) -> list[dict]:
    return [
        {
            "id": result.probe.key,
            "kind": result.probe.kind,
            "role": result.probe.role,
            "spec": result.probe.spec,
            "files": result.files_total,
            "hits": result.hits_total,
            "hits_in_target": result.hits_in_target,
            **({"error": result.error} if result.error else {}),
        }
        for result in results
    ]


def _excerpts(repo: Path, hits: list[dict], by_role: dict[str, list[str]], limits: dict) -> list:
    out = []
    by_id = {hit["hid"]: hit for hit in hits}
    for role, limit in limits.items():
        taken = 0
        for hid in by_role.get(role, []):
            if taken >= limit:
                break
            if by_id[hid]["in_target"] and (found := _excerpt(repo, by_id[hid])) is not None:
                out.append(found)
                taken += 1
    return out


def _target(profile: probes.Profile) -> dict:
    return {
        "arch": profile.arch,
        "hw": list(profile.hw),
        "class": profile.hw_class,
        "baseline": list(profile.baseline),
    }


def _history(
    repo: Path, ref: str, review_date: str, files: list[str], tree_history: dict
) -> tuple[dict | None, dict]:
    """History of a mechanism's files and the T values that follow from it.

    T is never a judgement. ``T_age`` is the bucket of the oldest of the files:
    the mechanism is at least as old as its oldest file shows. ``T_maintained``
    counts substantive commits on them in the window. A mechanism with no file
    of its own (one that a language provides) takes the tree's own history.
    """
    if not files:
        return None, {
            "T_age": {"value": tree_history["T_age"], "rule": "R-T-AGE-TREE"},
            "T_maintained": {"value": tree_history["T_maintained"], "rule": "R-T-MAINT-TREE"},
        }
    review = history.parse_date(review_date)
    intros = [history.introduction(repo, ref, path) for path in files]
    age = history.combine_age(intros, review)
    span = history.window(repo, ref, review, WINDOW_ANCHOR)
    assert span is not None
    maintained = history.maintenance(repo, span, files)
    block = {
        "files": files,
        "introductions": [
            {
                "path": intro.path,
                "commit": intro.commit,
                "date": None if intro.author_date is None else str(intro.author_date),
                "subject": intro.subject,
                "left_censored": intro.left_censored,
            }
            for intro in intros
        ],
        "age": age,
        "window": {
            "anchor": span.anchor,
            "rev": span.rev,
            "since": str(span.since),
            "until": str(span.until),
        },
        "maintenance": {"commits": maintained["commits"], "excluded": maintained["excluded"]},
    }
    interval = age["interval"]
    t_age = interval[1] if interval else tree_history["T_age"]
    return block, {
        "T_age": {"value": t_age, "interval": interval, "rule": "R-T-AGE-OLDEST"},
        "T_maintained": {
            "value": history.bucket_maintained(maintained["commits"]),
            "rule": "R-T-MAINT-WINDOW",
        },
    }


def build(
    *,
    os_id: str,
    mechanism: str,
    tax: dict,
    entry: dict,
    profile: probes.Profile,
    results: Sequence[probes.ProbeResult],
    repo: Path,
    ref: str,
    review_date: str,
    pins: dict,
    surface: dict | None = None,
    memory_safe: bool = False,
    tree_history: dict | None = None,
    with_history: bool = True,
    found: Sequence[dict] = (),
) -> dict:
    """Assemble the packet of one (tree, mechanism) pair.

    ``found`` are lines a finder pointed at for this mechanism. They are shown
    to the arbiters next to the probe hits, first. They do not change what the
    rules propose, with one exception: where no probe hit the evaluated target
    and a found line lies in it, the mechanism goes to the vote on that line
    and is not settled as absent unseen.
    """
    proposal = rules.propose_presence(
        tax,
        entry,
        profile,
        results,
        surface=surface,
        memory_safe=memory_safe,
        found_in_target=any(profile.in_target(cite["path"]) for cite in found),
    )
    hits, by_role = _hits(results, TOP_FILES)
    if found and rules.needs_adjudication(proposal):
        extra = found_hits(repo, profile, found)
        hits = [*extra, *hits]
        by_role = {FOUND: [hit["hid"] for hit in extra], **by_role}
        # Pinned as lines, whatever order or quoted text they came with.
        lines = sorted({(cite["path"], cite["line"], int(cite.get("part") or 0)) for cite in found})
        pins = {**pins, "found_sha256": digest(lines)}
    proposals: dict = {"presence": proposal}
    history_block: dict | None = None
    to_vote = rules.needs_adjudication(proposal)
    if with_history and (to_vote or proposal["value"] == rules.PRESENT):
        files = [h["path"] for h in hits if h["role"] == "presence" and h["in_target"]]
        if not files:
            files = [h["path"] for h in hits if h["role"] == "enable" and h["in_target"]]
        history_block, t_values = _history(
            repo, ref, review_date, files[:HISTORY_FILES], tree_history or NO_TREE_HISTORY
        )
        proposals.update(t_values)
    if to_vote:
        proposals["S"] = {"value": rules.strength(entry), "rule": "R-S-NOMINAL"}
    proposals["adjudicate"] = ["presence", "D"] if to_vote else []

    body = {
        "schema": SCHEMA,
        "kind": "mechanism",
        "key": {"os": os_id, "id": mechanism},
        "pins": pins,
        "mechanism": mechanism_view(tax, entry),
        "target": _target(profile),
        "surface": surface,
        "memory_safe_language": memory_safe,
        "probes": _probe_summary(results),
        "hits": hits,
        "hits_by_role": by_role,
        "excerpts": (
            _excerpts(repo, hits, by_role, {FOUND: FOUND_FILES, **EXCERPT_FILES}) if to_vote else []
        ),
        "history": history_block,
        "proposals": proposals,
    }
    body["sha256"] = digest(body)
    return body


def build_fact(
    *,
    os_id: str,
    name: str,
    entry: dict,
    profile: probes.Profile,
    results: Sequence[probes.ProbeResult],
    repo: Path,
    pins: dict,
    derived: str | None = None,
) -> dict:
    """Assemble the packet of one surface fact.

    The fact is settled here when it is derived from a tree fact or when no
    probe hits the evaluated target; otherwise it is put to the arbiters.
    """
    hits, by_role = _hits(results, FACT_TOP_FILES)
    in_target = any(hit["in_target"] for hit in hits)
    if derived is not None:
        proposal = {"answer": derived, "rule": "R-FACT-DERIVED", "confidence": rules.CERTAIN}
    elif not in_target:
        proposal = {"answer": "no", "rule": "R-FACT-NONE", "confidence": rules.CERTAIN}
    else:
        proposal = {"answer": None, "rule": "R-FACT-VOTE", "confidence": rules.VOTE}
    to_vote = rules.needs_adjudication(proposal)
    body = {
        "schema": FACT_SCHEMA,
        "kind": "fact",
        "key": {"os": os_id, "id": FACT_PREFIX + name},
        "pins": pins,
        "fact": {
            "name": name,
            "question": entry["question"],
            "absent_when": entry["absent_when"],
            "mechanisms": list(entry.get("mechanisms") or []),
        },
        "target": _target(profile),
        "probes": _probe_summary(results),
        "hits": hits,
        "hits_by_role": by_role,
        "excerpts": _excerpts(repo, hits, by_role, FACT_EXCERPT_FILES) if to_vote else [],
        "proposals": {"fact": proposal, "adjudicate": ["answer"] if to_vote else []},
    }
    body["sha256"] = digest(body)
    return body


def _declaration_hits(
    facts: ConfigFacts, hits: list[dict], results: Sequence[probes.ProbeResult]
) -> list[dict]:
    """Places where options are declared that any probe of the mechanism hit.

    The ranking that fills a mechanism's packet favours code. The entry that
    declares the mechanism's own option often matches a probe too, further
    down; it is what a default-state packet most needs.
    """
    have = {hit["path"] for hit in hits}
    scores: dict[str, int] = {}
    lines: dict[str, set[tuple[int, str]]] = {}
    for result in results:
        if result.probe.role not in ("presence", "enable"):
            continue
        for hit in result.files:
            if not hit.in_target or hit.path in have or not facts.declares_options(hit.path):
                continue
            scores[hit.path] = scores.get(hit.path, 0) + result.probe.weight * hit.count
            lines.setdefault(hit.path, set()).update(hit.lines)
    best = sorted(scores, key=lambda path: (-scores[path], path))[:DEFAULT_DECLARATION_FILES]
    return [
        {
            "hid": f"k{index:02d}",
            "role": switches.DECLARATION,
            "path": path,
            "in_target": True,
            "lines": [[number, text] for number, text in sorted(lines[path])][
                : probes.MAX_LINES_PER_FILE
            ],
        }
        for index, path in enumerate(best, start=1)
    ]


def build_default(
    *,
    os_id: str,
    mechanism: str,
    tax: dict,
    entry: dict,
    profile: probes.Profile,
    presence: dict,
    results: Sequence[probes.ProbeResult],
    facts: ConfigFacts,
    pins: dict,
    baseline: list[dict],
    repo: Path | None = None,
    found: Sequence[dict] = (),
) -> dict:
    """Assemble the default-state packet of one mechanism.

    It restates the mechanism's in-target hits, each with what it is compiled
    under, and lists the switches found on them with their state in the
    evaluated baseline. The hit ids are those of the mechanism's own packet;
    found files that show what controls the mechanism and did not fit there
    follow its found hits (``control_hits``).
    """
    own = presence["hits"]
    shown_found = [hit for hit in own if hit["role"] == FOUND]
    extra = control_hits(repo, profile, found) if repo is not None and shown_found else []
    rest = [hit for hit in own if hit["role"] != FOUND]
    hits = [*shown_found, *extra, *rest, *_declaration_hits(facts, [*own, *extra], results)]
    if extra:
        lines = sorted(
            (cite["path"], cite["line"], int(cite.get("part") or 0))
            for cite in found
            if cite.get("control")
        )
        pins = {**pins, "found_control_sha256": digest(lines)}
    found, compiled = switches.analyse(facts, hits)
    settings = switches.settings_near(facts, presence["hits"])
    wanted = set(compiled)
    for item in found:
        wanted.update(gate["hid"] for gate in item["gates"])
        wanted.update(item["named_in"])
    context = 0
    shown = []
    wanted.update(item["hid"] for item in settings)
    for hit in hits:
        if not hit["in_target"] or hit["role"] not in (*switches.ROLES, switches.DECLARATION):
            continue
        is_context = hit["role"] == "presence" and context < DEFAULT_CONTEXT_HITS
        context += hit["role"] == "presence"
        if hit["hid"] not in wanted and not is_context and hit["role"] != FOUND:
            continue
        shown.append(
            {
                "hid": hit["hid"],
                "role": hit["role"],
                "path": hit["path"],
                "lines": [[number, text[:DEFAULT_LINE_CHARS]] for number, text in hit["lines"]][
                    :DEFAULT_LINES
                ],
                "compiled": compiled.get(hit["hid"], []),
                **({"parts": hit["parts"]} if hit.get("parts") else {}),
            }
        )
    body = {
        "schema": DEFAULT_SCHEMA,
        "kind": "default",
        "key": {"os": os_id, "id": DEFAULT_PREFIX + mechanism},
        "pins": pins,
        "mechanism": {
            "id": mechanism,
            "name": tax["name"],
            "definition": entry.get("definition"),
            "default_cap": entry.get("default_cap"),
        },
        "target": {**_target(profile), "baseline_config": baseline},
        "hits": shown,
        "switches": found,
        "settings": settings,
        "proposals": {"adjudicate": ["switch", "active"]},
    }
    body["sha256"] = digest(body)
    return body


def evidence_digest(packet: dict) -> str:
    """Hash of what a packet shows, without the pins of how it was produced.

    Two packets with the same evidence digest put the same text in front of an
    arbiter even if the profile, the catalogue or the tree's commit changed
    elsewhere, so an answer given on one applies to the other.
    """
    body = {key: value for key, value in packet.items() if key not in ("pins", "sha256")}
    return digest(body)


def verify(packet: dict) -> bool:
    """Whether a packet still hashes to the digest it carries."""
    body = {key: value for key, value in packet.items() if key != "sha256"}
    return digest(body) == packet.get("sha256")
