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
from collections.abc import Mapping, Sequence
from pathlib import Path

from . import goldset, history, probes, rules

SCHEMA = "evalos.packet/1"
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


def _peer_rows(
    mechanism: str, peers: Mapping[str, Mapping[str, goldset.GoldRow]]
) -> dict[str, dict]:
    out = {}
    for os_id in sorted(peers):
        row = peers[os_id].get(mechanism)
        if row is None or row.presence == "unfinished":
            continue
        cell: dict = {"presence": row.presence}
        if row.presence == "present":
            cell.update({dim: row.cells[dim] for dim in ("D", "S", "A")})
        out[os_id] = cell
    return out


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
    peers: Mapping[str, Mapping[str, goldset.GoldRow]],
    with_history: bool = True,
) -> dict:
    """Assemble the packet of one (system, mechanism) pair."""
    proposal = rules.propose_presence(tax, entry, profile, results)

    hits: list[dict] = []
    by_role: dict[str, list[str]] = {}
    for role, limit in TOP_FILES.items():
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
                    "score": item.score,
                    "probes": sorted(set(item.probes)),
                    "lines": [[number, text] for number, text, _ in lines],
                }
            )
            ids.append(hid)
        by_role[role] = ids

    probe_summary = [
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

    history_block: dict | None = None
    proposals: dict = {"presence": proposal}
    if (with_history and proposal["value"] == rules.PRESENT) or (
        with_history and proposal["value"] == rules.ABSENT and proposal["confidence"] == "low"
    ):
        dedicated = [
            hit["path"]
            for hit in hits
            if hit["role"] == "presence" and hit["in_target"] and hit["score"] >= 2
        ][:HISTORY_FILES]
        if dedicated:
            review = history.parse_date(review_date)
            intros = [history.introduction(repo, ref, path) for path in dedicated]
            age = history.combine_age(intros, review)
            span = history.window(repo, ref, review, WINDOW_ANCHOR)
            assert span is not None
            maintained = history.maintenance(repo, span, dedicated)
            history_block = {
                "files": dedicated,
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
                "maintenance": {
                    "commits": maintained["commits"],
                    "excluded": maintained["excluded"],
                },
            }
            proposals["T_age"] = {
                "value": age["value"],
                "interval": age["interval"],
                "rule": "R-T-AGE-FILES",
            }
            proposals["T_maintained"] = {
                "value": history.bucket_maintained(maintained["commits"]),
                "rule": "R-T-MAINT-WINDOW",
            }

    adjudicate = []
    if rules.needs_adjudication(proposal):
        adjudicate.append("presence")
    if proposal["value"] == rules.PRESENT or (
        proposal["value"] == rules.ABSENT and proposal["rule"] != "R-P0-NONE"
    ):
        adjudicate += ["D", "S", "A"]
        if proposals.get("T_age", {}).get("value") is None:
            adjudicate.append("T_age")
    proposals["adjudicate"] = adjudicate

    body = {
        "schema": SCHEMA,
        "key": {"os": os_id, "mechanism": mechanism},
        "pins": pins,
        "mechanism": {
            "name": tax["name"],
            "category": tax["category"],
            "vulnerability_class": tax.get("vulnerability_class"),
            "dependencies": list(tax.get("dependencies") or []),
            "xref_target": tax.get("xref_target"),
            "scoring_notes": tax.get("scoring_notes"),
            "equivalents": list(entry.get("equivalents") or []),
            "requires_hw": list(entry.get("requires_hw") or []),
        },
        "target": {"arch": profile.arch, "hw": list(profile.hw), "class": profile.hw_class},
        "probes": probe_summary,
        "hits": hits,
        "hits_by_role": by_role,
        "history": history_block,
        "peers": _peer_rows(mechanism, peers),
        "proposals": proposals,
    }
    body["sha256"] = digest(body)
    return body


def verify(packet: dict) -> bool:
    """Whether a packet still hashes to the digest it carries."""
    body = {key: value for key, value in packet.items() if key != "sha256"}
    return digest(body) == packet.get("sha256")
