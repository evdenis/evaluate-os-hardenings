"""Validate the history stage against reference evaluations.

For every mechanism the reference marks present, recompute ``T_age`` and
``T_maintained`` from the files the reference itself cites, then compare with
the reference values. Using the reference's files isolates the history rules
from retrieval: a disagreement here is about dating and counting, not about
which files were found.

``T_maintained`` is computed for every window anchor and for two file scopes
(all cited files, and cited files that are not hubs shared by several
mechanisms), because the reference never recorded which it used.
"""

from __future__ import annotations

import datetime as dt
from collections import Counter
from pathlib import Path

from . import goldset, history, scoring_core
from .evidence import is_git_repo, repositories_for

# A file cited by more mechanisms than this (within one system) is a hub: a
# build file or core source that every mechanism passes through.
HUB_CITATIONS = 2
SCOPES = ("all", "non-hub")


def _oracle_age(row: goldset.GoldRow, review_date: dt.date) -> int | None:
    dates = []
    for value in row.commit_dates:
        try:
            dates.append(history.parse_date(value))
        except ValueError:
            continue
    return history.bucket_age(min(dates), review_date) if dates else None


def validate_os(taxonomy: dict, eval_dir: Path, source_root: Path, os_id: str) -> dict:
    """Recompute T for every present reference row of one system."""
    repos = repositories_for(os_id, taxonomy)
    review_date = history.parse_date(scoring_core.review_date_for(taxonomy, os_id) or "")
    rows = goldset.load_gold(eval_dir, taxonomy, os_id)

    citations = Counter(
        (gold.repo_id, gold.path) for row in rows.values() for gold in set(row.files)
    )
    available = {
        repo_id: source_root / repo.source_dir
        for repo_id, repo in repos.items()
        if repo.evaluated_ref and is_git_repo(source_root / repo.source_dir)
    }
    windows = {
        repo_id: {
            anchor: history.window(path, repos[repo_id].evaluated_ref or "", review_date, anchor)
            for anchor in history.WINDOW_ANCHORS
        }
        for repo_id, path in available.items()
    }
    intro_cache: dict[tuple[str, str], history.Introduction] = {}

    def introduction(repo_id: str, path: str) -> history.Introduction:
        key = (repo_id, path)
        if key not in intro_cache:
            try:
                intro_cache[key] = history.introduction(
                    available[repo_id], repos[repo_id].evaluated_ref or "", path
                )
            except RuntimeError:
                intro_cache[key] = history.Introduction(path, None, None, None, False)
        return intro_cache[key]

    out_rows = {}
    for mechanism_id, row in rows.items():
        if row.presence != "present":
            continue
        files = [gold for gold in row.files if gold.repo_id in available]
        record: dict = {
            "reference": {"T_age": row.cells["T_age"], "T_maintained": row.cells["T_maintained"]},
            "files": len(row.files),
            "files_in_clones": len(files),
            "oracle_T_age": _oracle_age(row, review_date),
        }
        scoped = {
            "all": files,
            "non-hub": [g for g in files if citations[(g.repo_id, g.path)] <= HUB_CITATIONS],
        }
        record["T_age"] = {}
        record["T_maintained"] = {}
        for scope, members in scoped.items():
            intros = [introduction(g.repo_id, g.path) for g in members]
            record["T_age"][scope] = history.combine_age(intros, review_date)
            by_repo: dict[str, list[str]] = {}
            for gold in members:
                by_repo.setdefault(gold.repo_id, []).append(gold.path)
            record["T_maintained"][scope] = {}
            for anchor in history.WINDOW_ANCHORS:
                total, known = 0, bool(members)
                for repo_id, paths in by_repo.items():
                    span = windows[repo_id][anchor]
                    if span is None:
                        known = False
                        continue
                    total += history.maintenance(available[repo_id], span, sorted(set(paths)))[
                        "commits"
                    ]
                record["T_maintained"][scope][anchor] = (
                    {"commits": total, "value": history.bucket_maintained(total)} if known else None
                )
        out_rows[mechanism_id] = record

    return {
        "os": os_id,
        "review_date": review_date.isoformat(),
        "repos": {
            repo_id: {
                "ref": repos[repo_id].evaluated_ref,
                "ref_date": history.ref_date(path, repos[repo_id].evaluated_ref or "").isoformat(),
                "upstream_at_review": history.upstream_rev(path, review_date),
            }
            for repo_id, path in available.items()
        },
        "rows": out_rows,
    }


def summarise(results: list[dict]) -> dict:
    """Agreement of each rule variant with the reference, pooled and per system."""

    def tally(pairs: list[tuple[int, int]]) -> dict:
        n = len(pairs)
        return {
            "n": n,
            "exact_pct": round(100 * sum(a == b for a, b in pairs) / n, 1) if n else None,
            "within_one_pct": round(100 * sum(abs(a - b) <= 1 for a, b in pairs) / n, 1)
            if n
            else None,
        }

    def collect(result: dict) -> dict[str, list[tuple[int, int]]]:
        pairs: dict[str, list[tuple[int, int]]] = {}
        for row in result["rows"].values():
            ref_age, ref_maint = row["reference"]["T_age"], row["reference"]["T_maintained"]
            if ref_age is not None:
                if row["oracle_T_age"] is not None:
                    pairs.setdefault("T_age/oracle-commit", []).append(
                        (ref_age, row["oracle_T_age"])
                    )
                for scope in SCOPES:
                    interval = row["T_age"][scope]["interval"]
                    if interval is None:
                        continue
                    low, high = interval
                    pairs.setdefault(f"T_age/{scope}/oldest-file", []).append((ref_age, high))
                    pairs.setdefault(f"T_age/{scope}/newest-file", []).append((ref_age, low))
                    pairs.setdefault(f"T_age/{scope}/in-interval", []).append(
                        (ref_age, ref_age if low <= ref_age <= high else high)
                    )
            if ref_maint is not None:
                for scope in SCOPES:
                    for anchor in history.WINDOW_ANCHORS:
                        cell = row["T_maintained"][scope][anchor]
                        if cell is not None and row["files_in_clones"]:
                            pairs.setdefault(f"T_maintained/{scope}/{anchor}", []).append(
                                (ref_maint, cell["value"])
                            )
        return pairs

    pooled: dict[str, list[tuple[int, int]]] = {}
    per_os = {}
    for result in results:
        pairs = collect(result)
        per_os[result["os"]] = {name: tally(items) for name, items in sorted(pairs.items())}
        for name, items in pairs.items():
            pooled.setdefault(name, []).extend(items)
    return {
        "pooled": {name: tally(items) for name, items in sorted(pooled.items())},
        "per_os": per_os,
    }


def format_summary(summary: dict) -> str:
    systems = list(summary["per_os"])
    names = list(summary["pooled"])
    width = max(len(name) for name in names)
    lines = [
        "  ".join(["variant".ljust(width), "pooled".ljust(11), *(s.ljust(11) for s in systems)])
    ]
    for name in names:
        cells = [summary["pooled"][name], *(summary["per_os"][s].get(name) for s in systems)]
        rendered = [
            "—".ljust(11) if c is None or c["n"] == 0 else f"{c['exact_pct']:5.1f}%/{c['n']:<4}"
            for c in cells
        ]
        lines.append("  ".join([name.ljust(width), *rendered]).rstrip())
    return "\n".join(lines)
