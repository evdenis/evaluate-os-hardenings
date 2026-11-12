"""Retrieval benchmark: do the probes surface the files the reference cites?

For every mechanism the reference marks present, each *arm* produces a ranked
list of files; the list is scored against the reference's ``source_files``.
Arms differ only in which probes they may use:

``name``      control — file paths matched against words of the mechanism's name
``generic``   the curated OS-agnostic catalogue
``loo``       generic + terms mined from every *other* system's reference
``own``       generic + terms and paths mined from this system's own reference
              (an upper bound: it has seen the answers)

External index backends plug in as further arms through ``rank_external``.

Golden relevance is incomplete — a reference cites a few files, not every file
that implements the mechanism — so precision is not reported.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping
from pathlib import Path

from . import diff, goldset, mine, probes, rules
from .evidence import is_git_repo

K_VALUES = (5, 10, 20)
HUB_CITATIONS = 2
NAME_STOPWORDS = {
    "and", "the", "for", "with", "from", "into", "kernel", "based", "level", "mode", "usage",
    "code", "hardware", "software", "protection", "mitigation", "hardening", "enforcement",
    "detection", "access", "memory", "user", "userspace", "space", "after", "against", "later",
    "only", "runtime", "data", "function", "return", "edge", "style", "type",
}  # fmt: skip

Ranker = Callable[[str, dict], list[str]]


def _name_probe(mechanism: str, name: str) -> probes.Probe | None:
    words = [w.lower() for w in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", name)]
    words = sorted({w for w in words if w not in NAME_STOPWORDS})
    if not words:
        return None
    pattern = "(?i)(" + "|".join(re.escape(word) for word in words) + ")"
    return probes.Probe(mechanism, "name", "path", "presence", "low", pattern, (), "name")


def _metrics(ranked: list[str], gold: list[goldset.GoldFile], os_id: str) -> dict:
    def is_hit(path: str) -> bool:
        return any(item.matches(os_id, path) for item in gold)

    first = next((index + 1 for index, path in enumerate(ranked) if is_hit(path)), None)
    out: dict = {"rank": first, "returned": len(ranked)}
    for k in K_VALUES:
        top = ranked[:k]
        found = sum(1 for item in gold if any(item.matches(os_id, path) for path in top))
        out[f"success@{k}"] = int(first is not None and first <= k)
        out[f"recall@{k}"] = found / len(gold)
    return out


def bench_os(
    taxonomy: dict,
    eval_dir: Path,
    source_root: Path,
    probes_dir: Path,
    os_id: str,
    all_gold: Mapping[str, Mapping[str, goldset.GoldRow]],
    target: Mapping,
    external: Mapping[str, Ranker] | None = None,
) -> dict:
    """Run every arm over one system and score it against that system's reference."""
    repo = source_root / os_id
    if not is_git_repo(repo):
        raise SystemExit(f"no clone at {repo}")
    profile = probes.load_profile(probes_dir, target["arch"], target["baseline"])
    files = probes.tracked_files(repo)
    searchable = {path for path in files if not profile.ignored(path)}
    gold_rows = all_gold[os_id]

    generic = probes.load_probes(probes_dir)
    loo = mine.mine({other: rows for other, rows in all_gold.items() if other != os_id})
    own = mine.own_probes(os_id, gold_rows)

    citations = Counter(
        gold.path for row in gold_rows.values() for gold in set(row.files) if gold.repo_id == os_id
    )
    cache: dict[tuple, probes.ProbeResult] = {}
    timings: dict[str, float] = {}

    def run(probe: probes.Probe) -> probes.ProbeResult:
        key = (probe.kind, probe.pattern, probe.scope)
        if key not in cache:
            started = time.perf_counter()
            cache[key] = probes.run_probe(repo, files, profile, probe)
            bucket = probe.origin if probe.origin in ("generic", "name") else "mined"
            timings[bucket] = timings.get(bucket, 0.0) + time.perf_counter() - started
        result = cache[key]
        return probes.ProbeResult(
            probe, result.files, result.files_total, result.hits_total, result.hits_in_target,
            result.error,
        )  # fmt: skip

    rows_out: dict[str, dict] = {}
    digest = hashlib.sha256()
    for mechanism, tax in taxonomy["mechanisms"].items():
        row = gold_rows.get(mechanism)
        base = list(generic.get(mechanism, {}).get("probes", []))
        arm_probes: dict[str, list[probes.Probe]] = {
            "generic": base,
            "loo": [*base, *loo.get(mechanism, [])],
            "own": [*base, *own.get(mechanism, [])],
        }
        name_probe = _name_probe(mechanism, tax["name"])
        arm_probes["name"] = [name_probe] if name_probe else []

        rankings: dict[str, list[str]] = {}
        errors: list[str] = []
        proposals: dict[str, dict] = {}
        for arm, items in arm_probes.items():
            results = [run(probe) for probe in items]
            if arm in ("generic", "loo"):
                proposals[arm] = rules.propose_presence(
                    tax, generic.get(mechanism, {}), profile, results
                )
            errors += [f"{r.probe.key}: {r.error}" for r in results if r.error]
            rankings[arm] = [item.path for item in probes.rank_files(results)]
        for arm, ranker in (external or {}).items():
            rankings[arm] = [path for path in ranker(mechanism, tax) if path in searchable]
        for arm in sorted(rankings):
            digest.update(json.dumps([mechanism, arm, rankings[arm][:50]]).encode())

        record: dict = {
            "presence": row.presence if row else "missing",
            "errors": sorted(set(errors)),
            "proposed": proposals,
        }
        record["in_target_hits"] = {
            arm: sum(1 for path in ranking if profile.in_target(path))
            for arm, ranking in rankings.items()
        }
        if row is not None and row.presence == "present":
            gold = [g for g in row.files if g.repo_id == os_id]
            in_tree = [g for g in gold if any(g.matches(os_id, path) for path in files)]
            reachable = [g for g in gold if any(g.matches(os_id, path) for path in searchable)]
            record["gold"] = {
                "files": len(gold),
                "in_tree": len(in_tree),
                "searchable": len(reachable),
                "non_hub": sum(1 for g in gold if citations[g.path] <= HUB_CITATIONS),
            }
            if gold:
                record["arms"] = {
                    arm: _metrics(ranking, gold, os_id) for arm, ranking in rankings.items()
                }
                non_hub = [g for g in gold if citations[g.path] <= HUB_CITATIONS]
                if non_hub:
                    record["arms_non_hub"] = {
                        arm: _metrics(ranking, non_hub, os_id) for arm, ranking in rankings.items()
                    }
        rows_out[mechanism] = record

    return {
        "os": os_id,
        "target": {"arch": target["arch"], "baseline": list(target["baseline"])},
        "tiers": dict(sorted(Counter(profile.tier(path) for path in searchable).items())),
        "files_tracked": len(files),
        "files_searchable": len(searchable),
        "probe_seconds": {key: round(value, 2) for key, value in sorted(timings.items())},
        "rankings_sha256": digest.hexdigest(),
        "rows": rows_out,
    }


def summarise(results: list[dict]) -> dict:
    """Mean retrieval metrics per arm, per system and pooled over rows."""

    def aggregate(records: list[dict], field: str) -> dict:
        arms: dict[str, list[dict]] = {}
        for record in records:
            for arm, metrics in (record.get(field) or {}).items():
                arms.setdefault(arm, []).append(metrics)
        out = {}
        for arm, items in sorted(arms.items()):
            n = len(items)
            entry: dict = {"rows": n}
            for k in K_VALUES:
                entry[f"success@{k}"] = round(100 * sum(i[f"success@{k}"] for i in items) / n, 1)
                entry[f"recall@{k}"] = round(100 * sum(i[f"recall@{k}"] for i in items) / n, 1)
            entry["mrr"] = round(sum(1 / i["rank"] for i in items if i["rank"]) / n, 3)
            entry["median_returned"] = sorted(i["returned"] for i in items)[n // 2]
            out[arm] = entry
        return out

    def presence(records: list[dict]) -> dict:
        out = {}
        for arm in ("generic", "loo"):
            pairs = [
                (r["presence"], r["proposed"][arm]["value"])
                for r in records
                if arm in r.get("proposed", {}) and r["presence"] != "missing"
            ]
            confident = [
                (r["presence"], r["proposed"][arm]["value"])
                for r in records
                if arm in r.get("proposed", {})
                and r["presence"] != "missing"
                and not rules.needs_adjudication(r["proposed"][arm])
            ]
            if not pairs:
                continue
            out[arm] = {
                "rows": len(pairs),
                "exact_pct": round(100 * sum(a == b for a, b in pairs) / len(pairs), 1),
                "kappa": None if (k := diff.cohen_kappa(pairs)) is None else round(k, 3),
                "confident_rows": len(confident),
                "confident_exact_pct": round(
                    100 * sum(a == b for a, b in confident) / len(confident), 1
                )
                if confident
                else None,
                "confusion": dict(sorted(Counter(f"{a}->{b}" for a, b in pairs if a != b).items())),
            }
        return out

    per_os = {}
    pooled: list[dict] = []
    for result in results:
        records = list(result["rows"].values())
        pooled += records
        per_os[result["os"]] = {
            "all": aggregate(records, "arms"),
            "non_hub": aggregate(records, "arms_non_hub"),
            "presence": presence(records),
        }
    return {
        "pooled": {
            "all": aggregate(pooled, "arms"),
            "non_hub": aggregate(pooled, "arms_non_hub"),
            "presence": presence(pooled),
        },
        "per_os": per_os,
    }


def format_presence(summary: dict) -> str:
    """Agreement of rule-proposed presence with the reference, per system."""
    lines = ["rule-proposed presence vs reference: exact % (kappa) | confident rows: exact %"]
    scopes = [("pooled", summary["pooled"]), *summary["per_os"].items()]
    for arm in ("generic", "loo"):
        for name, scope in scopes:
            cell = scope["presence"].get(arm)
            if cell is None:
                continue
            lines.append(
                f"  {arm:<8} {name:<9} {cell['exact_pct']:5.1f}% (k={cell['kappa']})"
                f" | {cell['confident_rows']:>3}/{cell['rows']} rows:"
                f" {cell['confident_exact_pct']}%"
                f"  {cell['confusion']}"
            )
    return "\n".join(lines)


def format_summary(summary: dict, metric: str = "success@10") -> str:
    systems = list(summary["per_os"])
    arms = sorted({arm for s in systems for arm in summary["per_os"][s]["all"]})
    lines = [f"{metric} (% of present rows with reference files), all files / non-hub files"]
    lines.append("  ".join(["arm".ljust(10), "pooled".ljust(13), *(s.ljust(13) for s in systems)]))
    for arm in arms:
        cells = []
        for scope in [summary["pooled"], *(summary["per_os"][s] for s in systems)]:
            a, b = scope["all"].get(arm), scope["non_hub"].get(arm)
            cells.append(
                ("—" if a is None else f"{a[metric]:5.1f}")
                + "/"
                + ("—" if b is None else f"{b[metric]:5.1f}")
            )
        lines.append("  ".join([arm.ljust(10), *(c.ljust(13) for c in cells)]).rstrip())
    return "\n".join(lines)
