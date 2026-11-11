"""Command-line entry point: ``python -m evalos <command>``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import (
    __version__,
    baseline,
    bench_external,
    bench_history,
    bench_retrieval,
    catalog,
    check,
    clone,
    decide,
    diff,
    doctor,
    fill,
    goldset,
    mine,
    pipeline,
    probes,
    scaffold,
    yaml_io,
)
from . import scoring_core as core
from . import workspace as ws


def _taxonomy(space: ws.Workspace) -> dict:
    taxonomy = core.load_taxonomy(space.taxonomy_path)
    errors = core.validate_taxonomy(taxonomy)
    if errors:
        raise SystemExit("catalogue errors:\n" + "\n".join(f"  - {error}" for error in errors))
    return taxonomy


def _os_ids(space: ws.Workspace, taxonomy: dict, eval_dir: Path, requested: list[str]) -> list[str]:
    if requested:
        return requested
    found = goldset.golden_os_ids(eval_dir, taxonomy)
    if not found:
        raise SystemExit(f"no evaluation-<os>.yaml files in {eval_dir}")
    return found


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_doctor(args: argparse.Namespace, space: ws.Workspace) -> int:
    text, ok = doctor.report(space.catalog)
    print(text)
    return 0 if ok else 1


def cmd_catalog(args: argparse.Namespace, space: ws.Workspace) -> int:
    if args.action == "sync":
        changed = catalog.sync(args.source, space.catalog)
        print("catalog up to date" if not changed else "updated: " + ", ".join(changed))
        return 0
    if args.action == "check":
        problems = catalog.verify_integrity(space.catalog)
        if args.source is not None:
            problems += catalog.check(args.source, space.catalog)
        if problems:
            print(f"catalog snapshot {space.catalog} is out of date:")
            for problem in problems:
                print(f"  - {problem}")
            print("run: evalos catalog sync --from <research repo>")
            return 1
        print(
            f"ok -- catalog snapshot {space.catalog} is intact"
            + ("" if args.source is None else " and matches its source")
        )
        return 0
    manifest = catalog.load_manifest(space.catalog)
    print(json.dumps(manifest, indent=2, ensure_ascii=False))
    return 0


def cmd_clone(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    if args.os_id not in taxonomy["operating_systems"]:
        raise SystemExit(f"unknown OS {args.os_id!r}")
    print("\n".join(clone.clone_commands(taxonomy, args.os_id, space.sources, prepare=True)))
    return 0


def cmd_scaffold(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    header = None
    if space.golden is not None and (space.golden / f"evaluation-{args.os_id}.yaml").is_file():
        reference = core.load_yaml(space.golden / f"evaluation-{args.os_id}.yaml")
        header = {key: value for key, value in reference.items() if key != "mechanisms"}
    text = scaffold.render(taxonomy, args.os_id, header)
    if args.out is None:
        sys.stdout.write(text)
        return 0
    if args.out.exists() and not args.force:
        raise SystemExit(f"{args.out} exists; pass --force to overwrite")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


def cmd_check(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    eval_dir = args.dir or space.require_golden()
    errors: list[str] = []
    os_ids = _os_ids(space, taxonomy, eval_dir, args.os_ids)
    for os_id in os_ids:
        errors += check.check_evaluation(
            taxonomy,
            space.catalog,
            eval_dir,
            os_id,
            space.sources,
            strict=args.strict,
            allow_unfinished=args.allow_unfinished,
        )
    if errors:
        print(f"{len(errors)} violations in {eval_dir}:")
        for error in errors:
            print(f"  - {error}")
        return 1
    print(f"ok -- {len(os_ids)} evaluation(s) in {eval_dir} pass every gate")
    return 0


def cmd_score(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    eval_dir = args.dir or space.require_golden()
    out: dict[str, Any] = {}
    for os_id in _os_ids(space, taxonomy, eval_dir, args.os_ids):
        mechanisms = core.build_mechanisms(taxonomy, core.load_evaluation(eval_dir, os_id))
        weights = core.get_weights(taxonomy, args.profile)
        out[os_id] = {
            "H_total": core.compute_htotal(taxonomy, mechanisms, args.profile, args.threat_model),
            "categories": {
                cat: core.compute_category(cat, mechanisms, weights)
                for cat in core.categories_of(taxonomy)
            },
            "derived": core.compute_derived_metrics(
                taxonomy, mechanisms, args.profile, args.threat_model
            ),
        }
    if args.json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0
    cats = core.categories_of(taxonomy)
    print("  ".join(["os".ljust(14), "H_total", *cats, "present/scored"]))
    for os_id, data in out.items():
        derived = data["derived"]
        print(
            "  ".join(
                [
                    os_id.ljust(14),
                    f"{data['H_total']:.2f}".ljust(7),
                    *(f"{data['categories'][cat]['avg']:.2f}" for cat in cats),
                    f"{derived['present']}/{derived['total_scored']}",
                ]
            )
        )
    return 0


def cmd_diff(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    reference_dir = args.reference or space.require_golden()
    os_ids = _os_ids(space, taxonomy, args.candidate, args.os_ids)
    comparisons = [
        diff.compare_dirs(taxonomy, reference_dir, args.candidate, os_id) for os_id in os_ids
    ]
    if args.json:
        payload = {
            "reference": str(reference_dir),
            "candidate": str(args.candidate),
            "pooled": diff.pooled(comparisons),
            "systems": [comparison.as_dict() for comparison in comparisons],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    print(diff.format_table(comparisons))
    if args.cells:
        for comparison in comparisons:
            for item in comparison.disagreements:
                rest = ", ".join(
                    f"{key}: {value[0]} -> {value[1]}"
                    for key, value in item.items()
                    if key != "mechanism"
                )
                print(f"{comparison.os_id} {item['mechanism']}: {rest}")
    return 0


def cmd_baseline(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    eval_dir = space.require_golden()
    os_ids = _os_ids(space, taxonomy, eval_dir, args.os_ids)
    pool = goldset.golden_os_ids(eval_dir, taxonomy)
    groups = probes.profile_classes(ws.PROBES_DIR) if args.by_class else None
    comparisons = baseline.leave_one_out(taxonomy, eval_dir, os_ids, groups, pool)
    if args.json:
        payload = {
            "method": "leave-one-out peer mode"
            + (" within hardware class" if args.by_class else " over all other systems"),
            "pooled": diff.pooled(comparisons),
            "systems": [
                {
                    key: value
                    for key, value in comparison.as_dict().items()
                    if key != "disagreements"
                }
                for comparison in comparisons
            ],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    print(diff.format_table(comparisons))
    print()
    for name, data in diff.pooled(comparisons).items():
        print(
            f"{name:<13} exact {data['exact_pct']}%  within-1 {data['within_one_pct']}%"
            f"  ({data['compared']} cells)"
        )
    return 0


def cmd_bench_history(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    eval_dir = space.require_golden()
    wanted = _os_ids(space, taxonomy, eval_dir, args.os_ids)
    os_ids = [os_id for os_id in wanted if (space.sources / os_id / ".git").exists()]
    skipped = [os_id for os_id in wanted if os_id not in os_ids]
    if skipped:
        print(f"no clone under {space.sources} for: {', '.join(skipped)}", file=sys.stderr)
    results = [
        bench_history.validate_os(taxonomy, eval_dir, space.sources, os_id) for os_id in os_ids
    ]
    summary = bench_history.summarise(results)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        payload = {"summary": summary, "systems": results}
        args.out.write_text(
            json.dumps(payload, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"wrote {args.out}", file=sys.stderr)
    print(bench_history.format_summary(summary))
    return 0


def cmd_mine(args: argparse.Namespace, space: ws.Workspace) -> int:
    import yaml

    taxonomy = _taxonomy(space)
    eval_dir = space.require_golden()
    header = (
        "# Probes mined from this system's reference evaluation by `evalos mine`.\n"
        "# They name what the reference already cites, so they are never used in a\n"
        "# blind run. Hand-written probes belong here too, tagged origin: curated.\n"
    )
    for os_id in _os_ids(space, taxonomy, eval_dir, args.os_ids):
        rows = goldset.load_gold(eval_dir, taxonomy, os_id)
        data = mine.to_yaml_data(mine.own_probes(os_id, rows))
        out = ws.PROBES_DIR / "os" / f"{os_id}.yaml"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            header + yaml.safe_dump(data, sort_keys=True, allow_unicode=True, width=4096),
            encoding="utf-8",
        )
        print(f"wrote {out}: {sum(len(e['probes']) for e in data.values())} probes")
    return 0


def cmd_probes_lint(args: argparse.Namespace, space: ws.Workspace) -> int:
    problems = probes.lint(ws.PROBES_DIR)
    for problem in problems:
        print(f"  - {problem}")
    if problems:
        return 1
    catalogue = probes.load_probes(ws.PROBES_DIR)
    total = sum(len(entry["probes"]) for entry in catalogue.values())
    print(f"ok -- {total} generic probes over {len(catalogue)} mechanisms compile")
    return 0


def cmd_bench_retrieval(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    eval_dir = space.require_golden()
    everyone = goldset.golden_os_ids(eval_dir, taxonomy)
    all_gold = {os_id: goldset.load_gold(eval_dir, taxonomy, os_id) for os_id in everyone}
    wanted = args.os_ids or everyone
    os_ids = [os_id for os_id in wanted if (space.sources / os_id / ".git").exists()]
    results = []
    for os_id in os_ids:
        repo = space.sources / os_id
        backends: dict[str, bench_external.Backend] = {}
        if args.external:
            profile = probes.load_profile(ws.PROBES_DIR, os_id)
            files = probes.tracked_files(repo)
            index_root = space.runs / "bench" / "index"
            for name in args.external:
                if name == "fts":
                    backends[name] = bench_external.fts_backend(
                        repo, files, profile, index_root / f"{os_id}-fts.sqlite"
                    )
                elif name == "ccc":
                    backends[name] = bench_external.ccc_backend(
                        repo, args.tools / "bin" / "ccc", args.tools / "home", args.build_timeout
                    )
                elif name == "graphify":
                    backends[name] = bench_external.graphify_backend(
                        repo,
                        args.tools / "bin" / "graphify",
                        args.tools / "home",
                        space.runs / "bench" / "work" / f"{os_id}-graphify",
                        args.build_timeout,
                    )
                elif name in ("cbm", "cbm-sem"):
                    backends[name] = bench_external.cbm_backend(
                        repo,
                        args.tools / "cbm" / "codebase-memory-mcp",
                        args.tools / "home",
                        space.runs / "bench" / "work" / f"{os_id}-{name}",
                        args.build_timeout,
                        semantic=name == "cbm-sem",
                    )
                else:
                    raise SystemExit(f"unknown external backend {name!r}")
        result = bench_retrieval.bench_os(
            taxonomy,
            eval_dir,
            space.sources,
            ws.PROBES_DIR,
            os_id,
            all_gold,
            external={name: backend.rank for name, backend in backends.items()},
        )
        result["external"] = {name: backend.stats() for name, backend in backends.items()}
        for backend in backends.values():
            backend.close()
        results.append(result)
    summary = bench_retrieval.summarise(results)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        payload = {"summary": summary, "systems": results}
        args.out.write_text(
            json.dumps(payload, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"wrote {args.out}", file=sys.stderr)
    for metric in args.metric or ["success@10", "recall@20"]:
        print(bench_retrieval.format_summary(summary, metric))
        print()
    print(bench_retrieval.format_presence(summary))
    print()
    for result in results:
        print(
            f"{result['os']}: {result['files_searchable']}/{result['files_tracked']} files "
            f"searchable, probe time {result['probe_seconds']}, "
            f"rankings {result['rankings_sha256'][:16]}"
        )
        for name, stats in result.get("external", {}).items():
            print(f"  {name}: {stats}")
    return 0


def _packets(space: ws.Workspace, run_id: str, os_id: str) -> dict[str, dict]:
    manifest = pipeline.load_manifest(space, run_id, os_id)
    return {
        mechanism: pipeline.load_packet(space, run_id, os_id, mechanism)
        for mechanism in manifest["packets"]
    }


def cmd_collect(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    manifest = pipeline.collect(
        space,
        taxonomy,
        args.os_id,
        args.run,
        blind=args.blind,
        mechanisms=args.mechanism or None,
        with_history=not args.no_history,
    )
    print(pipeline.summary(manifest))
    return 0


def cmd_decide(args: argparse.Namespace, space: ws.Workspace) -> int:
    root = pipeline.run_dir(space, args.run)
    packets = _packets(space, args.run, args.os_id)
    if args.action == "status":
        todo = decide.pending(root, args.os_id, packets)
        if args.json:
            print(json.dumps(todo, indent=2))
        else:
            for arbiter, items in todo.items():
                print(
                    f"{arbiter}: {len(items)} pending" + (f": {' '.join(items)}" if items else "")
                )
        return 0
    if args.action == "template":
        for mechanism in args.mechanism or []:
            print(json.dumps(decide.template(packets[mechanism], args.arbiter), indent=2))
        return 0
    if args.action == "validate":
        problems = 0
        for arbiter in (*decide.ARBITERS, decide.TIEBREAK):
            if args.arbiter and arbiter != args.arbiter:
                continue
            for mechanism, pkt in packets.items():
                found = decide.load(root, args.os_id, arbiter, mechanism)
                if found is None:
                    continue
                for error in decide.validate(found, pkt):
                    problems += 1
                    print(f"{arbiter} {mechanism}: {error}")
        print("ok -- every decision on file applies to its packet" if not problems else "")
        return 1 if problems else 0
    if args.action == "requests":
        wanted = decide.requested_probes(root, args.os_id, packets)
        outcome = pipeline.add_requested_probes(root, args.os_id, wanted)
        if outcome["refused"]:
            print(
                f"evidence rounds exhausted ({outcome['rounds']}); decide or flag for a human: "
                f"{' '.join(outcome['refused'])}"
            )
            return 2
        print(
            f"added {outcome['added']} requested probes (round {outcome['rounds']}); "
            "re-run collect to rebuild the affected packets"
        )
        return 0
    result = decide.reconcile(root, args.os_id, packets)
    report = {key: value for key, value in result.items() if key != "final"}
    report["settled"] = len(result["final"])
    out = root / f"agreement-{args.os_id}.json"
    out.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"settled {report['settled']} mechanisms; {len(result['conflicts'])} conflicts, "
        f"{len(result['unresolved'])} unresolved, {len(result['needs_human'])} flagged for a human"
    )
    for cell, data in result["agreement"].items():
        print(
            f"  {cell:<13} A vs B: {data['exact_pct']}% exact, kappa {data['kappa']}"
            f" ({data['compared']} cells)"
        )
    return 0 if not result["unresolved"] else 2


def cmd_fill(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    root = pipeline.run_dir(space, args.run)
    packets = _packets(space, args.run, args.os_id)
    result = decide.reconcile(root, args.os_id, packets)
    header = None
    if space.golden is not None and (space.golden / f"evaluation-{args.os_id}.yaml").is_file():
        reference = core.load_yaml(space.golden / f"evaluation-{args.os_id}.yaml")
        header = {key: value for key, value in reference.items() if key != "mechanisms"}
    evaluation = fill.build_evaluation(taxonomy, args.os_id, packets, result["final"], header)
    manifest = pipeline.load_manifest(space, args.run, args.os_id)
    comment = (
        f"{args.os_id}: candidate evaluation produced by evalos run {args.run}.\n"
        f"Evidence digest {manifest['packets_sha256'][:16]}; "
        f"source ref {manifest['pins']['repo']['ref']}."
    )
    out = root / f"evaluation-{args.os_id}.yaml"
    out.write_text(yaml_io.render_evaluation(evaluation, comment), encoding="utf-8")
    statuses: dict[str, int] = {}
    for row in evaluation["mechanisms"].values():
        statuses[row["status"]] = statuses.get(row["status"], 0) + 1
    print(f"wrote {out}: {dict(sorted(statuses.items()))}")
    return 0


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="evalos", description=__doc__)
    parser.add_argument("--version", action="version", version=f"evalos {__version__}")
    parser.add_argument("--catalog", type=Path, help="catalogue snapshot (default: the skill's)")
    parser.add_argument("--golden", type=Path, help="reference evaluation-<os>.yaml directory")
    parser.add_argument("--sources", type=Path, help="kernel clone root (default: ./sources)")
    parser.add_argument("--runs", type=Path, help="pipeline output root (default: ./runs)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="report available tools and catalogue state").set_defaults(
        func=cmd_doctor
    )

    p = sub.add_parser("catalog", help="inspect or refresh the catalogue snapshot")
    p.add_argument("action", choices=["show", "sync", "check"])
    p.add_argument("--from", dest="source", type=Path, help="research repository checkout")
    p.set_defaults(func=cmd_catalog)

    p = sub.add_parser("clone", help="print the shell commands that clone a system (pipe to sh)")
    p.add_argument("os_id")
    p.set_defaults(func=cmd_clone)

    p = sub.add_parser("scaffold", help="generate an empty evaluation from the catalogue")
    p.add_argument("os_id")
    p.add_argument("--out", type=Path, help="write here instead of stdout")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_scaffold)

    p = sub.add_parser("check", help="run every gate over evaluation files")
    p.add_argument("os_ids", nargs="*")
    p.add_argument("--dir", type=Path, help="directory to check (default: --golden)")
    p.add_argument("--strict", action="store_true", help="require clones at evaluated refs")
    p.add_argument("--allow-unfinished", action="store_true")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("score", help="compute H_total and category averages")
    p.add_argument("os_ids", nargs="*")
    p.add_argument("--dir", type=Path, help="directory to score (default: --golden)")
    p.add_argument("--profile", default="balanced")
    p.add_argument("--threat-model", default="general_purpose_server")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_score)

    p = sub.add_parser("diff", help="compare candidate evaluations against the reference")
    p.add_argument("candidate", type=Path, help="directory with candidate evaluation files")
    p.add_argument("os_ids", nargs="*")
    p.add_argument("--reference", type=Path, help="reference directory (default: --golden)")
    p.add_argument("--cells", action="store_true", help="list every disagreeing cell")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("baseline", help="agreement of the no-evidence peer-mode predictor")
    p.add_argument("os_ids", nargs="*")
    p.add_argument("--by-class", action="store_true", help="predict from same-class peers only")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_baseline)

    p = sub.add_parser("bench-history", help="validate T_age/T_maintained rules against references")
    p.add_argument("os_ids", nargs="*")
    p.add_argument("--out", type=Path, help="write the full per-row JSON here")
    p.set_defaults(func=cmd_bench_history)

    p = sub.add_parser("bench-retrieval", help="score probe arms against reference source_files")
    p.add_argument("os_ids", nargs="*")
    p.add_argument("--out", type=Path, help="write the full per-row JSON here")
    p.add_argument("--metric", action="append", default=None)
    p.add_argument(
        "--external", action="append", choices=["fts", "ccc", "graphify", "cbm", "cbm-sem"]
    )
    p.add_argument("--tools", type=Path, help="directory with bin/ and home/ of external tools")
    p.add_argument("--build-timeout", type=float, default=3600.0)
    p.set_defaults(func=cmd_bench_retrieval)

    p = sub.add_parser("mine", help="write probes/os/<os>.yaml from reference evaluations")
    p.add_argument("os_ids", nargs="*")
    p.set_defaults(func=cmd_mine)

    p = sub.add_parser("probes-lint", help="check that every probe pattern compiles")
    p.set_defaults(func=cmd_probes_lint)

    p = sub.add_parser("collect", help="build one evidence packet per mechanism (no model)")
    p.add_argument("os_id")
    p.add_argument("--run", required=True, help="run id (directory under --runs)")
    p.add_argument("--blind", action="store_true", help="do not use the system's own probes")
    p.add_argument("--mechanism", action="append", help="limit to these mechanism ids")
    p.add_argument("--no-history", action="store_true")
    p.set_defaults(func=cmd_collect)

    p = sub.add_parser("decide", help="inspect, validate and reconcile arbiter decisions")
    p.add_argument("action", choices=["status", "template", "validate", "requests", "reconcile"])
    p.add_argument("os_id")
    p.add_argument("--run", required=True)
    p.add_argument("--arbiter", choices=[*decide.ARBITERS, decide.TIEBREAK])
    p.add_argument("--mechanism", action="append")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_decide)

    p = sub.add_parser("fill", help="write the candidate evaluation from packets and decisions")
    p.add_argument("os_id")
    p.add_argument("--run", required=True)
    p.set_defaults(func=cmd_fill)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "catalog" and args.action == "sync" and args.source is None:
        raise SystemExit("catalog sync needs --from <research repository checkout>")
    space = ws.resolve(args.catalog, args.golden, args.sources, args.runs)
    return args.func(args, space)


if __name__ == "__main__":
    sys.exit(main())
