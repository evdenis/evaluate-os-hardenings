"""Command-line entry point: ``python -m evalos <command>``."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from . import (
    __version__,
    baseline,
    bench_default,
    bench_external,
    bench_history,
    bench_retrieval,
    bench_status,
    brief,
    catalog,
    check,
    clone,
    decide,
    diff,
    doctor,
    fill,
    find,
    goldset,
    pipeline,
    probes,
    scaffold,
    stability,
    targets,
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
    text = scaffold.render(taxonomy, args.os_id, None)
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
    groups = None
    if args.by_class:
        classes = probes.architecture_classes(ws.PROBES_DIR)
        groups = {
            name: classes[entry["arch"]] for name, entry in targets.load(args.targets).items()
        }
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


def cmd_bench_status(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    report = bench_status.hardware_na(
        taxonomy, space.require_golden(), ws.PROBES_DIR, targets.load(args.targets)
    )
    if args.json:
        print(json.dumps(report, indent=1, ensure_ascii=False, sort_keys=True))
    else:
        print(bench_status.format_report(report))
    return 0


def cmd_bench_default(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    eval_dir = space.require_golden()
    known = targets.load(args.targets)
    results = []
    for os_id in args.os_ids:
        target = targets.require(known, os_id)
        repo = space.sources / os_id
        run_id = f"{args.run_prefix}-{os_id}"
        _, items = _items(space, run_id, os_id)
        baseline = []
        for item in target["baseline_config"]:
            path = next(
                (
                    base / item
                    for base in (repo, Path.cwd(), ws.SKILL_ROOT)
                    if (base / item).is_file()
                ),
                None,
            )
            if path is not None:
                baseline.append((item, path))
        results.append(
            bench_default.check_os(
                taxonomy,
                eval_dir,
                repo,
                probes.load_profile(ws.PROBES_DIR, target["arch"], target["baseline"]),
                baseline,
                pipeline.run_dir(space, run_id),
                os_id,
                items,
            )
        )
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(
            json.dumps(results, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    print(bench_default.format_report(results))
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
    known = targets.load(args.targets)
    results = []
    for os_id in os_ids:
        repo = space.sources / os_id
        target = targets.require(known, os_id)
        backends: dict[str, bench_external.Backend] = {}
        if args.external:
            profile = probes.load_profile(ws.PROBES_DIR, target["arch"], target["baseline"])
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
            target,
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
            f"searchable, tiers {result['tiers']}, probe time {result['probe_seconds']}, "
            f"rankings {result['rankings_sha256'][:16]}"
        )
        for name, stats in result.get("external", {}).items():
            print(f"  {name}: {stats}")
    return 0


def _items(space: ws.Workspace, run_id: str, os_id: str) -> tuple[dict, dict[str, dict]]:
    return pipeline.load_items(space, run_id, os_id)


def cmd_collect(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    arch, baseline, review_date = args.arch, args.baseline or [], args.review_date
    baseline_config = args.baseline_config or []
    if arch is None:
        target = targets.require(targets.load(args.targets), args.os_id)
        arch, baseline = target["arch"], target["baseline"]
        baseline_config = baseline_config or target["baseline_config"]
        review_date = review_date or target["review_date"]
    manifest = pipeline.collect(
        space,
        taxonomy,
        args.os_id,
        args.run,
        arch=arch,
        baseline=baseline,
        baseline_config=baseline_config,
        tree=args.tree,
        review_date=review_date,
        mechanisms=args.mechanism or None,
        with_history=not args.no_history,
        found=args.found,
    )
    print(pipeline.summary(manifest))
    return 0


EVALOS_COMMAND = f"uv run --project {ws.SKILL_ROOT} python -m evalos"


def cmd_decide(args: argparse.Namespace, space: ws.Workspace) -> int:
    root = pipeline.run_dir(space, args.run)
    _, packets = _items(space, args.run, args.os_id)
    slots = decide.slots_for(args.votes)
    if args.action == "status":
        todo = decide.pending(root, args.os_id, packets, slots)
        if args.json:
            print(json.dumps(todo, indent=2))
        else:
            for slot, items in todo.items():
                print(f"{slot}: {len(items)} pending" + (f": {' '.join(items)}" if items else ""))
        return 0
    if args.action == "prompts":
        wanted = [args.vote] if args.vote else list(slots)
        items = []
        for slot in wanted:
            items += brief.prompts(root, args.os_id, args.run, packets, slot, EVALOS_COMMAND)
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(brief.dump_prompts(items) + "\n", encoding="utf-8")
            print(f"wrote {len(items)} prompts to {args.out}")
            for item in items:
                print(
                    f"  {item['vote']} batch {item['batch']}: {len(item['mechanisms'])} mechanisms"
                )
        else:
            print(brief.dump_prompts(items))
        return 0
    if args.action == "task":
        if args.vote is None or args.batch is None:
            raise SystemExit("decide task needs --vote and --batch")
        # Only what this vote has not answered yet: batch numbers are fixed, so
        # an arbiter restarted on a batch is given the rest of it.
        items = brief.prompts(root, args.os_id, args.run, packets, args.vote, EVALOS_COMMAND)
        found = [item for item in items if item["batch"] == args.batch]
        if not found:
            print(f"Nothing is pending in batch {args.batch} for vote {args.vote}. Reply `done`.")
            return 0
        print(found[0]["task"])
        return 0
    if args.action == "submit":
        if args.vote is None or args.file is None:
            raise SystemExit("decide submit needs --vote and --file")
        try:
            items = json.loads(args.file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"cannot read {args.file} as JSON: {exc}")
            return 1
        if not isinstance(items, list):
            print("the answers file must hold one JSON array")
            return 1
        outcome = decide.submit(root, args.os_id, args.vote, packets, items, brief.brief_hashes())
        for mechanism, errors in outcome["problems"].items():
            for error in errors:
                print(f"{mechanism}: {error}")
        if outcome["problems"]:
            print(
                f"stored {len(outcome['stored'])}, rejected {len(outcome['problems'])}; "
                "fix the rejected answers and submit the whole file again"
            )
            return 1
        print(f"ok -- stored {len(outcome['stored'])} decisions for vote {args.vote}")
        return 0
    if args.action == "import":
        if args.source is None:
            raise SystemExit("decide import needs --from <run id>")
        _, source_items = _items(space, args.source, args.os_id)
        outcome = decide.import_answers(
            pipeline.run_dir(space, args.source),
            source_items,
            root,
            args.os_id,
            packets,
            slots,
            brief.brief_hashes(),
        )
        print(
            f"imported {outcome['imported']} answers given on identical evidence; "
            f"{outcome['stale']} no longer apply"
        )
        return 0
    if args.action == "validate":
        problems = 0
        for slot in decide.SLOTS:
            if args.vote and slot != args.vote:
                continue
            for mechanism, pkt in packets.items():
                found = decide.load(root, args.os_id, slot, mechanism)
                if found is None:
                    continue
                for error in decide.validate(found, pkt):
                    problems += 1
                    print(f"{slot} {mechanism}: {error}")
        print("ok -- every decision on file applies to its packet" if not problems else "")
        return 1 if problems else 0
    result = decide.reconcile(root, args.os_id, packets, slots)
    out = root / f"agreement-{args.os_id}.json"
    out.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    voted = sum(1 for pkt in packets.values() if decide.needs_decision(pkt))
    print(
        f"settled {len(result['cells'])} mechanisms and {len(result['facts'])} facts; "
        f"{voted} packets were voted on by {' '.join(slots)}: {len(result['split'])} not "
        f"unanimous, {len(result['unresolved'])} unresolved, {len(result['gaps'])} gap reports"
    )
    for cell, data in result["agreement"].items():
        whole = result["unanimous"].get(cell, {})
        print(
            f"  {cell:<9} pairwise {data['exact_pct']}% exact, kappa {data['kappa']}"
            f" ({data['compared']} pairs); unanimous {whole.get('unanimous_pct')}%"
        )
    return 0 if not result["unresolved"] else 2


def cmd_find(args: argparse.Namespace, space: ws.Workspace) -> int:
    root = pipeline.run_dir(space, args.run)
    os_id = args.os_id
    if args.action == "task":
        if args.finder is None or args.batch is None:
            raise SystemExit("find task needs --finder and --batch")
        text = find.task(root, os_id, args.run, args.finder, args.batch, EVALOS_COMMAND)
        print(
            text
            or f"Nothing is pending in batch {args.batch} for finder {args.finder}. Reply `done`."
        )
        return 0
    if args.action == "submit":
        if args.finder is None or args.batch is None or args.file is None:
            raise SystemExit("find submit needs --finder, --batch and --file")
        try:
            # A quoted source line often holds a tab; strict JSON would have
            # the finder escape each one, to no purpose.
            answers = json.loads(args.file.read_text(encoding="utf-8"), strict=False)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"cannot read {args.file} as JSON: {exc}")
            return 1
        problems = find.submit(root, os_id, args.finder, args.batch, answers)
        for problem in problems:
            print(f"- {problem}")
        if problems:
            print("nothing was stored; fix these and submit the whole file again")
            return 1
        print("ok")
        return 0
    if args.action == "status":
        started = [n for n in (find.FIRST, find.SECOND) if find.load_round(root, os_id, n)]
        if not started:
            print("no finder round has started; `evalos find prompts` starts the first")
            return 0
        todo = find.pending(root, os_id)
        for number in started:
            data = find.require_round(root, os_id, number)
            print(
                f"round {number}: {len(data['rows'])} mechanisms in {len(data['batches'])} "
                f"batches for each of {' '.join(data['finders'])}"
            )
        print(f"{len(todo)} batches pending")
        for finder, batch, mechanisms in todo:
            print(f"  {finder} batch {batch}: {' '.join(mechanisms)}")
        return 0

    manifest, packets = _items(space, args.run, os_id)
    if args.action == "prompts":
        if find.load_round(root, os_id, find.FIRST) is None:
            data = find.start_first(
                root, os_id, args.tree or space.sources / os_id, manifest, packets
            )
            print(
                f"started the first round: {len(data['rows'])} mechanisms, "
                f"{len(data['batches'])} batches for each of {' '.join(data['finders'])}",
                file=sys.stderr,
            )
        items = find.prompts(root, os_id, args.run, EVALOS_COMMAND)
        text = json.dumps(items, indent=1, ensure_ascii=False)
        if args.out is None:
            print(text)
            return 0
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
        print(f"wrote {len(items)} prompts to {args.out}")
        for item in items:
            print(f"  {item['finder']} batch {item['batch']}: {' '.join(item['mechanisms'])}")
        return 0
    if args.action == "second":
        result = decide.reconcile(root, os_id, packets, decide.slots_for(args.votes))
        if result["unresolved"]:
            raise SystemExit(
                "a second look follows the votes; still unresolved: "
                + " ".join(result["unresolved"])
            )
        data = find.start_second(root, os_id, manifest, packets, result["cells"])
        print(
            f"second look: {len(data['rows'])} mechanisms the run settled as absent, "
            f"{len(data['batches'])} batches"
            + (f": {' '.join(data['rows'])}" if data["rows"] else "")
        )
        return 0
    # apply: the lines become evidence. The run is collected again with the
    # found file; a packet they do not touch keeps its bytes and its answers.
    path, said = find.write_found(root, os_id)
    print(said)
    if (manifest["pins"].get("found") or {}).get("sha256") == hashlib.sha256(
        path.read_bytes()
    ).hexdigest():
        print("the packets already carry these lines; nothing to collect")
        return 0
    taxonomy = _taxonomy(space)
    pins = manifest["pins"]
    wanted = [m for m in taxonomy["mechanisms"] if m in manifest["packets"]]
    before = {**manifest["packets"], **manifest.get("defaults", {})}
    again = pipeline.collect(
        space,
        taxonomy,
        os_id,
        args.run,
        arch=pins["target"]["arch"],
        baseline=pins["target"]["baseline"],
        baseline_config=[pin["path"] for pin in pins["baseline_config"]],
        tree=Path(find.require_round(root, os_id, find.FIRST)["tree"]),
        review_date=pins["review_date"],
        mechanisms=None if len(wanted) == len(taxonomy["mechanisms"]) else wanted,
        with_history=manifest["tree"]["history"] is not None,
        found=path,
    )
    after = {**again["packets"], **again.get("defaults", {})}
    changed = sorted(
        item for item in after if after[item]["sha256"] != before.get(item, {}).get("sha256")
    )
    print(pipeline.summary(again))
    print(
        f"{len(changed)} packets changed and take new answers"
        + (f": {' '.join(changed)}" if changed else "")
    )
    return 0


def cmd_stability(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    root = pipeline.run_dir(space, args.run)
    manifest, packets = _items(space, args.run, args.os_id)
    report = stability.measure(
        taxonomy,
        root,
        args.os_id,
        packets,
        manifest,
        args.votes,
        decide.slots_for(args.pool),
        args.profile,
        args.threat_model,
    )
    out = root / f"stability-{args.os_id}-k{args.votes}.json"
    out.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(stability.format_report(report))
    return 0


def cmd_fill(args: argparse.Namespace, space: ws.Workspace) -> int:
    taxonomy = _taxonomy(space)
    root = pipeline.run_dir(space, args.run)
    manifest, packets = _items(space, args.run, args.os_id)
    result = decide.reconcile(root, args.os_id, packets, decide.slots_for(args.votes))
    if result["unresolved"]:
        print(f"unresolved, votes missing: {' '.join(result['unresolved'])}")
    evaluation = fill.build_evaluation(taxonomy, args.os_id, packets, result["cells"], manifest)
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
    parser.add_argument(
        "--targets",
        type=Path,
        help="targets file: arch and baseline per label (default: the skill's bench/targets.yaml)",
    )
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

    p = sub.add_parser("bench-status", help="check the N/A rules against references (no source)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_bench_status)

    p = sub.add_parser(
        "bench-default", help="check option states, switch recall and D without a model"
    )
    p.add_argument("os_ids", nargs="+")
    p.add_argument("--run-prefix", required=True, help="runs are named <prefix>-<os>")
    p.add_argument("--out", type=Path, help="write the full per-row JSON here")
    p.set_defaults(func=cmd_bench_default)

    p = sub.add_parser("probes-lint", help="check that every probe pattern compiles")
    p.set_defaults(func=cmd_probes_lint)

    p = sub.add_parser("collect", help="build one evidence packet per mechanism (no model)")
    p.add_argument("os_id", help="label of the evaluated system (names the output files)")
    p.add_argument("--run", required=True, help="run id (directory under --runs)")
    p.add_argument("--tree", type=Path, help="source checkout (default: <sources>/<label>)")
    p.add_argument("--arch", help="target architecture (see probes/profiles.yaml)")
    p.add_argument(
        "--baseline",
        action="append",
        help="in-tree path of the evaluated board, SoC or configuration (repeatable)",
    )
    p.add_argument(
        "--baseline-config",
        action="append",
        help="configuration file that defines the evaluated baseline for D: a .config or "
        "fragment, a BSD machine file, a CMake cache script, a Cargo manifest, a C config "
        "header; in the tree or not (repeatable)",
    )
    p.add_argument("--review-date", help="date T is bucketed against (default: commit date)")
    p.add_argument("--mechanism", action="append", help="limit to these mechanism ids")
    p.add_argument("--no-history", action="store_true")
    p.add_argument(
        "--found",
        type=Path,
        help="JSON file of lines a finder pointed at, per mechanism (path, line, and optionally "
        "text, part, control); checked against the tree and shown to the arbiters as extra hits",
    )
    p.set_defaults(func=cmd_collect)

    p = sub.add_parser("decide", help="arbiter prompts, submissions and vote aggregation")
    p.add_argument(
        "action",
        choices=["status", "prompts", "task", "submit", "import", "validate", "reconcile"],
    )
    p.add_argument("os_id")
    p.add_argument("--run", required=True)
    p.add_argument("--votes", type=int, default=decide.DEFAULT_VOTES, help="votes per run")
    p.add_argument("--vote", choices=decide.SLOTS, help="one vote slot (prompts, submit)")
    p.add_argument("--batch", type=int, help="batch number (task)")
    p.add_argument("--from", dest="source", help="run id to take applicable answers from (import)")
    p.add_argument("--file", type=Path, help="answers file (submit)")
    p.add_argument("--out", type=Path, help="write the prompts here (prompts)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_decide)

    p = sub.add_parser("find", help="finder tasks, submissions and the found lines they give")
    p.add_argument("action", choices=["status", "prompts", "task", "submit", "apply", "second"])
    p.add_argument("os_id")
    p.add_argument("--run", required=True)
    p.add_argument(
        "--tree",
        type=Path,
        help="source checkout the finders read (default: <sources>/<label>); taken when the "
        "first round starts (prompts)",
    )
    p.add_argument("--finder", choices=find.SLOTS, help="one finder (task, submit)")
    p.add_argument("--batch", type=int, help="batch number (task, submit)")
    p.add_argument("--file", type=Path, help="answers file (submit)")
    p.add_argument("--out", type=Path, help="write the prompts here (prompts)")
    p.add_argument("--votes", type=int, default=decide.DEFAULT_VOTES, help="votes per run (second)")
    p.set_defaults(func=cmd_find)

    p = sub.add_parser("stability", help="compare disjoint groups of votes as separate runs")
    p.add_argument("os_id")
    p.add_argument("--run", required=True)
    p.add_argument("--votes", type=int, default=decide.DEFAULT_VOTES, help="votes per run")
    p.add_argument("--pool", type=int, default=len(decide.SLOTS), help="votes available")
    p.add_argument("--profile", default="balanced")
    p.add_argument("--threat-model", default="general_purpose_server")
    p.set_defaults(func=cmd_stability)

    p = sub.add_parser("fill", help="write the candidate evaluation from packets and decisions")
    p.add_argument("os_id")
    p.add_argument("--run", required=True)
    p.add_argument("--votes", type=int, default=decide.DEFAULT_VOTES, help="votes per run")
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
