"""The deterministic half of a run: collect one evidence packet per mechanism.

``collect`` is everything that happens before a model is asked anything. It
pins the inputs, runs every probe, derives history and proposals, and writes
the packets plus a manifest that names exactly what they were built from.
Running it twice over the same inputs writes the same bytes.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from collections.abc import Sequence
from pathlib import Path

from . import catalog, doctor, facts, history, packet, probes, scoring_core
from .config.built import kernel_roots, vendored_built, vendored_included
from .config.resolve import ConfigFacts
from .evidence import is_git_repo
from .workspace import PROBES_DIR, SKILL_ROOT, Workspace

FOUND_SCHEMA = "evalos.found/1"


def run_dir(space: Workspace, run_id: str) -> Path:
    return space.runs / run_id


def packet_path(root: Path, os_id: str, mechanism: str) -> Path:
    return root / "packets" / os_id / f"{mechanism}.json"


def _head(repo: Path) -> tuple[str, str]:
    return (
        history.run_git(repo, "rev-parse", "HEAD").strip(),
        history.run_git(repo, "rev-parse", "HEAD^{tree}").strip(),
    )


def collect(
    space: Workspace,
    taxonomy: dict,
    name: str,
    run_id: str,
    *,
    arch: str,
    baseline: Sequence[str] = (),
    baseline_config: Sequence[str] = (),
    tree: Path | None = None,
    review_date: str | None = None,
    mechanisms: list[str] | None = None,
    with_history: bool = True,
    found: Path | None = None,
) -> dict:
    """Build and write the packets of one source tree; return the run manifest.

    The inputs are the tree at its checked-out commit and the description of
    the evaluated target: an architecture and, optionally, the baseline paths
    (the evaluated board's directories) and baseline configuration files (what
    "default" means for D: a ``.config``, a machine file, a cache script…;
    inside the tree or not). ``name`` only labels the output; no behaviour
    depends on it.
    """
    repo = tree or space.sources / name
    if not is_git_repo(repo):
        raise SystemExit(f"no git checkout at {repo}")
    ref, tree_sha = _head(repo)
    dirty = history.run_git(repo, "status", "--porcelain", "--untracked-files=no").strip()
    if dirty:
        raise SystemExit(f"{repo} has local modifications; evidence must come from a clean tree")
    baseline = sorted({item.strip("/") for item in baseline if item.strip("/")})
    missing = [item for item in baseline if not (repo / item).exists()]
    if missing:
        raise SystemExit(f"baseline paths not in {repo}: {', '.join(missing)}")
    if review_date is None:
        # The catalogue's review date, which the gates expect on every row;
        # a tree evaluated outside any catalogue review uses its commit date.
        review_date = (
            scoring_core.review_date_for(taxonomy, name)
            or history.run_git(repo, "show", "-s", "--format=%cs", "HEAD").strip()
        )

    config_files: list[tuple[str, Path]] = []
    config_pins: list[dict] = []
    for item in baseline_config:
        path = next(
            (base / item for base in (repo, Path.cwd(), SKILL_ROOT) if (base / item).is_file()),
            None,
        )
        if path is None:
            raise SystemExit(f"baseline configuration not found: {item}")
        config_files.append((item, path))
        config_pins.append({"path": item, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})

    # Lines a finder pointed at, per mechanism. Like the baseline configuration
    # this is an input of the run: it is pinned, and the same file gives the
    # same packets.
    found_cites: dict[str, list[dict]] = {}
    found_pin: dict | None = None
    if found is not None:
        if not found.is_file():
            raise SystemExit(f"found-lines file not found: {found}")
        raw = found.read_bytes()
        data = json.loads(raw)
        if data.get("schema") != FOUND_SCHEMA or data.get("os") != name:
            raise SystemExit(f"{found}: expected schema {FOUND_SCHEMA!r} for {name}")
        unknown = sorted(set(data["mechanisms"]) - set(taxonomy["mechanisms"]))
        if unknown:
            raise SystemExit(f"{found}: unknown mechanisms {', '.join(unknown)}")
        found_cites = {key: list(value) for key, value in data["mechanisms"].items() if value}
        found_pin = {"path": found.name, "sha256": hashlib.sha256(raw).hexdigest()}

    profile = probes.load_profile(PROBES_DIR, arch, baseline)
    catalogue = probes.load_probes(PROBES_DIR)
    fact_catalogue = facts.load(PROBES_DIR)
    fact_of = facts.by_mechanism(fact_catalogue)
    files = probes.tracked_files(repo)
    # Third-party code the kernel's build compiles is searched with the rest
    # of the tree; which files those are follows from the tree alone.
    profile = dataclasses.replace(profile, built=vendored_built(repo, files, profile))
    # A tree that holds a whole system: its build lists say where the kernel
    # is, and user programs and libraries beside it are not the target.
    profile = dataclasses.replace(profile, kernel=kernel_roots(repo, files, profile))
    # Headers the compiled third-party files include are compiled with them.
    profile = dataclasses.replace(profile, included=vendored_included(repo, files, profile))
    config_facts = ConfigFacts(repo, files, profile, config_files)
    for pin in config_pins:
        pin["kind"] = config_facts.baseline_kinds.get(pin["path"], "unrecognised")
    tree_info = facts.tree_facts(repo, files, profile)
    memory_safe = bool(tree_info["memory-safe-language"]["value"])
    tree_history = (
        history.tree_history(repo, ref, history.parse_date(review_date), packet.WINDOW_ANCHOR)
        if with_history
        else None
    )

    root = run_dir(space, run_id)
    # What every packet of the run shares. A packet additionally pins only the
    # inputs that bear on its own subject (see below), so changing one
    # mechanism's probes leaves every other packet — and the decisions made on
    # it — untouched. Tool versions are recorded in the manifest, not here:
    # they do not change what a packet says.
    shared_pins = {
        "repo": {"ref": ref, "tree": tree_sha},
        "review_date": review_date,
        "target": {"arch": arch, "baseline": baseline},
        "profile_sha256": packet.digest(probes.profile_source(PROBES_DIR, arch, baseline)),
    }
    run_inputs = {
        "catalog_sha256": catalog.sha256_text(space.taxonomy_path.read_text(encoding="utf-8")),
        "probe_files_sha256": packet.files_digest(
            [PROBES_DIR / name for name in ("generic.yaml", "facts.yaml", "profiles.yaml")]
        ),
    }

    cache: dict[tuple, probes.ProbeResult] = {}

    def run_all(items: list[probes.Probe]) -> list[probes.ProbeResult]:
        results = []
        for probe in items:
            key = (probe.kind, probe.pattern, probe.scope)
            if key not in cache:
                cache[key] = probes.run_probe(repo, files, profile, probe)
            found = cache[key]
            results.append(
                probes.ProbeResult(
                    probe,
                    found.files,
                    found.files_total,
                    found.hits_total,
                    found.hits_in_target,
                    found.error,
                )
            )
        return results

    def probe_pins(items: list[probes.Probe], rest: dict) -> str:
        return packet.digest(
            [[p.origin, p.id, p.kind, p.role, p.spec, p.pattern, list(p.scope)] for p in items]
            + [sorted((k, str(v)) for k, v in rest.items() if k != "probes")]
        )

    def store(data: dict) -> int:
        target = packet_path(root, name, data["key"]["id"])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(packet.canonical(data), encoding="utf-8")
        return target.stat().st_size

    # Surface facts first: what collection can settle of them feeds the rules.
    fact_index: dict[str, dict] = {}
    answers: dict[str, str | None] = {}
    for fact_name, fact_entry in fact_catalogue.items():
        derived = None
        if fact_entry.get("derived"):
            derived = facts.derived_answer(fact_entry["derived"], tree_info)
        data = packet.build_fact(
            os_id=name,
            name=fact_name,
            entry=fact_entry,
            profile=profile,
            results=run_all(fact_entry["probes"]),
            repo=repo,
            pins={**shared_pins, "probes_sha256": probe_pins(fact_entry["probes"], fact_entry)},
            derived=derived,
        )
        proposal = data["proposals"]["fact"]
        answers[fact_name] = proposal["answer"]
        fact_index[data["key"]["id"]] = {
            "sha256": data["sha256"],
            "answer": proposal["answer"],
            "rule": proposal["rule"],
            "adjudicate": data["proposals"]["adjudicate"],
            "bytes": store(data),
        }

    wanted = mechanisms or list(taxonomy["mechanisms"])
    index: dict[str, dict] = {}
    default_index: dict[str, dict] = {}
    for mechanism in wanted:
        tax = taxonomy["mechanisms"][mechanism]
        entry = catalogue.get(mechanism, {"probes": []})
        surface = None
        if mechanism in fact_of:
            surface = {"fact": fact_of[mechanism], "answer": answers[fact_of[mechanism]]}
        results = run_all(entry["probes"])
        cites = found_cites.get(mechanism, [])
        try:
            data = packet.build(
                os_id=name,
                mechanism=mechanism,
                tax=tax,
                entry=entry,
                profile=profile,
                results=results,
                repo=repo,
                ref=ref,
                review_date=review_date,
                pins={
                    **shared_pins,
                    "mechanism_sha256": packet.digest(packet.mechanism_view(tax, entry)),
                    "probes_sha256": probe_pins(entry["probes"], entry),
                },
                surface=surface,
                memory_safe=memory_safe,
                tree_history=tree_history,
                with_history=with_history,
                found=cites,
            )
        except ValueError as error:
            raise SystemExit(f"{mechanism}: {error}") from error
        index[mechanism] = {
            "sha256": data["sha256"],
            "presence": data["proposals"]["presence"]["value"],
            "rule": data["proposals"]["presence"]["rule"],
            "confidence": data["proposals"]["presence"]["confidence"],
            "adjudicate": data["proposals"]["adjudicate"],
            "found": len(data["hits_by_role"].get(packet.FOUND, [])),
            "bytes": store(data),
        }
        if data["proposals"]["adjudicate"]:
            # Whatever the vote on presence, the facts D rests on are fixed now.
            default = packet.build_default(
                os_id=name,
                mechanism=mechanism,
                tax=tax,
                entry=entry,
                profile=profile,
                presence=data,
                results=results,
                facts=config_facts,
                pins={
                    **shared_pins,
                    "baseline_config": config_pins,
                    "mechanism_sha256": packet.digest(packet.mechanism_view(tax, entry)),
                    "presence_evidence": packet.evidence_digest(data),
                },
                baseline=[{"path": pin["path"], "kind": pin["kind"]} for pin in config_pins],
                repo=repo,
                found=cites,
            )
            default_index[default["key"]["id"]] = {
                "sha256": default["sha256"],
                "switches": len(default["switches"]),
                "adjudicate": default["proposals"]["adjudicate"],
                "bytes": store(default),
            }

    tools = doctor.tool_versions()
    manifest = {
        "schema": "evalos.run/3",
        "os": name,
        "pins": {
            **shared_pins,
            **run_inputs,
            "baseline_config": config_pins,
            **({"found": found_pin} if found_pin else {}),
        },
        "tools": {key: tools[key] for key in ("git", "rg")},
        "skill": skill_version(),
        "tree": {
            **tree_info,
            "history": tree_history,
            "vendored_built": len(profile.built),
            "vendored_included": len(profile.included),
            "kernel": list(profile.kernel),
            "userland": sum(
                1 for path in files if not profile.ignored(path) and profile.is_userland(path)
            ),
        },
        "facts": fact_index,
        "packets": index,
        "defaults": default_index,
        "packets_sha256": packet.digest(
            {
                key: value["sha256"]
                for key, value in {**fact_index, **index, **default_index}.items()
            }
        ),
    }
    (root / f"manifest-{name}.json").write_text(packet.canonical(manifest), encoding="utf-8")
    return manifest


def skill_version() -> dict:
    """The skill commit the run was made with, so a result names its code."""
    from .workspace import SKILL_ROOT

    try:
        commit = history.run_git(SKILL_ROOT, "rev-parse", "HEAD").strip()
        dirty = bool(history.run_git(SKILL_ROOT, "status", "--porcelain").strip())
    except RuntimeError:
        return {"commit": None, "dirty": None}
    return {"commit": commit, "dirty": dirty}


def load_manifest(space: Workspace, run_id: str, os_id: str) -> dict:
    path = run_dir(space, run_id) / f"manifest-{os_id}.json"
    if not path.is_file():
        raise SystemExit(f"no run manifest at {path}; run evalos collect first")
    return json.loads(path.read_text(encoding="utf-8"))


def load_packet(space: Workspace, run_id: str, os_id: str, item: str) -> dict:
    path = packet_path(run_dir(space, run_id), os_id, item)
    return json.loads(path.read_text(encoding="utf-8"))


def load_items(space: Workspace, run_id: str, os_id: str) -> tuple[dict, dict[str, dict]]:
    """The manifest and every packet of a run: facts first, then mechanisms."""
    manifest = load_manifest(space, run_id, os_id)
    names = [*manifest.get("facts", {}), *manifest["packets"], *manifest.get("defaults", {})]
    return manifest, {item: load_packet(space, run_id, os_id, item) for item in names}


def summary(manifest: dict) -> str:
    """One line per outcome, and how much is left for the arbiters."""
    packets = manifest["packets"]
    by_value: dict[str, int] = {}
    for item in packets.values():
        key = f"{item['presence']} ({item['rule']})"
        by_value[key] = by_value.get(key, 0) + 1
    facts_index = manifest.get("facts", {})
    defaults = manifest.get("defaults", {})
    to_decide = sum(1 for item in packets.values() if item["adjudicate"])
    facts_to_decide = sum(1 for item in facts_index.values() if item["adjudicate"])
    total_bytes = sum(
        item["bytes"] for item in [*packets.values(), *facts_index.values(), *defaults.values()]
    )
    safe = manifest["tree"]["memory-safe-language"]
    lines = [
        f"{manifest['os']}: {len(packets)} mechanisms and {len(facts_index)} facts, "
        f"{total_bytes / 1024:.0f} KiB; {to_decide} mechanisms and {facts_to_decide} facts go to "
        f"the arbiters; digest {manifest['packets_sha256'][:16]}",
        f"  memory-safe kernel language: {'yes' if safe['value'] else 'no'} "
        f"({safe['share_bp'] / 100:.1f}% of core code)",
        "  baseline configuration: "
        + (
            ", ".join(
                f"{pin['path']} ({pin['kind']})" for pin in manifest["pins"]["baseline_config"]
            )
            or "none given; declared defaults apply"
        ),
        f"  default-state packets: {len(defaults)}, "
        f"{sum(1 for item in defaults.values() if item['switches'])} with a switch found",
    ]
    if manifest["tree"].get("vendored_built"):
        lines.append(
            "  third-party code compiled into the kernel, searched: "
            f"{manifest['tree']['vendored_built']} files; files they include, in target "
            f"when pointed at: {manifest['tree'].get('vendored_included', 0)}"
        )
    if manifest["tree"].get("kernel"):
        lines.append(
            "  the tree holds a whole system; kernel in "
            + ", ".join(f"{root}/" for root in manifest["tree"]["kernel"])
            + "; user programs, libraries and tools beside it, not in target: "
            f"{manifest['tree']['userland']} files"
        )
    if manifest["pins"].get("found"):
        shown = sum(1 for item in packets.values() if item.get("found"))
        lines.append(
            f"  found lines: {manifest['pins']['found']['path']}, shown in {shown} packets"
        )
    lines += [
        f"  fact {key.removeprefix('F-'):<22} {item['answer'] or 'to vote'} ({item['rule']})"
        for key, item in facts_index.items()
    ]
    lines += [f"  {count:>3}  {key}" for key, count in sorted(by_value.items())]
    return "\n".join(lines)
