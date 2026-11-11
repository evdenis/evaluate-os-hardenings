"""The deterministic half of a run: collect one evidence packet per mechanism.

``collect`` is everything that happens before a model is asked anything. It
pins the inputs, runs every probe, derives history and proposals, and writes
the packets plus a manifest that names exactly what they were built from.
Running it twice over the same inputs writes the same bytes.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import catalog, doctor, goldset, history, packet, probes, scoring_core
from .evidence import is_git_repo
from .workspace import PROBES_DIR, Workspace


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
    os_id: str,
    run_id: str,
    *,
    blind: bool,
    mechanisms: list[str] | None = None,
    with_history: bool = True,
) -> dict:
    """Build and write the packets of one system; return the run manifest."""
    if os_id not in taxonomy["operating_systems"]:
        raise SystemExit(f"{os_id!r} is not in the catalogue's operating_systems registry")
    repo = space.sources / os_id
    if not is_git_repo(repo):
        raise SystemExit(f"no clone at {repo}; run: evalos clone {os_id} | sh")
    ref = taxonomy["operating_systems"][os_id]["evaluated_ref"]
    head, tree = _head(repo)
    if head != ref:
        raise SystemExit(f"{repo} is at {head}, the catalogue pins {ref}")
    dirty = history.run_git(repo, "status", "--porcelain", "--untracked-files=no").strip()
    if dirty:
        raise SystemExit(f"{repo} has local modifications; evidence must come from the pinned tree")

    profile = probes.load_profile(PROBES_DIR, os_id)
    catalogue = probes.load_probes(PROBES_DIR, os_id, blind=blind)
    files = probes.tracked_files(repo)
    review_date = scoring_core.review_date_for(taxonomy, os_id) or ""

    peers: dict[str, dict[str, goldset.GoldRow]] = {}
    if space.golden is not None:
        classes = probes.profile_classes(PROBES_DIR)
        for other in goldset.golden_os_ids(space.golden, taxonomy):
            # A system's own reference never informs its packets; peers are the
            # other systems of the same hardware class.
            if other != os_id and classes.get(other) == profile.hw_class:
                peers[other] = goldset.load_gold(space.golden, taxonomy, other)

    root = run_dir(space, run_id)
    probe_files = [PROBES_DIR / "generic.yaml", PROBES_DIR / "profiles.yaml"]
    if not blind:
        probe_files.append(PROBES_DIR / "os" / f"{os_id}.yaml")
    extra = _merge_extra(catalogue, root, os_id)
    if extra is not None:
        probe_files.append(extra)
    tools = doctor.tool_versions()
    # What every packet of the run shares. A packet additionally pins only the
    # inputs that bear on its own mechanism (see below), so changing one
    # mechanism's probes leaves every other packet — and the decisions made on
    # it — untouched.
    shared_pins = {
        "repo": {"ref": ref, "tree": tree},
        "review_date": review_date,
        "profile_sha256": packet.digest(probes.profile_source(PROBES_DIR, os_id)),
        "blind": blind,
        "peers": sorted(peers),
        "tools": {name: tools[name] for name in ("git", "rg")},
    }
    run_inputs = {
        "catalog_sha256": catalog.sha256_text(space.taxonomy_path.read_text(encoding="utf-8")),
        "probe_files_sha256": packet.files_digest(probe_files),
    }

    wanted = mechanisms or list(taxonomy["mechanisms"])
    cache: dict[tuple, probes.ProbeResult] = {}
    index: dict[str, dict] = {}
    for mechanism in wanted:
        tax = taxonomy["mechanisms"][mechanism]
        entry = catalogue.get(mechanism, {"probes": []})
        results = []
        for probe in entry["probes"]:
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
        pins = {
            **shared_pins,
            "mechanism_sha256": packet.digest(tax),
            "probes_sha256": packet.digest(
                [
                    [p.origin, p.id, p.kind, p.role, p.spec, p.pattern, list(p.scope)]
                    for p in entry["probes"]
                ]
                + [sorted((k, str(v)) for k, v in entry.items() if k != "probes")]
            ),
        }
        data = packet.build(
            os_id=os_id,
            mechanism=mechanism,
            tax=tax,
            entry=entry,
            profile=profile,
            results=results,
            repo=repo,
            ref=ref,
            review_date=review_date,
            pins=pins,
            peers=peers,
            with_history=with_history,
        )
        target = packet_path(root, os_id, mechanism)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(packet.canonical(data), encoding="utf-8")
        index[mechanism] = {
            "sha256": data["sha256"],
            "presence": data["proposals"]["presence"]["value"],
            "rule": data["proposals"]["presence"]["rule"],
            "confidence": data["proposals"]["presence"]["confidence"],
            "adjudicate": data["proposals"]["adjudicate"],
            "bytes": target.stat().st_size,
        }

    manifest = {
        "schema": "evalos.run/1",
        "os": os_id,
        "pins": {**shared_pins, **run_inputs},
        "packets": index,
        "packets_sha256": packet.digest({key: value["sha256"] for key, value in index.items()}),
    }
    (root / f"manifest-{os_id}.json").write_text(packet.canonical(manifest), encoding="utf-8")
    return manifest


MAX_EVIDENCE_ROUNDS = 2


def extra_probes_path(root: Path, os_id: str) -> Path:
    return root / f"extra-probes-{os_id}.yaml"


def add_requested_probes(root: Path, os_id: str, requests: dict[str, list[dict]]) -> dict:
    """Record probes the arbiters asked for; return what was added.

    An arbiter that cannot decide from a packet may name a pattern to search
    for. The request is appended to the run's extra-probe file — which is part
    of the pinned inputs — and the next ``collect`` rebuilds the affected
    packets. Rounds are capped: after MAX_EVIDENCE_ROUNDS further requests are
    refused and the mechanism has to be decided or flagged for a human.
    """
    import yaml

    path = extra_probes_path(root, os_id)
    data = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else {}
    data = data or {}
    rounds = int(data.get("_rounds", 0))
    if rounds >= MAX_EVIDENCE_ROUNDS:
        return {"added": 0, "rounds": rounds, "refused": sorted(requests)}
    added = 0
    for mechanism, items in sorted(requests.items()):
        entry = data.setdefault(mechanism, {"probes": []})
        known = {probe["pattern"] for probe in entry["probes"]}
        for item in items:
            pattern = str(item.get("pattern") or "").strip()
            if not pattern or pattern in known:
                continue
            known.add(pattern)
            entry["probes"].append(
                {
                    "id": f"req{rounds + 1}-{len(entry['probes']) + 1}",
                    "kind": item.get("kind", "regex"),
                    "role": item.get("role", "presence"),
                    "spec": item.get("spec", "medium"),
                    "pattern": pattern,
                    "why": str(item.get("why") or ""),
                }
            )
            added += 1
    if added:
        data["_rounds"] = rounds + 1
        path.write_text(yaml.safe_dump(data, sort_keys=True, allow_unicode=True), encoding="utf-8")
    return {"added": added, "rounds": int(data.get("_rounds", rounds)), "refused": []}


def _merge_extra(catalogue: dict[str, dict], root: Path, os_id: str) -> Path | None:
    path = extra_probes_path(root, os_id)
    if not path.is_file():
        return None
    import yaml

    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    for mechanism, entry in data.items():
        if mechanism.startswith("_"):
            continue
        base = catalogue.setdefault(mechanism, {"probes": []})
        for raw in entry.get("probes") or []:
            raw = {key: value for key, value in raw.items() if key != "why"}
            base["probes"] = [*base["probes"], probes._parse(mechanism, raw, "run")]
    return path


def load_manifest(space: Workspace, run_id: str, os_id: str) -> dict:
    path = run_dir(space, run_id) / f"manifest-{os_id}.json"
    if not path.is_file():
        raise SystemExit(f"no run manifest at {path}; run: evalos collect {os_id} --run {run_id}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_packet(space: Workspace, run_id: str, os_id: str, mechanism: str) -> dict:
    path = packet_path(run_dir(space, run_id), os_id, mechanism)
    return json.loads(path.read_text(encoding="utf-8"))


def summary(manifest: dict) -> str:
    """One line per presence outcome, and how much is left for the adjudicators."""
    packets = manifest["packets"]
    by_value: dict[str, int] = {}
    for item in packets.values():
        key = f"{item['presence']} ({item['rule']})"
        by_value[key] = by_value.get(key, 0) + 1
    to_decide = sum(1 for item in packets.values() if item["adjudicate"])
    total_bytes = sum(item["bytes"] for item in packets.values())
    lines = [
        f"{manifest['os']}: {len(packets)} packets, {total_bytes / 1024:.0f} KiB, "
        f"{to_decide} need adjudication, digest {manifest['packets_sha256'][:16]}"
    ]
    lines += [f"  {count:>3}  {key}" for key, count in sorted(by_value.items())]
    return "\n".join(lines)
