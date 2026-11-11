"""Executable search probes: load the catalogue, run it, rank what it finds.

A probe is a pattern with a declared meaning (what a hit is evidence of and how
specific it is). Running a mechanism's probes over a checked-out tree yields the
same hits, in the same order, every time: ripgrep is asked for sorted output,
user configuration and ignore files are bypassed, and ranking uses integer
scores with the path as the final tie-break.
"""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

KINDS = ("regex", "path", "flag")
ROLES = ("presence", "enable", "surface", "anti")
SPECIFICITY = {"high": 3, "medium": 2, "low": 1}

# Lines kept per file and files kept per probe. Totals are always reported, so
# truncation is visible; the caps only bound what is carried into a packet.
MAX_LINES_PER_FILE = 6
MAX_FILES_PER_PROBE = 400
MAX_LINE_CHARS = 220
# Hits beyond this many in one file add nothing to its score.
SCORE_HIT_CAP = 8
# A probe whose pattern matches a file's own path is a stronger signal than a
# match somewhere inside it.
PATH_MATCH_BONUS = 4


@dataclass(frozen=True)
class Probe:
    mechanism: str
    id: str
    kind: str
    role: str
    spec: str
    pattern: str
    scope: tuple[str, ...] = ()
    origin: str = "generic"

    @property
    def key(self) -> str:
        return f"{self.origin}.{self.id}"

    @property
    def weight(self) -> int:
        return SPECIFICITY[self.spec]


@dataclass
class Profile:
    os_id: str
    hw_class: str | None
    arch: str | None
    hw: tuple[str, ...]
    ignore: tuple[re.Pattern[str], ...]
    out_of_target: tuple[re.Pattern[str], ...]
    scopes: dict[str, tuple[str, ...]]

    def ignored(self, path: str) -> bool:
        return any(pattern.search(path) for pattern in self.ignore)

    def in_target(self, path: str) -> bool:
        return not any(pattern.search(path) for pattern in self.out_of_target)

    def in_scope(self, path: str, scope: str) -> bool:
        name = path.rsplit("/", 1)[-1]
        for glob in self.scopes.get(scope, ()):
            if "/" in glob:
                if fnmatch.fnmatchcase(path, glob.replace("/**", "/*")) or path.startswith(
                    glob.split("**")[0]
                ):
                    return True
            elif fnmatch.fnmatchcase(name, glob):
                return True
        return False


@dataclass
class FileHit:
    path: str
    in_target: bool
    count: int
    lines: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class ProbeResult:
    probe: Probe
    files: list[FileHit]
    files_total: int
    hits_total: int
    hits_in_target: int
    error: str | None = None

    @property
    def truncated(self) -> bool:
        return self.files_total > len(self.files)


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def load_profile(probes_dir: Path, os_id: str) -> Profile:
    data = yaml.safe_load((probes_dir / "profiles.yaml").read_text(encoding="utf-8"))
    defaults = data.get("defaults") or {}
    own = data.get(os_id) or {}
    scopes = {name: tuple(globs) for name, globs in (defaults.get("scopes") or {}).items()}
    for name, globs in (own.get("scopes") or {}).items():
        scopes[name] = tuple(dict.fromkeys([*scopes.get(name, ()), *globs]))
    target = own.get("target") or {}
    return Profile(
        os_id=os_id,
        hw_class=own.get("class"),
        arch=target.get("arch"),
        hw=tuple(target.get("hw") or ()),
        ignore=tuple(
            re.compile(item)
            for item in [*(defaults.get("ignore") or []), *(own.get("ignore") or [])]
        ),
        out_of_target=tuple(re.compile(item) for item in own.get("out_of_target") or []),
        scopes=scopes,
    )


def profile_source(probes_dir: Path, os_id: str) -> dict:
    """The raw profile data a system's packets depend on (its entry and the defaults)."""
    data = yaml.safe_load((probes_dir / "profiles.yaml").read_text(encoding="utf-8"))
    return {"defaults": data.get("defaults") or {}, "own": data.get(os_id) or {}}


def profile_classes(probes_dir: Path) -> dict[str, str]:
    """Map every profiled system to its peer class."""
    data = yaml.safe_load((probes_dir / "profiles.yaml").read_text(encoding="utf-8"))
    return {
        os_id: entry["class"]
        for os_id, entry in data.items()
        if os_id != "defaults" and isinstance(entry, dict) and entry.get("class")
    }


def _parse(mechanism: str, raw: dict, origin: str) -> Probe:
    scope = raw.get("scope") or ()
    if isinstance(scope, str):
        scope = (scope,)
    probe = Probe(
        mechanism=mechanism,
        id=str(raw["id"]),
        kind=raw["kind"],
        role=raw["role"],
        spec=raw.get("spec", "medium"),
        pattern=raw["pattern"],
        scope=tuple(scope) or (("build",) if raw["kind"] == "flag" else ()),
        origin=origin,
    )
    if probe.kind not in KINDS or probe.role not in ROLES or probe.spec not in SPECIFICITY:
        raise ValueError(f"{mechanism}/{probe.id}: invalid kind, role or spec")
    return probe


def load_catalogue(path: Path, origin: str) -> dict[str, dict]:
    """Load one probe file into ``{mechanism: {"probes": [...], other fields}}``."""
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out: dict[str, dict] = {}
    for mechanism, entry in data.items():
        entry = dict(entry or {})
        seen: set[str] = set()
        probes = []
        for raw in entry.pop("probes", None) or []:
            probe = _parse(mechanism, raw, origin)
            if probe.id in seen:
                raise ValueError(f"{path.name}: {mechanism} has two probes named {probe.id!r}")
            seen.add(probe.id)
            probes.append(probe)
        out[mechanism] = {**entry, "probes": probes}
    return out


def load_probes(
    probes_dir: Path, os_id: str | None = None, *, blind: bool = False
) -> dict[str, dict]:
    """Merge the generic catalogue with a system's own probes.

    ``blind`` leaves the system's own file out: its probes were written (or
    mined) with knowledge of that system's reference evaluation, so a run meant
    to be compared with the reference must not use them.
    """
    merged = load_catalogue(probes_dir / "generic.yaml", "generic")
    if os_id is not None and not blind:
        for mechanism, entry in load_catalogue(probes_dir / "os" / f"{os_id}.yaml", os_id).items():
            base = merged.setdefault(mechanism, {"probes": []})
            base["probes"] = [*base["probes"], *entry["probes"]]
            for key, value in entry.items():
                if key != "probes":
                    base[key] = value
    return merged


def applicable(entry: dict, profile: Profile) -> tuple[bool, list[str]]:
    """Whether the target has the hardware a mechanism needs; and what is missing."""
    missing = [feature for feature in entry.get("requires_hw") or [] if feature not in profile.hw]
    return (not missing, missing)


# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------


def tracked_files(repo: Path) -> list[str]:
    """Paths present in the working tree, sorted; the universe probes search."""
    result = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"], capture_output=True, check=True
    )
    paths = [item.decode("utf-8", "replace") for item in result.stdout.split(b"\0") if item]
    return sorted(path for path in paths if (repo / path).is_file())


def _candidates(files: Iterable[str], profile: Profile, probe: Probe) -> list[str]:
    out = []
    for path in files:
        if profile.ignored(path):
            continue
        if probe.scope:
            if not any(profile.in_scope(path, scope) for scope in probe.scope):
                continue
        elif profile.in_scope(path, "doc") and not profile.in_scope(path, "build"):
            continue
        out.append(path)
    return out


def _run_rg(
    repo: Path, pattern: str, globs: tuple[str, ...] = ()
) -> tuple[dict[str, list[tuple[int, str]]], str | None]:
    """Search the tree under ``repo``; return ``{path: [(line, text), ...]}``.

    ripgrep runs multi-threaded, so the order it reports files in varies from
    run to run; callers sort. At most SCORE_HIT_CAP lines are taken per file,
    which is all that ranking and packets use.
    """
    command = [
        "rg",
        "--no-config",
        "--no-ignore",
        "--hidden",
        "--no-messages",
        "--no-heading",
        "--with-filename",
        "--line-number",
        "--color=never",
        "--null",
        f"--max-count={SCORE_HIT_CAP}",
        "--glob=!.git",
    ]
    command += [f"--glob={glob}" for glob in globs]
    # The explicit "./" matters: with no path and a non-terminal stdin ripgrep
    # searches stdin instead of the tree.
    result = subprocess.run(
        [*command, "--regexp", pattern, "./"],
        cwd=repo,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        env={**os.environ, "LC_ALL": "C"},
        check=False,
    )
    if result.returncode == 2 and not result.stdout:
        return {}, result.stderr.decode("utf-8", "replace").strip()[:300] or "ripgrep error"
    hits: dict[str, list[tuple[int, str]]] = {}
    for record in result.stdout.split(b"\n"):
        if not record:
            continue
        path_bytes, _, rest = record.partition(b"\0")
        number, _, text = rest.partition(b":")
        if not number.isdigit():
            continue
        hits.setdefault(path_bytes.decode("utf-8", "replace").removeprefix("./"), []).append(
            (int(number), text.decode("utf-8", "replace").strip()[:MAX_LINE_CHARS])
        )
    for lines in hits.values():
        lines.sort()
    return hits, None


def run_probe(repo: Path, files: list[str], profile: Profile, probe: Probe) -> ProbeResult:
    """Run one probe over the tree and return its hits, files sorted by path."""
    candidates = _candidates(files, profile, probe)
    error = None
    if probe.kind == "path":
        try:
            matcher = re.compile(probe.pattern)
        except re.error as exc:
            return ProbeResult(probe, [], 0, 0, 0, f"bad path regex: {exc}")
        found: dict[str, list[tuple[int, str]]] = {
            path: [] for path in candidates if matcher.search(path)
        }
    else:
        allowed = set(candidates)
        globs: tuple[str, ...] = ()
        if probe.scope:
            globs = tuple(g for scope in probe.scope for g in profile.scopes.get(scope, ()))
        raw, error = _run_rg(repo, probe.pattern, globs)
        found = {path: lines for path, lines in raw.items() if path in allowed}
    hits = [
        FileHit(
            path=path,
            in_target=profile.in_target(path),
            count=max(len(lines), 1),
            lines=lines[:MAX_LINES_PER_FILE],
        )
        for path, lines in sorted(found.items())
    ]
    kept = sorted(hits, key=lambda hit: (not hit.in_target, -hit.count, hit.path))
    kept = sorted(kept[:MAX_FILES_PER_PROBE], key=lambda hit: hit.path)
    return ProbeResult(
        probe=probe,
        files=kept,
        files_total=len(hits),
        hits_total=sum(hit.count for hit in hits),
        hits_in_target=sum(hit.count for hit in hits if hit.in_target),
        error=error,
    )


def run_mechanism(
    repo: Path, files: list[str], profile: Profile, probes: list[Probe]
) -> list[ProbeResult]:
    return [run_probe(repo, files, profile, probe) for probe in probes]


# ---------------------------------------------------------------------------
# Ranking
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RankedFile:
    path: str
    score: int
    in_target: bool
    probes: tuple[str, ...]


def rank_files(
    results: list[ProbeResult], roles: tuple[str, ...] = ("presence", "enable")
) -> list[RankedFile]:
    """Order the files a mechanism's probes hit, most indicative first.

    A file scores, per probe, the probe's specificity weight times its capped
    hit count, plus a bonus when the probe's pattern matches the path itself.
    Files outside the evaluated target sort after every file inside it. All
    arithmetic is on integers and ties end on the path, so the order is fixed.
    """
    scores: dict[str, int] = {}
    seen: dict[str, list[str]] = {}
    target: dict[str, bool] = {}
    for result in results:
        if result.probe.role not in roles:
            continue
        for hit in result.files:
            gain = result.probe.weight * min(hit.count, SCORE_HIT_CAP)
            if result.probe.kind == "path":
                gain = result.probe.weight * PATH_MATCH_BONUS
            scores[hit.path] = scores.get(hit.path, 0) + gain
            seen.setdefault(hit.path, []).append(result.probe.key)
            target[hit.path] = hit.in_target
    ranked = [
        RankedFile(path, score, target[path], tuple(seen[path])) for path, score in scores.items()
    ]
    return sorted(ranked, key=lambda item: (not item.in_target, -item.score, item.path))


def lint(probes_dir: Path) -> list[str]:
    """Check every pattern of every probe file compiles in its engine."""
    problems = []
    files = [probes_dir / "generic.yaml", *sorted((probes_dir / "os").glob("*.yaml"))]
    for path in files:
        try:
            catalogue = load_catalogue(path, path.stem)
        except (ValueError, KeyError, yaml.YAMLError) as exc:
            problems.append(f"{path.name}: {exc}")
            continue
        for mechanism, entry in catalogue.items():
            for probe in entry["probes"]:
                if probe.kind == "path":
                    try:
                        re.compile(probe.pattern)
                    except re.error as exc:
                        problems.append(f"{path.name}: {mechanism}/{probe.id}: {exc}")
                    continue
                result = subprocess.run(
                    ["rg", "--no-config", "--regexp", probe.pattern, "--", os.devnull],
                    capture_output=True,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    check=False,
                )
                if result.returncode == 2:
                    message = result.stderr.strip().splitlines()[-1] if result.stderr else "error"
                    problems.append(f"{path.name}: {mechanism}/{probe.id}: {message}")
    return problems
