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


CORE, PERIPHERY, VENDORED = "core", "periphery", "vendored"
USERLAND, EXCLUDED = "userland", "excluded"
PLATFORM, OTHER_ARCH = "platform", "other-arch"
TIERS = (CORE, PERIPHERY, VENDORED, USERLAND, EXCLUDED, PLATFORM, OTHER_ARCH)
# Tiers that count as the evaluated target. A periphery file is in target but
# ranks lower unless a highly specific probe hit it; third-party code compiled
# into the kernel ranks after all of the kernel's own (see rank_files).
IN_TARGET_TIERS = (CORE, PERIPHERY, VENDORED)
PERIPHERY_PENALTY = 2


def _whole(expression: str) -> re.Pattern[str]:
    return re.compile(f"(?:{expression})\\Z", re.IGNORECASE)


_NEVER = re.compile(r"(?!)")


@dataclass
class Profile:
    """What is being evaluated and how a path relates to it.

    Built from the generic profile, a target architecture and, optionally, the
    baseline paths of the run (the evaluated board's directories). No field
    depends on which operating system the tree belongs to.
    """

    arch: str
    hw_class: str
    hw: tuple[str, ...]
    ignore: tuple[re.Pattern[str], ...]
    scopes: dict[str, tuple[str, ...]]
    baseline: tuple[str, ...] = ()
    arch_parent: re.Pattern[str] = _NEVER
    neutral: re.Pattern[str] = _NEVER
    platform: re.Pattern[str] = _NEVER
    periphery: re.Pattern[str] = _NEVER
    own_strong: re.Pattern[str] = _NEVER
    own_any: re.Pattern[str] = _NEVER
    other_strong: re.Pattern[str] = _NEVER
    other_any: re.Pattern[str] = _NEVER
    missing_capability_dirs: frozenset[str] = frozenset()
    # Third-party code: the expression that finds such a directory anywhere in
    # a path, and the files inside one that the kernel's own build lists
    # compile or include (see ``config.built``).
    vendored: re.Pattern[str] = _NEVER
    built: frozenset[str] = frozenset()
    # Third-party files the compiled ones include: not searched, but part of
    # the kernel when somebody points at a line in one.
    included: frozenset[str] = frozenset()
    # A tree may hold a whole system. Then the kernel's build lists say which
    # directories are the kernel's (``config.built.kernel_roots``). Beside
    # them, the directories whose names match ``beside_kernel`` hold what
    # boots, builds or configures the kernel; every other one holds user
    # programs, libraries and tools: not the evaluated kernel.
    beside_kernel: re.Pattern[str] = _NEVER
    kernel: tuple[str, ...] = ()

    def is_vendored(self, path: str) -> bool:
        """Whether a path lies in a directory of third-party code."""
        return bool(self.vendored.search(path))

    def ignored(self, path: str) -> bool:
        """Never searched: tests, samples, bundled toolchains, and third-party
        code that the kernel's build does not compile."""
        if any(pattern.search(path) for pattern in self.ignore):
            return True
        return self.is_vendored(path) and path not in self.built

    def is_userland(self, path: str) -> bool:
        """Whether a path is user-space code shipped beside the kernel: a file
        in a directory next to a kernel directory, other than the few that
        hold what boots, builds or configures the kernel, and not compiled
        into the kernel."""
        if not self.kernel or path in self.built:
            return False
        if any(path.startswith(root + "/") for root in self.kernel):
            return False
        for root in self.kernel:
            parent = root.rpartition("/")[0]
            if parent and not path.startswith(parent + "/"):
                continue
            sibling, below, _ = path[len(parent) + 1 if parent else 0 :].partition("/")
            if below and not self.beside_kernel.match(sibling):
                return True
        return False

    def tier(self, path: str) -> str:
        """Classify a repository-relative path; see ``probes/profiles.yaml``."""
        for base in self.baseline:
            if path == base or path.startswith(base + "/"):
                return CORE
        # What the search never reads is not the target either, when somebody
        # points at a line in it; except a header that compiled third-party
        # code includes, which is compiled with it.
        if self.ignored(path) and path not in self.included:
            return EXCLUDED
        if self.is_userland(path):
            return USERLAND
        dirs = path.split("/")[:-1]
        inside = False
        for index, name in enumerate(dirs):
            if index and self.arch_parent.match(dirs[index - 1]):
                first = not inside
                inside = True
                if self.own_any.match(name) or self.neutral.match(name):
                    continue
                # The first architecture container lists architectures, so an
                # unknown child is another architecture. A nested one (an
                # include directory called "arch") holds ordinary directories.
                if first or self.other_any.match(name):
                    return OTHER_ARCH
                continue
            # Weak names (a bare "64", "pc") mean an architecture only below an
            # architecture container; the target's own names win over others'.
            if (self.own_any if inside else self.own_strong).match(name):
                continue
            if (self.other_any if inside else self.other_strong).match(name):
                return OTHER_ARCH
            if inside and name.lower() in self.missing_capability_dirs:
                return OTHER_ARCH
        for index, name in enumerate(dirs):
            if self.platform.match(name):
                child = dirs[index + 1] if index + 1 < len(dirs) else None
                if child is not None and not self.neutral.match(child):
                    return PLATFORM
        if self.is_vendored(path):
            return VENDORED
        if any(self.periphery.match(name) for name in dirs):
            return PERIPHERY
        return CORE

    def in_target(self, path: str) -> bool:
        return self.tier(path) in IN_TARGET_TIERS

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
    tier: str
    count: int
    lines: list[tuple[int, str]] = field(default_factory=list)

    @property
    def in_target(self) -> bool:
        return self.tier in IN_TARGET_TIERS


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


def profile_data(probes_dir: Path) -> dict:
    return yaml.safe_load((probes_dir / "profiles.yaml").read_text(encoding="utf-8"))


def scope_matcher(probes_dir: Path, scope: str):
    """A predicate telling whether a path belongs to a named file set."""
    globs = tuple(profile_data(probes_dir)["scopes"].get(scope, ()))
    probe = Profile(arch="", hw_class="", hw=(), ignore=(), scopes={scope: globs})
    return lambda path: probe.in_scope(path, scope)


def architectures(probes_dir: Path) -> list[str]:
    return sorted(profile_data(probes_dir)["architectures"])


def _union(expressions: Iterable[str]) -> re.Pattern[str]:
    items = [item for item in expressions if item]
    return _whole("|".join(f"(?:{item})" for item in items)) if items else _NEVER


def load_profile(probes_dir: Path, arch: str, baseline: Iterable[str] = ()) -> Profile:
    """Build the profile of a run from the target architecture and baseline paths.

    An architecture the profile does not describe is an error: guessing its
    hardware would silently turn rows into "not applicable".
    """
    data = profile_data(probes_dir)
    known = data["architectures"]
    if arch not in known:
        raise SystemExit(
            f"unknown target architecture {arch!r}; probes/profiles.yaml describes: "
            + ", ".join(sorted(known))
        )
    target = known[arch]
    families = data["families"]
    own = [families[name] for name in target["families"]]
    others = [entry for name, entry in families.items() if name not in target["families"]]
    tiers = data["tiers"]
    hw = tuple(target["hw"])
    return Profile(
        arch=arch,
        hw_class=target["class"],
        hw=hw,
        ignore=tuple(re.compile(item) for item in data["ignore"]),
        scopes={name: tuple(globs) for name, globs in data["scopes"].items()},
        baseline=tuple(sorted({item.strip("/") for item in baseline if item.strip("/")})),
        arch_parent=_whole(tiers["arch_parent"]),
        neutral=_whole(tiers["neutral"]),
        platform=_whole(tiers["platform"]),
        periphery=_whole(tiers["periphery"]),
        own_strong=_union(entry.get("strong") for entry in own),
        own_any=_union(part for entry in own for part in (entry.get("strong"), entry.get("weak"))),
        other_strong=_union(entry.get("strong") for entry in others),
        other_any=_union(
            part for entry in others for part in (entry.get("strong"), entry.get("weak"))
        ),
        missing_capability_dirs=frozenset(
            name for name in tiers.get("capability_dirs") or [] if name not in hw
        ),
        vendored=re.compile(f"(?:^|/)(?:{data['vendored']})/"),
        beside_kernel=_whole(tiers["beside_kernel"]),
    )


def profile_source(probes_dir: Path, arch: str, baseline: Iterable[str] = ()) -> dict:
    """The raw profile data a run's packets depend on."""
    data = profile_data(probes_dir)
    return {"profile": data, "arch": arch, "baseline": sorted(baseline)}


def architecture_classes(probes_dir: Path) -> dict[str, str]:
    """Map every described architecture to its peer class."""
    return {
        name: entry["class"] for name, entry in profile_data(probes_dir)["architectures"].items()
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


def load_probes(probes_dir: Path) -> dict[str, dict]:
    """Load the probe catalogue. There is one, and it is the same for every tree."""
    return load_catalogue(probes_dir / "generic.yaml", "generic")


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
            tier=profile.tier(path),
            count=max(len(lines), 1),
            lines=lines[:MAX_LINES_PER_FILE],
        )
        for path, lines in sorted(found.items())
    ]
    kept = sorted(hits, key=lambda hit: (TIERS.index(hit.tier), -hit.count, hit.path))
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
    tier: str
    probes: tuple[str, ...]

    @property
    def in_target(self) -> bool:
        return self.tier in IN_TARGET_TIERS


def rank_files(
    results: list[ProbeResult], roles: tuple[str, ...] = ("presence", "enable")
) -> list[RankedFile]:
    """Order the files a mechanism's probes hit, most indicative first.

    A file scores, per probe, the probe's specificity weight times its capped
    hit count, plus a bonus when the probe's pattern matches the path itself.
    Files outside the evaluated target sort after every file inside it, and a
    periphery file's gain from a probe that is not highly specific is divided
    by PERIPHERY_PENALTY. Third-party code compiled into the kernel is in
    target but sorts after all of the kernel's own code whatever it scores: it
    fills a packet only where the kernel itself shows little. All arithmetic
    is on integers and ties end on the path, so the order is fixed.
    """
    scores: dict[str, int] = {}
    seen: dict[str, list[str]] = {}
    target: dict[str, str] = {}
    for result in results:
        if result.probe.role not in roles:
            continue
        for hit in result.files:
            gain = result.probe.weight * min(hit.count, SCORE_HIT_CAP)
            if result.probe.kind == "path":
                gain = result.probe.weight * PATH_MATCH_BONUS
            # A high-specificity hit is the mechanism by name wherever it
            # lives; anything weaker is discounted in drivers and tools, where
            # suggestive words are common and usually mean something else.
            if hit.tier in (PERIPHERY, VENDORED) and result.probe.spec != "high":
                gain //= PERIPHERY_PENALTY
            scores[hit.path] = scores.get(hit.path, 0) + gain
            seen.setdefault(hit.path, []).append(result.probe.key)
            target[hit.path] = hit.tier
    ranked = [
        RankedFile(path, score, target[path], tuple(seen[path])) for path, score in scores.items()
    ]
    return sorted(
        ranked,
        key=lambda item: (
            not item.in_target,
            TIERS.index(item.tier) if not item.in_target else item.tier == VENDORED,
            -item.score,
            item.path,
        ),
    )


def lint(probes_dir: Path) -> list[str]:
    """Check every pattern of every probe file compiles in its engine."""
    problems = []
    files = [probes_dir / "generic.yaml"]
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
