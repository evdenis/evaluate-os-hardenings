"""Mine search terms from reference evaluations.

Reference rows name the option symbols, identifiers and files that implement a
mechanism on the systems already evaluated. Those names are turned into probes
in two ways:

* for the system itself — its own ``probes/os/<os>.yaml``, the strongest hints
  available, valid only when the run is *not* being compared with that
  reference;
* for another system — terms that several systems use for the same mechanism
  tend to recur in a system nobody has looked at yet. Mining from every system
  except one is the leave-one-out arm of the retrieval benchmark.

Mining is deterministic: same reference files, same probes.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping

from .goldset import GoldRow
from .probes import Probe

IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")
# Path components too generic to say anything about a mechanism.
STOP_STEMS = {
    "kernel", "include", "main", "init", "core", "common", "config", "kconfig", "makefile",
    "cmakelists", "build", "arch", "src", "lib", "sys", "generic", "files", "conf", "types",
    "process", "thread", "sched", "proc", "machdep", "locore", "param", "cpu", "pmap", "trap",
    "vectors", "entry", "head", "setup", "boot", "start", "mod", "cargo", "defs", "util", "utils",
    "string", "options", "syscall", "syscalls", "exception", "fault", "task", "tasks", "port",
    "readme", "index", "overview", "design", "security",
}  # fmt: skip
# A term that many mechanisms share separates none of them.
MAX_MECHANISMS_PER_TERM = 3
MAX_TERMS = 40


def _identifier_like(token: str) -> bool:
    """Keep tokens that look like symbols rather than English words."""
    if token.lower() in STOP_STEMS or token.isdigit():
        return False
    return (
        "_" in token.strip("_")
        or (token.isupper() and len(token) >= 4)
        or any(c.isdigit() for c in token)
        or (token != token.lower() and token != token.capitalize() and not token.isupper())
    )


def row_terms(row: GoldRow) -> tuple[set[str], set[str]]:
    """Return ``(identifiers, file stems)`` a reference row mentions."""
    identifiers: set[str] = set()
    for option in row.config_options:
        identifiers.update(t for t in IDENTIFIER_RE.findall(option) if _identifier_like(t))
    stems: set[str] = set()
    for gold in row.files:
        name = gold.path.rstrip("/").rsplit("/", 1)[-1]
        stem = name.split(".", 1)[0].lower()
        if len(stem) >= 4 and stem not in STOP_STEMS:
            stems.add(stem)
    return identifiers, stems


def mine(
    rows_by_os: Mapping[str, Mapping[str, GoldRow]], origin: str = "mined"
) -> dict[str, list[Probe]]:
    """Build mined probes per mechanism from the given systems' present rows."""
    identifier_support: dict[str, Counter[str]] = {}
    stem_support: dict[str, Counter[str]] = {}
    identifier_spread: Counter[str] = Counter()
    stem_spread: Counter[str] = Counter()
    for rows in rows_by_os.values():
        for mechanism, row in rows.items():
            if row.presence != "present":
                continue
            identifiers, stems = row_terms(row)
            identifier_support.setdefault(mechanism, Counter()).update(identifiers)
            stem_support.setdefault(mechanism, Counter()).update(stems)
    for support in identifier_support.values():
        identifier_spread.update(support.keys())
    for support in stem_support.values():
        stem_spread.update(support.keys())

    def select(support: Counter[str], spread: Counter[str]) -> list[str]:
        specific = [term for term in support if spread[term] <= MAX_MECHANISMS_PER_TERM]
        specific.sort(key=lambda term: (-support[term], term))
        return sorted(specific[:MAX_TERMS])

    out: dict[str, list[Probe]] = {}
    for mechanism in sorted(set(identifier_support) | set(stem_support)):
        probes = []
        identifiers = select(identifier_support.get(mechanism, Counter()), identifier_spread)
        if identifiers:
            pattern = r"\b(" + "|".join(re.escape(term) for term in identifiers) + r")\b"
            probes.append(
                Probe(mechanism, "terms", "regex", "presence", "medium", pattern, (), origin)
            )
        stems = select(stem_support.get(mechanism, Counter()), stem_spread)
        if stems:
            pattern = r"(?i)(^|/)(" + "|".join(re.escape(term) for term in stems) + r")[._/-]"
            probes.append(Probe(mechanism, "files", "path", "presence", "low", pattern, (), origin))
        if probes:
            out[mechanism] = probes
    return out


def own_probes(os_id: str, rows: Mapping[str, GoldRow]) -> dict[str, list[Probe]]:
    """Probes for a system from its own reference: mined terms plus the cited paths."""
    out = mine({os_id: rows}, origin=os_id)
    for mechanism, row in rows.items():
        paths = sorted({gold.path for gold in row.files if gold.repo_id == os_id})
        if row.presence != "present" or not paths:
            continue
        pattern = "^(" + "|".join(re.escape(path) for path in paths) + ")(/|$)"
        out.setdefault(mechanism, []).append(
            Probe(mechanism, "cited", "path", "presence", "high", pattern, (), os_id)
        )
    return out


def to_yaml_data(probes: Mapping[str, list[Probe]]) -> dict:
    """Serialise mined probes in the probe-file layout."""
    return {
        mechanism: {
            "probes": [
                {
                    "id": probe.id,
                    "kind": probe.kind,
                    "role": probe.role,
                    "spec": probe.spec,
                    "pattern": probe.pattern,
                    "origin": "mined",
                }
                for probe in items
            ]
        }
        for mechanism, items in sorted(probes.items())
    }
