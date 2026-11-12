"""Kernel facts: things decided once per tree that several mechanisms depend on.

Two kinds. A *tree fact* is computed (which language the kernel is written in).
A *surface fact* says whether an attack surface exists at all; it has probes of
its own and is settled by rule when nothing hits, by the arbiters otherwise.
See ``probes/facts.yaml``.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import yaml

from . import probes

FACT_PREFIX = "F-"
# Extensions that count as kernel code when measuring the language share, and
# the ones that are a memory-safe language.
CODE_EXTENSIONS = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".s", ".S", ".rs", ".zig")
SAFE_EXTENSIONS = (".rs",)
# The kernel counts as written in a memory-safe language when at least this
# share of its core code (by bytes) is. Assembly and a thin C shim stay below
# the remainder in every Rust kernel looked at; a C kernel with some Rust
# drivers stays far below the threshold.
MEMORY_SAFE_SHARE = 0.90
YES, NO = "yes", "no"


def fact_id(name: str) -> str:
    return FACT_PREFIX + name


def load(probes_dir: Path) -> dict[str, dict]:
    """Load the fact catalogue; probes are parsed like mechanism probes."""
    data = yaml.safe_load((probes_dir / "facts.yaml").read_text(encoding="utf-8")) or {}
    out: dict[str, dict] = {}
    for name, entry in data.items():
        entry = dict(entry)
        parsed = []
        for raw in entry.pop("probes", None) or []:
            parsed.append(probes._parse(fact_id(name), {**raw, "role": "surface"}, "facts"))
        out[name] = {**entry, "probes": parsed}
    return out


def by_mechanism(catalogue: dict[str, dict]) -> dict[str, str]:
    """Map each mechanism to the surface fact it depends on (at most one)."""
    out: dict[str, str] = {}
    for name, entry in catalogue.items():
        for mechanism in entry.get("mechanisms") or []:
            if mechanism in out:
                raise ValueError(f"{mechanism} depends on two facts: {out[mechanism]}, {name}")
            out[mechanism] = name
    return out


def language_share(repo: Path, files: Sequence[str], profile: probes.Profile) -> dict:
    """Share of the kernel's core code, by bytes, in a memory-safe language."""
    total = safe = 0
    for path in files:
        if not path.endswith(CODE_EXTENSIONS):
            continue
        if profile.ignored(path) or profile.tier(path) != probes.CORE:
            continue
        try:
            size = (repo / path).stat().st_size
        except OSError:
            continue
        total += size
        if path.endswith(SAFE_EXTENSIONS):
            safe += size
    # Parts per ten thousand, as an integer: the packet must not depend on how
    # a float prints.
    share = (10_000 * safe) // total if total else 0
    return {
        "code_bytes": total,
        "memory_safe_bytes": safe,
        "share_bp": share,
        "value": share >= int(MEMORY_SAFE_SHARE * 10_000),
    }


def tree_facts(repo: Path, files: Sequence[str], profile: probes.Profile) -> dict:
    return {"memory-safe-language": language_share(repo, files, profile)}


def derived_answer(expression: str, tree: dict) -> str:
    """Evaluate a ``derived`` expression: ``<fact>`` or ``not <fact>``."""
    negate = expression.startswith("not ")
    name = expression.removeprefix("not ").strip()
    value = bool(tree[name]["value"])
    return YES if value != negate else NO
