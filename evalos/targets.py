"""Evaluation targets of the benchmark kernels (``bench/targets.yaml``).

The pipeline itself never reads this: a run is described on the command line.
The file exists so that the skill's own measurements use one fixed target per
kernel.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from .workspace import SKILL_ROOT

DEFAULT_PATH = SKILL_ROOT / "bench" / "targets.yaml"


def load(path: Path | None = None) -> dict[str, dict]:
    data = yaml.safe_load((path or DEFAULT_PATH).read_text(encoding="utf-8")) or {}
    return {
        name: {
            "arch": entry["arch"],
            "baseline": list(entry.get("baseline") or []),
            "baseline_config": list(entry.get("baseline_config") or []),
            "review_date": entry.get("review_date"),
            "role": entry.get("role", "dev"),
        }
        for name, entry in data.items()
    }


def require(targets: dict[str, dict], name: str) -> dict:
    if name not in targets:
        raise SystemExit(f"{name!r} has no entry in the targets file; pass --arch explicitly")
    return targets[name]
