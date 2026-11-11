"""Where a pipeline run reads from and writes to.

Four directories, none of them implied by where this package is installed:

``catalog``
    The mechanism catalogue the run evaluates against: ``taxonomy.yaml``, the
    JSON schemas and the scoring rubric. Defaults to the snapshot shipped with
    the skill, so a run is reproducible from the skill commit alone.
``golden``
    Optional directory of reference ``evaluation-<os>.yaml`` files to compare
    against. Never written by anything except ``promote``.
``sources``
    Root of the kernel clones (``<sources>/<os>/``).
``runs``
    Root for everything a run produces: packets, decisions, candidate YAML.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CATALOG = SKILL_ROOT / "catalog"
PROBES_DIR = SKILL_ROOT / "probes"


@dataclass(frozen=True)
class Workspace:
    catalog: Path
    golden: Path | None
    sources: Path
    runs: Path

    @property
    def taxonomy_path(self) -> Path:
        return self.catalog / "taxonomy.yaml"

    def require_golden(self) -> Path:
        if self.golden is None:
            raise SystemExit(
                "No golden evaluation directory. Pass --golden DIR or set EVALOS_GOLDEN "
                "(the directory that holds the reference evaluation-<os>.yaml files)."
            )
        return self.golden


def _pick(explicit: Path | None, env: str, default: Path | None) -> Path | None:
    if explicit is not None:
        return explicit
    value = os.environ.get(env)
    if value:
        return Path(value).expanduser()
    return default


def resolve(
    catalog: Path | None = None,
    golden: Path | None = None,
    sources: Path | None = None,
    runs: Path | None = None,
    cwd: Path | None = None,
) -> Workspace:
    """Resolve each directory from its flag, its environment variable, or a default.

    The only default that looks at the current directory is ``golden``: inside a
    repository that keeps ``evaluation/evaluation-*.yaml`` it is found without a
    flag. Everything else is relative to the current directory by convention.
    """
    here = cwd or Path.cwd()
    default_golden = here / "evaluation"
    if not any(default_golden.glob("evaluation-*.yaml")):
        default_golden = None
    resolved_catalog = _pick(catalog, "EVALOS_CATALOG", DEFAULT_CATALOG)
    resolved_sources = _pick(sources, "EVALOS_SOURCES", here / "sources")
    resolved_runs = _pick(runs, "EVALOS_RUNS", here / "runs")
    assert resolved_catalog is not None and resolved_sources is not None
    assert resolved_runs is not None
    return Workspace(
        catalog=resolved_catalog,
        golden=_pick(golden, "EVALOS_GOLDEN", default_golden),
        sources=resolved_sources,
        runs=resolved_runs,
    )
