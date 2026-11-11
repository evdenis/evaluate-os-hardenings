"""Reference evaluations as ground truth for retrieval and agreement metrics.

A reference row tells two things a benchmark needs: the cell values an evaluator
should arrive at, and the files a search should surface (``source_files``). Both
are normalised here so every consumer compares against the same thing.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import scoring_core
from .evidence import Repository, parse_source_reference, repositories_for

# Cell dimensions compared between two evaluations of the same system.
ORDINAL_DIMENSIONS = ("D", "S", "A", "T_age", "T_maintained", "T")


@dataclass(frozen=True)
class GoldFile:
    """One cited source location. ``is_dir`` marks a tree (prefix) citation."""

    repo_id: str
    path: str
    start_line: int | None
    end_line: int | None
    is_dir: bool

    def matches(self, repo_id: str, path: str) -> bool:
        if repo_id != self.repo_id:
            return False
        if self.is_dir:
            return path == self.path or path.startswith(self.path + "/")
        return path == self.path


@dataclass(frozen=True)
class GoldRow:
    mechanism_id: str
    presence: str  # "na" | "xref" | "absent" | "present" | "unfinished"
    cells: dict[str, int | None]
    files: tuple[GoldFile, ...]
    unparsed_files: tuple[str, ...]
    config_options: tuple[str, ...]
    commit_dates: tuple[str, ...]


def presence_class(row: dict) -> str:
    """Collapse status and P into the one categorical "is it there" cell."""
    status = row.get("status", "not_started")
    if status in {"na", "xref"}:
        return status
    if status != "scored":
        return "unfinished"
    return "present" if row.get("P") == 1 else "absent"


def cells_of(row: dict) -> dict[str, int | None]:
    """Return the ordinal cells of a row; rows that are not present score nothing."""
    if presence_class(row) != "present":
        return dict.fromkeys(ORDINAL_DIMENSIONS)
    cells: dict[str, int | None] = {}
    for dim in ORDINAL_DIMENSIONS:
        value = row.get(dim)
        cells[dim] = int(value) if value is not None else None
    t_age, t_maintained = cells["T_age"], cells["T_maintained"]
    if cells["T"] is None and t_age is not None and t_maintained is not None:
        cells["T"] = min(t_age, t_maintained)
    return cells


def gold_files(
    os_id: str, row: dict, repos: dict[str, Repository]
) -> tuple[tuple[GoldFile, ...], tuple[str, ...]]:
    files: list[GoldFile] = []
    unparsed: list[str] = []
    for raw in (row.get("implementation") or {}).get("source_files") or []:
        text = str(raw)
        parsed = parse_source_reference(os_id, text, repos)
        if parsed is None:
            unparsed.append(text)
            continue
        is_dir = text.strip().split(" (", 1)[0].endswith("/")
        files.append(
            GoldFile(parsed.repo_id, parsed.path, parsed.start_line, parsed.end_line, is_dir)
        )
    return tuple(dict.fromkeys(files)), tuple(unparsed)


def gold_row(os_id: str, mechanism_id: str, row: dict, repos: dict[str, Repository]) -> GoldRow:
    files, unparsed = gold_files(os_id, row, repos)
    implementation = row.get("implementation") or {}
    return GoldRow(
        mechanism_id=mechanism_id,
        presence=presence_class(row),
        cells=cells_of(row),
        files=files,
        unparsed_files=unparsed,
        config_options=tuple(str(item) for item in implementation.get("config_options") or []),
        commit_dates=tuple(str(c.get("date") or "") for c in row.get("commits") or []),
    )


def load_gold(eval_dir: Path, taxonomy: dict, os_id: str) -> dict[str, GoldRow]:
    """Load the reference rows of one system (base or derived column)."""
    evaluation = scoring_core.load_evaluation(eval_dir, os_id)
    base = scoring_core.derived_base(os_id) or os_id
    repos = repositories_for(base, taxonomy)
    return {
        mechanism_id: gold_row(base, mechanism_id, row, repos)
        for mechanism_id, row in evaluation.get("mechanisms", {}).items()
    }


def golden_os_ids(eval_dir: Path, taxonomy: dict) -> list[str]:
    """Systems that have both a reference file and a catalogue entry, in catalogue order."""
    return [
        os_id
        for os_id in taxonomy.get("operating_systems", {})
        if (eval_dir / f"evaluation-{os_id}.yaml").is_file()
    ]
