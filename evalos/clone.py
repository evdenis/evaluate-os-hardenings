"""Reproducible clone commands for an OS and its companion repositories.

Everything comes from the catalogue's ``operating_systems`` registry: the
canonical clone lands at ``<source_root>/<os>/``, every cloneable companion at
its explicit ``source_dir``, and each checkout is detached at the immutable
``evaluated_ref`` and verified.
"""

from __future__ import annotations

import shlex
from pathlib import Path


def clone_one(
    repo_url: str,
    target: Path,
    ref: str,
    clone_args: str = "",
    sparse_paths: list[str] | None = None,
) -> list[str]:
    """Return the shell lines that clone one repository at an exact ref."""
    args = f" {clone_args.strip()}" if clone_args.strip() else ""
    quoted = shlex.quote(str(target))
    lines = [f"git clone{args} {shlex.quote(repo_url)} {quoted}"]
    if sparse_paths:
        paths = " ".join(shlex.quote(path) for path in sparse_paths)
        lines.append(f"git -C {quoted} sparse-checkout set {paths}")
    lines.append(f"git -C {quoted} checkout --detach {shlex.quote(ref)}")
    lines.append(f'test "$(git -C {quoted} rev-parse HEAD)" = {shlex.quote(ref)}')
    return lines


def prepare_history(target: Path) -> str:
    """Shell line that makes path-limited history walks over a clone fast.

    The commit-graph with changed-path filters lets ``git log -- <path>`` skip
    commits that cannot touch the path; without it every history query walks
    and diffs the whole history. It is derived data: it changes no answer.
    """
    quoted = shlex.quote(str(target))
    return f"git -C {quoted} commit-graph write --reachable --changed-paths"


def clone_commands(
    taxonomy: dict, os_id: str, source_root: Path, *, prepare: bool = False
) -> list[str]:
    """Return a POSIX shell script, line by line, that clones ``os_id``.

    With ``prepare`` each clone also gets the commit-graph the history stage
    relies on for speed.
    """
    os_data = taxonomy["operating_systems"][os_id]
    lines = ["set -eu"]
    targets = [source_root / os_id]
    lines += clone_one(
        os_data["repo_url"],
        source_root / os_id,
        os_data["evaluated_ref"],
        os_data.get("clone_args") or "",
        os_data.get("sparse_paths") or None,
    )
    for comp in (os_data.get("companion_repos") or {}).values():
        if not comp.get("clone", True):
            continue
        lines += clone_one(
            comp["repo_url"],
            source_root / comp["source_dir"],
            comp["evaluated_ref"],
        )
        targets.append(source_root / comp["source_dir"])
    if prepare:
        lines += [prepare_history(target) for target in targets]
    return lines
