"""Validate commit evidence against its declared immutable repository.

YAML invariants (full SHAs, known repositories, one date and description per
hash) are always checked; Git lookups run only for repositories present under
the source root unless ``strict`` requires them.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

import yaml

FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


@dataclass(frozen=True)
class RepoSpec:
    repo_id: str
    source_dir: str
    evaluated_ref: str | None
    clone: bool


def repo_specs(os_id: str, taxonomy: dict) -> dict[str, RepoSpec]:
    os_data = taxonomy["operating_systems"][os_id]
    specs = {
        os_id: RepoSpec(
            repo_id=os_id,
            source_dir=os_id,
            evaluated_ref=os_data["evaluated_ref"],
            clone=True,
        )
    }
    for repo_id, data in (os_data.get("companion_repos") or {}).items():
        specs[repo_id] = RepoSpec(
            repo_id=repo_id,
            source_dir=data["source_dir"],
            evaluated_ref=data.get("evaluated_ref"),
            clone=data.get("clone", True),
        )
    return specs


def iter_commits(mechanisms: dict):
    """Yield ``(mechanism_id, location, entry)`` for base and ARM64 rows."""
    for mechanism_id, mechanism in mechanisms.items():
        if not isinstance(mechanism, dict):
            continue
        for entry in mechanism.get("commits") or []:
            yield mechanism_id, "base", entry
        overlay = mechanism.get("arm64")
        if isinstance(overlay, dict):
            for entry in overlay.get("commits") or []:
                yield mechanism_id, "arm64", entry


def run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def is_git_repo(path: Path) -> bool:
    return (path / ".git").exists() or (path / "HEAD").exists()


def check_os(
    os_id: str,
    taxonomy: dict,
    source_root: Path,
    strict: bool,
    *,
    eval_dir: Path,
) -> tuple[list[str], int]:
    """Validate the commit evidence of ``eval_dir/evaluation-{os_id}.yaml``.

    Returns ``(errors, number of commit references)``. Without ``strict`` a
    missing clone only skips the Git lookups; with it, every cited repository
    must be checked out at its exact ``evaluated_ref`` and every cited commit
    must be an ancestor of that ref.
    """
    path = eval_dir / f"evaluation-{os_id}.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    entries = list(iter_commits(data.get("mechanisms") or {}))
    specs = repo_specs(os_id, taxonomy)
    errors: list[str] = []

    # Same commit metadata must be stable within one repository and OS file.
    grouped: dict[tuple[str, str], list[tuple[str, str, str, str]]] = {}
    for mechanism_id, location, entry in entries:
        commit_hash = str(entry.get("hash") or "")
        repo_id = str(entry.get("repo") or os_id)
        where = f"{mechanism_id}.{location}"
        if not FULL_SHA_RE.fullmatch(commit_hash):
            errors.append(f"{os_id}: {where}: hash must be a full lowercase SHA-1: {commit_hash!r}")
        if repo_id not in specs:
            errors.append(
                f"{os_id}: {where}: unknown commit repo {repo_id!r}; "
                f"expected one of {sorted(specs)}"
            )
            continue
        if repo_id == os_id and "repo" in entry:
            errors.append(f"{os_id}: {where}: omit repo for the canonical repository")
        grouped.setdefault((repo_id, commit_hash), []).append(
            (where, str(entry.get("date") or ""), str(entry.get("description") or ""), location)
        )

    for (repo_id, commit_hash), refs in sorted(grouped.items()):
        descriptions = {description for _, _, description, _ in refs}
        dates = {date for _, date, _, _ in refs}
        locations = sorted({where for where, _, _, _ in refs})
        if len(descriptions) > 1:
            errors.append(
                f"{os_id}/{repo_id}: {commit_hash}: {len(descriptions)} "
                f"descriptions across {locations}"
            )
        if len(dates) > 1:
            errors.append(
                f"{os_id}/{repo_id}: {commit_hash}: inconsistent dates "
                f"{sorted(dates)} across {locations}"
            )

    used_repo_ids = {repo_id for repo_id, _ in grouped}
    for repo_id in sorted(used_repo_ids):
        spec = specs[repo_id]
        repo = source_root / spec.source_dir
        if not is_git_repo(repo):
            message = f"{os_id}/{repo_id}: source clone missing at {repo}"
            if strict:
                errors.append(message)
            else:
                print(f"  {message}; skipping Git checks")
            continue
        if strict:
            if not spec.clone:
                errors.append(f"{os_id}/{repo_id}: commit evidence targets non-cloned repository")
                continue
            if not spec.evaluated_ref:
                errors.append(f"{os_id}/{repo_id}: no evaluated_ref in taxonomy")
                continue
            resolved_ref = run_git(repo, "rev-parse", f"{spec.evaluated_ref}^{{commit}}")
            if resolved_ref.returncode != 0:
                errors.append(
                    f"{os_id}/{repo_id}: evaluated_ref {spec.evaluated_ref} "
                    f"is unavailable in {repo}"
                )
                continue
            if resolved_ref.stdout.strip() != spec.evaluated_ref:
                errors.append(
                    f"{os_id}/{repo_id}: evaluated_ref resolves to {resolved_ref.stdout.strip()}, "
                    f"expected {spec.evaluated_ref}"
                )
            head = run_git(repo, "rev-parse", "HEAD")
            if head.returncode != 0 or head.stdout.strip() != spec.evaluated_ref:
                actual_head = head.stdout.strip() or "unknown"
                errors.append(
                    f"{os_id}/{repo_id}: audit checkout HEAD is {actual_head}, "
                    f"expected exact evaluated_ref {spec.evaluated_ref}"
                )

        for (entry_repo_id, commit_hash), refs in sorted(grouped.items()):
            if entry_repo_id != repo_id or not FULL_SHA_RE.fullmatch(commit_hash):
                continue
            shown = run_git(repo, "show", "-s", "--format=%H|%as|%cs", f"{commit_hash}^{{commit}}")
            if shown.returncode != 0 or not shown.stdout.strip():
                errors.append(
                    f"{os_id}/{repo_id}: {commit_hash}: does not resolve (cited by "
                    f"{sorted({where for where, _, _, _ in refs})})"
                )
                continue
            full_hash, author_date, committer_date = shown.stdout.strip().split("|", 2)
            if full_hash != commit_hash:
                errors.append(
                    f"{os_id}/{repo_id}: {commit_hash}: resolves ambiguously/as {full_hash}"
                )
            recorded = refs[0][1]
            if not (author_date.startswith(recorded) or committer_date.startswith(recorded)):
                errors.append(
                    f"{os_id}/{repo_id}: {commit_hash}: date {recorded!r} matches neither "
                    f"author {author_date} nor committer {committer_date}"
                )
            if strict and spec.evaluated_ref:
                ancestor = run_git(
                    repo,
                    "merge-base",
                    "--is-ancestor",
                    commit_hash,
                    spec.evaluated_ref,
                )
                if ancestor.returncode != 0:
                    errors.append(
                        f"{os_id}/{repo_id}: {commit_hash}: not an ancestor of evaluated_ref "
                        f"{spec.evaluated_ref}; move non-implementation history to "
                        "discussions/references"
                    )

    return errors, len(entries)
