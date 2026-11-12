"""Maturity (T) from repository history, without judgement.

``T = min(T_age, T_maintained)``. Both halves reduce to questions Git answers
exactly once the inputs are fixed: when did the code first appear, and how many
substantive commits touched it in the 18 months before the review date. Scoring
them by hand is where reference evaluations drifted most, so everything here is
a pure function of (repository, ref, paths, review date, window anchor).

What stays a judgement — and is therefore *not* decided here — is which files
are the mechanism's own, and the rubric's "still experimental" override.
"""

from __future__ import annotations

import datetime as dt
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

MAINTENANCE_WINDOW_MONTHS = 18
# A commit touching more files than this is an import or a tree-wide sweep: it
# dates nothing (left-censored history) and maintains nothing in particular.
BULK_COMMIT_FILES = 500

# Subjects of commits that keep a tree tidy without maintaining a mechanism.
JANITORIAL_RE = re.compile(
    r"""(?ix)
    \b(treewide|tree-wide|whitespace|white-space|typos?|spelling|spell\s+check
      |clang-format|reformat|re-format|indent(ation)?|coding\s+style|codingstyle|checkpatch
      |spdx|license\s+(header|identifier|tag)s?|copyright\s+(year|notice|header)s?
      |kernel-doc|doxygen|comment\s+(fix|typo|only)|fix\s+comments?
      |rename\s+files?|move\s+files?|trailing\s+(space|whitespace)s?
      |knf|regen(erate)?|sync\s+with|merge\s+branch|bump\s+(version|copyright)
      |include\s+(order|cleanup)|sort\s+includes?|remove\s+unused\s+includes?)\b
    """
)

# How the 18-month window is anchored. The reference audit never recorded which
# it used, so all three are implemented and compared against it.
WINDOW_ANCHORS = ("ref-until-review", "upstream-until-review", "ref-until-ref")


def run_git(repo: Path, *args: str) -> str:
    """Run git in ``repo`` and return stdout; never fetch missing objects.

    A partial clone would otherwise download blobs one at a time whenever a
    command needs file contents, which turns a history walk into hours of
    network traffic and makes the result depend on the remote. With lazy
    fetching off such a command fails instead, and the caller degrades.
    """
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1"},
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed in {repo}: {result.stderr.strip()}")
    return result.stdout


def is_partial_clone(repo: Path) -> bool:
    """Whether ``repo`` was cloned with a blob filter (history without contents)."""
    try:
        return bool(run_git(repo, "config", "--get", "remote.origin.partialclonefilter").strip())
    except RuntimeError:
        return False


def parse_date(value: str) -> dt.date:
    """Parse ``YYYY-MM-DD``, ``YYYY-MM`` or ``YYYY`` (partial dates round down)."""
    parts = [int(part) for part in value.strip()[:10].split("-")]
    while len(parts) < 3:
        parts.append(1)
    return dt.date(*parts)


def months_before(day: dt.date, months: int) -> dt.date:
    index = day.year * 12 + (day.month - 1) - months
    year, month = divmod(index, 12)
    month += 1
    for candidate in (day.day, 30, 29, 28):
        try:
            return dt.date(year, month, candidate)
        except ValueError:
            continue
    raise AssertionError("unreachable")


def bucket_age(introduced: dt.date, review_date: dt.date) -> int:
    """T_age: 1 under a year, 2 under five years, 3 otherwise."""
    if introduced > months_before(review_date, 12):
        return 1
    if introduced > months_before(review_date, 60):
        return 2
    return 3


def bucket_maintained(commits: int) -> int:
    """T_maintained: 1 dormant, 2 sporadic (up to ten commits), 3 active."""
    if commits <= 0:
        return 1
    return 2 if commits <= 10 else 3


@dataclass(frozen=True)
class Introduction:
    """Earliest commit found for a path, and whether history starts later than it."""

    path: str
    commit: str | None
    author_date: dt.date | None
    files_changed: int | None
    left_censored: bool
    subject: str = ""

    def bucket(self, review_date: dt.date) -> int | None:
        return None if self.author_date is None else bucket_age(self.author_date, review_date)


def _files_changed(repo: Path, commit: str) -> int:
    """Number of paths a commit touches (tree diff only, no file contents)."""
    out = run_git(repo, "show", "--no-renames", "--format=", "--name-only", commit)
    return sum(1 for line in out.splitlines() if line.strip())


MAX_RENAME_HOPS = 10
SUBJECT_CHARS = 120


def _rename_source(repo: Path, commit: str, path: str) -> str | None:
    """Return the path ``commit`` renamed to ``path`` from, if it did."""
    # Similarity detection reads file contents; a partial clone has none, so
    # only exact (content-identical) renames can be recognised there.
    threshold = "-M100%" if is_partial_clone(repo) else "-M"
    try:
        out = run_git(
            repo, "show", "--format=", "--name-status", threshold, "--diff-filter=R", commit
        )
    except RuntimeError:
        return None
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[0].startswith("R") and parts[2] == path:
            return parts[1]
    return None


def introduction(repo: Path, ref: str, path: str) -> Introduction:
    """Find the earliest commit reachable from ``ref`` that introduced ``path``.

    A file is traced back across renames one hop at a time: find the commit that
    added the path, and if that commit renamed it from somewhere else, continue
    from the old path at its parent. Each hop is a path-limited log (fast with a
    commit-graph) plus one commit diff, so the cost does not grow with the size
    of the history the way ``git log --follow`` does.

    The result is *left-censored* when the earliest commit is a root commit or a
    bulk import: the code then predates what this repository can show, so the
    true age is at least the one found.
    """
    try:
        kind = run_git(repo, "cat-file", "-t", f"{ref}:{path.rstrip('/')}").strip()
    except RuntimeError:
        return Introduction(path, None, None, None, False)  # not in the tree at ref
    is_dir = kind == "tree"

    found: tuple[str, str, str, int, str] | None = None
    rev, current = ref, path.rstrip("/")
    for _hop in range(MAX_RENAME_HOPS + 1):
        args = ["log", "--format=%H%x09%aI%x09%P%x09%s"]
        if not is_dir:
            args.append("--diff-filter=A")
        try:
            out = run_git(repo, *args, rev, "--", current)
        except RuntimeError:
            break
        lines = [line for line in out.splitlines() if line.strip()]
        if not lines:
            break
        commit, author_iso, parents, subject = [*lines[-1].split("\t", 3), "", ""][:4]
        changed = _files_changed(repo, commit)
        found = (commit, author_iso, parents, changed, subject)
        if is_dir or not parents.strip() or changed > BULK_COMMIT_FILES:
            break
        source = _rename_source(repo, commit, current)
        if source is None:
            break
        rev, current = f"{commit}^", source

    if found is None:
        return Introduction(path, None, None, None, False)
    commit, author_iso, parents, changed, subject = found
    censored = not parents.strip() or changed > BULK_COMMIT_FILES
    return Introduction(
        path, commit, parse_date(author_iso), changed, censored, subject.strip()[:SUBJECT_CHARS]
    )


def combine_age(introductions: list[Introduction], review_date: dt.date) -> dict:
    """Bound T_age from the introductions of a mechanism's files.

    The mechanism is at least as old as its oldest dedicated file can show and,
    read conservatively, as young as its newest one. When both ends land in the
    same bucket the value is settled; otherwise the interval goes to adjudication.
    """
    dated = [item for item in introductions if item.author_date is not None]
    if not dated:
        return {"interval": None, "value": None, "left_censored": False}
    oldest = min(dated, key=lambda item: item.author_date)  # type: ignore[arg-type, return-value]
    newest = max(dated, key=lambda item: item.author_date)  # type: ignore[arg-type, return-value]
    high = oldest.bucket(review_date)
    low = newest.bucket(review_date)
    assert high is not None and low is not None
    if oldest.left_censored and high < 3:
        high = 3  # true introduction may be arbitrarily older
    return {
        "interval": [low, high],
        "value": high if low == high else None,
        "oldest": {"path": oldest.path, "commit": oldest.commit, "date": str(oldest.author_date)},
        "newest": {"path": newest.path, "commit": newest.commit, "date": str(newest.author_date)},
        "left_censored": oldest.left_censored,
    }


@dataclass(frozen=True)
class Window:
    anchor: str
    rev: str
    since: dt.date
    until: dt.date


def ref_date(repo: Path, ref: str) -> dt.date:
    return parse_date(run_git(repo, "show", "-s", "--format=%cI", f"{ref}^{{commit}}"))


def upstream_rev(repo: Path, as_of: dt.date | None = None) -> str | None:
    """The remote default branch, optionally as it stood at the end of ``as_of``.

    Resolving the branch *as of a date* (along its first-parent line) pins the
    answer to a commit that does not move when the clone is refreshed later, so
    a maintenance count over it is reproducible from the review date alone.
    """
    try:
        head = run_git(repo, "rev-parse", "--verify", "--quiet", "origin/HEAD").strip()
    except RuntimeError:
        return None
    if not head or as_of is None:
        return head or None
    out = run_git(
        repo, "rev-list", "-1", "--first-parent", f"--until={as_of.isoformat()}T23:59:59", head
    ).strip()
    return out or None


def window(repo: Path, ref: str, review_date: dt.date, anchor: str) -> Window | None:
    """Resolve one of WINDOW_ANCHORS to a revision and a date range."""
    since = months_before(review_date, MAINTENANCE_WINDOW_MONTHS)
    if anchor == "ref-until-review":
        return Window(anchor, ref, since, review_date)
    if anchor == "ref-until-ref":
        until = ref_date(repo, ref)
        return Window(anchor, ref, months_before(until, MAINTENANCE_WINDOW_MONTHS), until)
    if anchor == "upstream-until-review":
        rev = upstream_rev(repo, review_date)
        return None if rev is None else Window(anchor, rev, since, review_date)
    raise ValueError(f"unknown window anchor {anchor!r}")


def maintenance(
    repo: Path,
    span: Window,
    paths: list[str],
    pattern: str | None = None,
) -> dict:
    """Count substantive commits touching ``paths`` inside ``span``.

    Merges, bulk commits and janitorial subjects are excluded and reported
    separately. With ``pattern`` only commits whose diff adds or removes a line
    matching it count — the way to measure a mechanism that shares its file.
    """
    if not paths:
        return {"commits": 0, "excluded": {}, "hashes": []}
    args = [
        "log",
        "--no-merges",
        "--since-as-filter",
        f"{span.since.isoformat()}T00:00:00",
        "--until",
        f"{span.until.isoformat()}T23:59:59",
        "--format=%x01%H%x09%s",
        "--no-renames",
        "--full-diff",
        "--name-only",
    ]
    if pattern:
        args += ["-G", pattern]  # needs file contents: fails on a partial clone
    out = run_git(repo, *args, span.rev, "--", *[path.rstrip("/") for path in paths])
    kept: list[str] = []
    excluded = {"janitorial": 0, "bulk": 0}
    for record in out.split("\x01")[1:]:
        head, _, rest = record.partition("\n")
        commit, _, subject = head.partition("\t")
        files = sum(1 for line in rest.splitlines() if line.strip())
        if files > BULK_COMMIT_FILES:
            excluded["bulk"] += 1
        elif JANITORIAL_RE.search(subject):
            excluded["janitorial"] += 1
        else:
            kept.append(commit)
    return {
        "commits": len(kept),
        "excluded": {key: value for key, value in excluded.items() if value},
        "hashes": sorted(kept),
    }


def tree_history(repo: Path, ref: str, review_date: dt.date, anchor: str) -> dict:
    """Age and activity of the tree as a whole.

    Used for mechanisms that have no file of their own. A shallow clone cannot
    show when the tree began, so its age is taken as the oldest bucket.
    """
    roots = run_git(repo, "rev-list", "--max-parents=0", ref).split()
    dates = [
        parse_date(run_git(repo, "show", "-s", "--format=%aI", root).strip()) for root in roots
    ]
    shallow = run_git(repo, "rev-parse", "--is-shallow-repository").strip() == "true"
    oldest = min(dates) if dates else None
    age = 3 if shallow or oldest is None else bucket_age(oldest, review_date)
    span = window(repo, ref, review_date, anchor)
    commits = 0
    if span is not None:
        commits = int(
            run_git(
                repo,
                "rev-list",
                "--count",
                "--no-merges",
                "--since-as-filter",
                f"{span.since.isoformat()}T00:00:00",
                "--until",
                f"{span.until.isoformat()}T23:59:59",
                span.rev,
            ).strip()
            or 0
        )
    return {
        "first_commit": None if oldest is None else str(oldest),
        "shallow": shallow,
        "window_commits": commits,
        "T_age": age,
        "T_maintained": bucket_maintained(commits),
    }
