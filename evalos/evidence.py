"""Validate source evidence and public URLs of OS evaluations.

Offline checks are deterministic. With ``strict``, every source repository and
immutable ref must be available under the source root and every source
path/range must exist at that ref. Live probing distinguishes permanent failures
from access/rate-limit indeterminacy and never treats liveness as proof that a
page supports the associated claim.
"""

from __future__ import annotations

import concurrent.futures
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import yaml

URL_RE = re.compile(r"https?://[^\s<>'\"]+")
FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
LINE_RANGE_RE = re.compile(r":(\d+)(?:-(\d+))?$")
USER_AGENT = "os-hardening-evidence-audit/1.0 (+https://github.com/evdenis/os-hardening-evaluation)"


@dataclass(frozen=True)
class Repository:
    repo_id: str
    source_dir: str
    evaluated_ref: str | None
    clone: bool
    web_kind: str
    web_base: str


@dataclass(frozen=True)
class SourceReference:
    repo_id: str
    path: str
    start_line: int | None
    end_line: int | None


@dataclass(frozen=True)
class LiveResult:
    url: str
    classification: str
    detail: str


def repositories_for(os_id: str, taxonomy: dict) -> dict[str, Repository]:
    os_data = taxonomy["operating_systems"][os_id]
    repos = {
        os_id: Repository(
            repo_id=os_id,
            source_dir=os_id,
            evaluated_ref=os_data["evaluated_ref"],
            clone=True,
            web_kind=os_data["web"]["kind"],
            web_base=os_data["web"]["base_url"].rstrip("/"),
        )
    }
    for repo_id, data in (os_data.get("companion_repos") or {}).items():
        repos[repo_id] = Repository(
            repo_id=repo_id,
            source_dir=data["source_dir"],
            evaluated_ref=data.get("evaluated_ref"),
            clone=data.get("clone", True),
            web_kind=data["web"]["kind"],
            web_base=data["web"]["base_url"].rstrip("/"),
        )
    return repos


def parse_source_reference(
    os_id: str,
    raw: str,
    repos: dict[str, Repository],
) -> SourceReference | None:
    # Annotation prose can itself contain calls or expressions with nested
    # parentheses. The evidence convention separates it from the path with
    # `` (``; use that boundary and accept a trailing slash for tree links.
    path = raw.strip().split(" (", 1)[0].rstrip("/")
    repo = repos[os_id]
    if path.startswith("sources/"):
        matches = [
            candidate
            for candidate in repos.values()
            if path.startswith(f"sources/{candidate.source_dir}/")
        ]
        if len(matches) != 1:
            return None
        repo = matches[0]
        path = path.removeprefix(f"sources/{repo.source_dir}/")

    start_line = end_line = None
    match = LINE_RANGE_RE.search(path)
    if match:
        path = path[: match.start()]
        start_line = int(match.group(1))
        end_line = int(match.group(2) or match.group(1))
        if start_line < 1 or end_line < start_line:
            return None

    parts = path.split("/")
    if (
        not path
        or path.startswith("/")
        or " " in path
        or ":" in path
        or any(char in path for char in "*?[]")
        or any(part in {"", ".", ".."} for part in parts)
    ):
        return None
    return SourceReference(repo.repo_id, path, start_line, end_line)


def encode_path(path: str) -> str:
    return "/".join(urllib.parse.quote(part, safe="") for part in path.split("/"))


def line_fragment(kind: str, start: int | None, end: int | None) -> str:
    if start is None:
        return ""
    if kind == "github":
        return f"#L{start}-L{end}" if end != start else f"#L{start}"
    if kind == "gitlab":
        return f"#L{start}-{end}" if end != start else f"#L{start}"
    if kind == "gitiles":
        return f"#{start}"
    return f"#n{start}"


def source_url(repo: Repository, source: SourceReference, ref: str) -> str:
    path = encode_path(source.path)
    fragment = line_fragment(repo.web_kind, source.start_line, source.end_line)
    if repo.web_kind == "github":
        return f"{repo.web_base}/blob/{ref}/{path}{fragment}"
    if repo.web_kind == "gitlab":
        return f"{repo.web_base}/-/blob/{ref}/{path}{fragment}"
    if repo.web_kind == "gitiles":
        return f"{repo.web_base}/+/{ref}/{path}{fragment}"
    return f"{repo.web_base}/tree/{path}?id={urllib.parse.quote(ref, safe='')}{fragment}"


def commit_url(repo: Repository, commit_hash: str) -> str:
    if repo.web_kind == "github":
        return f"{repo.web_base}/commit/{commit_hash}"
    if repo.web_kind == "gitlab":
        return f"{repo.web_base}/-/commit/{commit_hash}"
    if repo.web_kind == "gitiles":
        return f"{repo.web_base}/+/{commit_hash}"
    return f"{repo.web_base}/commit/?id={commit_hash}"


def valid_http_url(url: str) -> bool:
    parsed = urllib.parse.urlsplit(url)
    return (
        parsed.scheme in {"http", "https"}
        and bool(parsed.netloc)
        and not any(char.isspace() for char in url)
    )


def is_git_repo(path: Path) -> bool:
    return (path / ".git").exists() or (path / "HEAD").exists()


def run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=False,
    )


def iter_rows(evaluation: dict):
    for mechanism_id, mechanism in (evaluation.get("mechanisms") or {}).items():
        yield mechanism_id, "base", mechanism
        overlay = mechanism.get("arm64")
        if isinstance(overlay, dict):
            yield mechanism_id, "arm64", overlay


def extract_urls(value: str) -> set[str]:
    return {match.rstrip(".,;)") for match in URL_RE.findall(value)}


def check_evaluations(
    os_ids: list[str],
    taxonomy: dict,
    source_root: Path,
    strict: bool,
    *,
    eval_dir: Path,
) -> tuple[list[str], set[str], int]:
    """Validate source evidence of ``eval_dir/evaluation-{os}.yaml`` for each OS.

    Returns ``(errors, generated and direct URLs, number of source references)``.
    With ``strict``, every source repository must be present under
    ``source_root`` and every cited path and line range must exist at the
    repository's ``evaluated_ref``.
    """
    errors: list[str] = []
    urls: set[str] = set()
    source_count = 0
    path_cache: dict[tuple[Path, str, str], bool] = {}
    blob_cache: dict[tuple[Path, str, str], bytes | None] = {}

    for os_id in os_ids:
        evaluation = yaml.safe_load(
            (eval_dir / f"evaluation-{os_id}.yaml").read_text(encoding="utf-8")
        )
        repos = repositories_for(os_id, taxonomy)
        checked_refs: set[str] = set()

        for mechanism_id, location, row in iter_rows(evaluation):
            where = f"{os_id}:{mechanism_id}.{location}"
            for discussion in row.get("discussions") or []:
                if not valid_http_url(discussion):
                    errors.append(
                        f"{where}: discussion must be one pure HTTP(S) URL: {discussion!r}"
                    )
                else:
                    urls.add(discussion)
            for field in ("references", "bypass_references"):
                for value in row.get(field) or []:
                    urls.update(extract_urls(str(value)))

            for commit in row.get("commits") or []:
                repo_id = commit.get("repo") or os_id
                repo = repos.get(repo_id)
                commit_hash = str(commit.get("hash") or "")
                if repo is None:
                    errors.append(f"{where}: commit names unknown repo {repo_id!r}")
                elif FULL_SHA_RE.fullmatch(commit_hash):
                    urls.add(commit_url(repo, commit_hash))

            implementation = row.get("implementation") or {}
            for raw in implementation.get("source_files") or []:
                source_count += 1
                parsed = parse_source_reference(os_id, str(raw), repos)
                if parsed is None:
                    errors.append(f"{where}: unparseable source_file {raw!r}")
                    continue
                repo = repos[parsed.repo_id]
                if not repo.evaluated_ref:
                    errors.append(f"{where}: source repo {repo.repo_id} has no evaluated_ref")
                    continue
                urls.add(source_url(repo, parsed, repo.evaluated_ref))
                repo_path = source_root / repo.source_dir
                if not is_git_repo(repo_path):
                    if strict:
                        errors.append(f"{where}: missing source repo {repo_path}")
                    continue
                ref_key = f"{repo.repo_id}:{repo.evaluated_ref}"
                if ref_key not in checked_refs:
                    resolved = run_git(repo_path, "rev-parse", f"{repo.evaluated_ref}^{{commit}}")
                    if resolved.returncode != 0:
                        if strict:
                            errors.append(
                                f"{where}: evaluated_ref {repo.evaluated_ref} "
                                f"unavailable in {repo_path}"
                            )
                        continue
                    checked_refs.add(ref_key)
                path_key = (repo_path, repo.evaluated_ref, parsed.path)
                blob_data: bytes | None = None
                if parsed.end_line is None:
                    exists = path_cache.get(path_key)
                    if exists is None:
                        tree_entry = run_git(
                            repo_path,
                            "ls-tree",
                            "-z",
                            repo.evaluated_ref,
                            "--",
                            parsed.path,
                        )
                        exists = tree_entry.returncode == 0 and bool(tree_entry.stdout)
                        path_cache[path_key] = exists
                else:
                    if path_key not in blob_cache:
                        blob = run_git(
                            repo_path,
                            "show",
                            f"{repo.evaluated_ref}:{parsed.path}",
                        )
                        blob_cache[path_key] = blob.stdout if blob.returncode == 0 else None
                    blob_data = blob_cache[path_key]
                    exists = blob_data is not None
                if not exists:
                    errors.append(
                        f"{where}: {repo.repo_id}:{parsed.path} absent at {repo.evaluated_ref}"
                    )
                    continue
                if parsed.end_line is not None:
                    assert blob_data is not None
                    line_count = blob_data.count(b"\n") + (0 if blob_data.endswith(b"\n") else 1)
                    if parsed.end_line > line_count:
                        errors.append(
                            f"{where}: line {parsed.end_line} exceeds {repo.repo_id}:{parsed.path} "
                            f"({line_count} lines)"
                        )

    malformed_generated = sorted(url for url in urls if not valid_http_url(url))
    errors.extend(f"generated malformed URL: {url}" for url in malformed_generated)
    return errors, urls, source_count


def request_once(url: str, method: str, timeout: float) -> tuple[int, str]:
    request = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status, response.geturl()


def probe_url(url: str, timeout: float, retries: int) -> LiveResult:
    last_detail = ""
    for attempt in range(retries + 1):
        for method in ("HEAD", "GET"):
            try:
                status, final_url = request_once(url, method, timeout)
                if 200 <= status < 400:
                    detail = str(status) if final_url == url else f"{status} -> {final_url}"
                    return LiveResult(url, "ok", detail)
                if status in {404, 410}:
                    return LiveResult(url, "failed", str(status))
                if status in {401, 403, 429} or status >= 500:
                    last_detail = str(status)
                    break
                last_detail = str(status)
            except urllib.error.HTTPError as error:
                if error.code in {404, 410}:
                    return LiveResult(url, "failed", str(error.code))
                if error.code in {401, 403, 405, 429} or error.code >= 500:
                    last_detail = str(error.code)
                    if error.code == 405 and method == "HEAD":
                        continue
                    break
                last_detail = str(error.code)
            except (urllib.error.URLError, TimeoutError, OSError) as error:
                last_detail = str(
                    error.reason if isinstance(error, urllib.error.URLError) else error
                )
                break
        if attempt < retries:
            time.sleep(0.25 * (attempt + 1))
    return LiveResult(url, "indeterminate", last_detail or "network error")


def check_live(urls: set[str], timeout: float, retries: int, workers: int) -> list[LiveResult]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(probe_url, url, timeout, retries) for url in sorted(urls)]
        return [future.result() for future in concurrent.futures.as_completed(futures)]
