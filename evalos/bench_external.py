"""Index-based retrieval arms for the benchmark.

Each backend answers the same question as the probe catalogue — "which files
implement this mechanism?" — but from a query string instead of curated
patterns. The query is the mechanism's catalogue name: these arms need no
per-mechanism authoring, which is their whole appeal, so they are measured
without any.

A backend reports how long its index took to build, how large it is, how long
queries take and a digest of its rankings (to compare across rebuilds).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import probes

TOP_FILES = 50
MAX_FILE_BYTES = 2_000_000
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
CAMEL_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
QUERY_STOPWORDS = {"and", "the", "for", "with", "from", "into", "of", "in", "on", "to", "a", "an"}


@dataclass
class Backend:
    name: str
    rank: Callable[[str, dict], list[str]]
    close: Callable[[], None] = lambda: None
    build_seconds: float = 0.0
    index_bytes: int = 0
    query_seconds: list[float] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def stats(self) -> dict:
        times = sorted(self.query_seconds)
        return {
            "build_seconds": round(self.build_seconds, 1),
            "index_mb": round(self.index_bytes / 1e6, 1),
            "queries": len(times),
            "query_p50_s": round(times[len(times) // 2], 3) if times else None,
            "query_p95_s": round(times[int(len(times) * 0.95)], 3) if times else None,
            "notes": self.notes,
        }


def query_text(tax: dict) -> str:
    """The natural-language query for a mechanism: its catalogue name."""
    return re.sub(r"\s+", " ", re.sub(r"[()/]", " ", tax["name"])).strip()


def _dir_size(path: Path) -> int:
    if path.is_file():
        return path.stat().st_size
    return sum(item.stat().st_size for item in path.rglob("*") if item.is_file())


def _timed(backend: Backend, func: Callable[[], list[str]]) -> list[str]:
    started = time.perf_counter()
    try:
        return func()
    finally:
        backend.query_seconds.append(time.perf_counter() - started)


# ---------------------------------------------------------------------------
# SQLite FTS5 (BM25 over whole files, identifiers split into words)
# ---------------------------------------------------------------------------


def split_identifiers(text: str) -> str:
    """Lower-cased words of every identifier: ``kaslr_get_random`` → kaslr get random."""
    words: list[str] = []
    for token in TOKEN_RE.findall(text):
        parts = [p for chunk in token.split("_") for p in CAMEL_RE.findall(chunk)]
        words.append(token.lower())
        if len(parts) > 1:
            words.extend(part.lower() for part in parts)
    return " ".join(words)


def fts_backend(repo: Path, files: list[str], profile: probes.Profile, index: Path) -> Backend:
    """Build (or rebuild) a BM25 index of the searchable files and return its ranker."""
    index.parent.mkdir(parents=True, exist_ok=True)
    if index.exists():
        index.unlink()
    started = time.perf_counter()
    db = sqlite3.connect(index)
    db.execute("PRAGMA journal_mode=OFF")
    db.execute("PRAGMA synchronous=OFF")
    db.execute("CREATE VIRTUAL TABLE docs USING fts5(path UNINDEXED, body, tokenize='unicode61')")
    batch = []
    for path in files:
        if profile.ignored(path):
            continue
        full = repo / path
        try:
            if full.stat().st_size > MAX_FILE_BYTES:
                continue
            raw = full.read_bytes()
        except OSError:
            continue
        if b"\0" in raw[:4096]:
            continue
        body = split_identifiers(path + "\n" + raw.decode("utf-8", "replace"))
        batch.append((path, body))
        if len(batch) >= 500:
            db.executemany("INSERT INTO docs(path, body) VALUES (?, ?)", batch)
            batch = []
    if batch:
        db.executemany("INSERT INTO docs(path, body) VALUES (?, ?)", batch)
    db.commit()

    backend = Backend("fts", lambda mechanism, tax: [])

    def rank(mechanism: str, tax: dict) -> list[str]:
        words = [w for w in split_identifiers(query_text(tax)).split() if w not in QUERY_STOPWORDS]
        if not words:
            return []
        match = " OR ".join(f'"{word}"' for word in sorted(set(words)))
        rows = db.execute(
            "SELECT path FROM docs WHERE docs MATCH ? ORDER BY bm25(docs), path LIMIT ?",
            (match, TOP_FILES),
        ).fetchall()
        return [row[0] for row in rows]

    backend.rank = lambda mechanism, tax: _timed(backend, lambda: rank(mechanism, tax))
    backend.build_seconds = time.perf_counter() - started
    backend.index_bytes = index.stat().st_size
    backend.notes.append(f"sqlite {sqlite3.sqlite_version}, whole-file documents")
    return backend


# ---------------------------------------------------------------------------
# cocoindex-code (local embeddings, exact KNN in sqlite-vec)
# ---------------------------------------------------------------------------

CCC_INCLUDE_EXTRA = (
    "**/*.S", "**/*.s", "**/Kconfig*", "**/Makefile*", "**/*.mk", "**/*.ld", "**/*.lds",
    "**/*.lds.S", "**/*.gn", "**/*.gni", "**/CMakeLists.txt", "**/*.cmake", "**/*.toml",
)  # fmt: skip


def _run(command: list[str], cwd: Path, env: dict, timeout: float) -> subprocess.CompletedProcess:
    return subprocess.run(
        command,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=timeout,
        check=False,
    )


def ccc_backend(repo: Path, ccc: Path, home: Path, build_timeout: float) -> Backend:
    """Index ``repo`` with cocoindex-code and return a ranker over ``ccc search``.

    The tool keeps its index inside the project directory and its settings and
    model cache under HOME, so HOME is pointed at a private directory.
    """
    env = {
        **os.environ,
        "HOME": str(home),
        "COCOINDEX_DISABLE_USAGE_TRACKING": "1",
        "COCOINDEX_LMDB_MAP_SIZE": str(64 * 1024**3),
        "HF_HOME": str(home / "hf"),
    }
    home.mkdir(parents=True, exist_ok=True)
    backend = Backend("ccc", lambda mechanism, tax: [])
    index_dir = repo / ".cocoindex_code"
    if index_dir.exists():
        shutil.rmtree(index_dir)
    started = time.perf_counter()
    init = _run([str(ccc), "init", "--force"], repo, env, 900)
    backend.notes.append(f"init exit {init.returncode}")
    settings = index_dir / "settings.yml"
    if settings.is_file():
        import yaml

        data = yaml.safe_load(settings.read_text(encoding="utf-8")) or {}
        include = list(data.get("include_patterns") or [])
        data["include_patterns"] = list(dict.fromkeys([*include, *CCC_INCLUDE_EXTRA]))
        settings.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    try:
        built = _run([str(ccc), "index"], repo, env, build_timeout)
        backend.notes.append(f"index exit {built.returncode}")
        if built.returncode != 0:
            backend.notes.append((built.stderr or built.stdout).strip()[-400:])
    except subprocess.TimeoutExpired:
        backend.notes.append(f"index timed out after {build_timeout:.0f}s")
    backend.build_seconds = time.perf_counter() - started
    backend.index_bytes = _dir_size(index_dir) if index_dir.exists() else 0

    def rank(mechanism: str, tax: dict) -> list[str]:
        result = _run(
            [str(ccc), "search", "--json", "--limit", "60", query_text(tax)], repo, env, 300
        )
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError:
            return []
        seen: dict[str, None] = {}
        for item in payload.get("results") or []:
            path = str(item.get("file_path") or "").removeprefix("./")
            if path:
                seen.setdefault(path)
        return list(seen)[:TOP_FILES]

    def close() -> None:
        # The tool writes its index into the project and appends to the tracked
        # .gitignore; evidence must come from the pinned tree, so undo both.
        _run([str(ccc), "daemon", "stop"], repo, env, 120)
        shutil.rmtree(index_dir, ignore_errors=True)
        subprocess.run(
            ["git", "-C", str(repo), "checkout", "--", ".gitignore"],
            capture_output=True,
            check=False,
        )

    backend.notes.append("modifies the indexed tree: adds .cocoindex_code/ and edits .gitignore")
    backend.rank = lambda mechanism, tax: _timed(backend, lambda: rank(mechanism, tax))
    backend.close = close
    return backend


# ---------------------------------------------------------------------------
# graphify (tree-sitter code graph, lexical seed + graph traversal)
# ---------------------------------------------------------------------------

GRAPHIFY_SRC_RE = re.compile(r"\[src=([^\s\]]+)")


def export_tree(repo: Path, target: Path) -> None:
    """Copy the checked-out files outside the clone, for tools that write into the tree.

    Only files present in the working tree are copied: a sparse or partial
    clone's ``HEAD`` names far more than what is checked out (and evaluated).
    """
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    listing = "\0".join(probes.tracked_files(repo)).encode("utf-8")
    pack = subprocess.Popen(
        ["tar", "-c", "--null", "--no-recursion", "-T", "-"],
        cwd=repo,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    unpack = subprocess.Popen(["tar", "-x", "-C", str(target)], stdin=pack.stdout)
    assert pack.stdin is not None
    pack.stdin.write(listing)
    pack.stdin.close()
    unpack.wait()
    pack.wait()


def graphify_backend(
    repo: Path, graphify: Path, home: Path, work: Path, build_timeout: float
) -> Backend:
    """Build a code-only graph of a copy of the tree and rank files by query order."""
    env = {**os.environ, "HOME": str(home), "GRAPHIFY_BACKEND": "none", "PYTHONHASHSEED": "0"}
    home.mkdir(parents=True, exist_ok=True)
    backend = Backend("graphify", lambda mechanism, tax: [])
    export_tree(repo, work)
    started = time.perf_counter()
    try:
        built = _run([str(graphify), "update", "."], work, env, build_timeout)
        backend.notes.append(f"update exit {built.returncode}")
        tail = (built.stdout or built.stderr).strip().splitlines()
        backend.notes += [line for line in tail if "Rebuilt" in line][-1:]
    except subprocess.TimeoutExpired:
        backend.notes.append(f"update timed out after {build_timeout:.0f}s")
    backend.build_seconds = time.perf_counter() - started
    out = work / "graphify-out"
    backend.index_bytes = _dir_size(out) if out.exists() else 0

    def rank(mechanism: str, tax: dict) -> list[str]:
        try:
            result = _run(
                [str(graphify), "query", query_text(tax), "--budget", "6000"], work, env, 120
            )
        except subprocess.TimeoutExpired:
            return []
        seen: dict[str, None] = {}
        for path in GRAPHIFY_SRC_RE.findall(result.stdout):
            seen.setdefault(path.removeprefix("./"))
        return list(seen)[:TOP_FILES]

    backend.rank = lambda mechanism, tax: _timed(backend, lambda: rank(mechanism, tax))
    backend.close = lambda: shutil.rmtree(work, ignore_errors=True)
    return backend


# ---------------------------------------------------------------------------
# codebase-memory-mcp (single binary: tree-sitter graph, BM25 and embeddings)
# ---------------------------------------------------------------------------


def cbm_backend(
    repo: Path, binary: Path, home: Path, work: Path, build_timeout: float, semantic: bool
) -> Backend:
    """Index a copy of the tree and rank files by its graph search.

    ``semantic`` selects the embedding query; otherwise the BM25 query over
    symbol names is used. Both run against the same index.
    """
    env = {**os.environ, "HOME": str(home)}
    home.mkdir(parents=True, exist_ok=True)
    backend = Backend("cbm-sem" if semantic else "cbm", lambda mechanism, tax: [])
    export_tree(repo, work)
    started = time.perf_counter()
    project = ""
    try:
        built = _run(
            [str(binary), "cli", "index_repository", "--repo-path", str(work)],
            work,
            env,
            build_timeout,
        )
        info = json.loads(built.stdout) if built.stdout.strip().startswith("{") else {}
        project = info.get("project", "")
        backend.notes.append(
            f"index exit {built.returncode}: {info.get('nodes')} nodes, {info.get('edges')} edges,"
            f" {info.get('not_indexed_files_count')} files not indexed,"
            f" {info.get('parse_partial_count')} parsed partially"
        )
    except subprocess.TimeoutExpired:
        backend.notes.append(f"index timed out after {build_timeout:.0f}s")
    except json.JSONDecodeError:
        backend.notes.append("index output was not JSON")
    backend.build_seconds = time.perf_counter() - started
    cache = home / ".cache" / "codebase-memory-mcp"
    backend.index_bytes = _dir_size(cache) if cache.exists() else 0

    def rank(mechanism: str, tax: dict) -> list[str]:
        if not project:
            return []
        text = query_text(tax)
        command = [str(binary), "cli", "search_graph", "--project", project, "--format", "json"]
        if semantic:
            command += ["--semantic-query", json.dumps([text]), "--semantic-limit", "80"]
        else:
            command += ["--query", text, "--limit", "80"]
        try:
            result = _run(command, work, env, 120)
            payload = json.loads(result.stdout)
        except (subprocess.TimeoutExpired, json.JSONDecodeError):
            return []
        seen: dict[str, None] = {}

        def visit(node: object) -> None:
            if isinstance(node, dict):
                cols, rows = node.get("cols"), node.get("rows")
                if isinstance(cols, list) and isinstance(rows, list) and "file" in cols:
                    index = cols.index("file")
                    for row in rows:
                        if isinstance(row, list) and len(row) > index and row[index]:
                            seen.setdefault(str(row[index]))
                for value in node.values():
                    visit(value)
            elif isinstance(node, list):
                for value in node:
                    visit(value)

        visit(payload)
        return list(seen)[:TOP_FILES]

    def close() -> None:
        if project:
            _run([str(binary), "cli", "delete_project", "--project", project], work, env, 120)
        shutil.rmtree(work, ignore_errors=True)

    backend.rank = lambda mechanism, tax: _timed(backend, lambda: rank(mechanism, tax))
    backend.close = close
    return backend
