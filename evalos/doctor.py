"""Report which tools the pipeline can use on this machine.

Tool versions end up inside evidence packets, so a run records what it was
produced with. ``required`` tools stop the pipeline when missing; the rest only
switch off the stage that needs them.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from . import catalog


@dataclass(frozen=True)
class Tool:
    name: str
    command: tuple[str, ...]
    required: bool
    used_for: str


TOOLS = (
    Tool("git", ("git", "--version"), True, "clones, pinned-ref search, history"),
    Tool("rg", ("rg", "--version"), True, "probe search over the checked-out tree"),
    Tool("ctags", ("ctags", "--version"), False, "symbol probes (universal-ctags)"),
    Tool("ast-grep", ("ast-grep", "--version"), False, "structural probes"),
    Tool("docker", ("docker", "--version"), False, "containerised index backends"),
    Tool("uv", ("uv", "--version"), False, "isolated installs of benchmark candidates"),
)


def tool_version(tool: Tool) -> str | None:
    """Return the first line of the tool's version output, or None if unusable."""
    if shutil.which(tool.command[0]) is None:
        return None
    try:
        result = subprocess.run(
            tool.command, capture_output=True, text=True, check=False, timeout=20
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = (result.stdout or result.stderr).strip().splitlines()
    if result.returncode != 0 or not output:
        return None
    return output[0].strip()


def tool_versions() -> dict[str, str | None]:
    versions = {tool.name: tool_version(tool) for tool in TOOLS}
    ctags = versions.get("ctags")
    if ctags is not None and "Universal Ctags" not in ctags:
        versions["ctags"] = None  # exuberant/BSD ctags lack the parsers probes rely on
    return versions


def report(catalog_dir: Path) -> tuple[str, bool]:
    """Return ``(text report, ok)``; ``ok`` is False when a required piece is missing."""
    versions = tool_versions()
    ok = True
    lines = [f"python    {sys.version.split()[0]}"]
    for tool in TOOLS:
        version = versions[tool.name]
        if version is None:
            state = "MISSING (required)" if tool.required else "absent"
            ok = ok and not tool.required
        else:
            state = version
        lines.append(f"{tool.name:<9} {state}  — {tool.used_for}")

    problems = catalog.verify_integrity(catalog_dir)
    if problems:
        ok = False
        lines.append(f"catalog   {catalog_dir}: BROKEN")
        lines += [f"            - {problem}" for problem in problems]
    else:
        manifest = catalog.load_manifest(catalog_dir)
        lines.append(
            f"catalog   {catalog_dir}: {manifest['mechanisms']} mechanisms, "
            f"{len(manifest['operating_systems'])} systems, "
            f"review date {manifest['evaluation_review_date']}"
        )
    return "\n".join(lines), ok
