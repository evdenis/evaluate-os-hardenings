"""The catalogue snapshot shipped with the skill, and how it is kept in sync.

The authoritative catalogue lives in the research repository
(``evaluation/taxonomy.yaml``, the JSON schemas, the spec's rubric sections and
``strength.md``). The skill carries a snapshot so that a pipeline run depends on
nothing but the skill commit. ``build_snapshot`` derives the snapshot from the
research repository deterministically — same inputs, same bytes — which is what
lets ``check`` detect drift by comparing files.

Three things are deliberately changed on the way in:

* ``os_hints`` are emptied. They are prose pointers that mostly state the verdict
  ("P=0 — ..."), so an evaluator that reads them is no longer evaluating; the
  executable search patterns in ``probes/`` replace them.
* ``strength.md`` loses its reviewed cross-OS equivalence profiles, which list
  the expected Strength of named systems.
* The evaluation schema accepts any OS id, so a system outside the original
  roster can be evaluated.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import yaml

SNAPSHOT_NAME = "SNAPSHOT.json"

# Spec sections an adjudicator scores by, in the order they are reproduced.
RUBRIC_SECTIONS = (
    "### 4.1 Per-Mechanism Assessment (Micro-Level)",
    "### 4.2 Per-Mechanism Composite Score",
    "### 4.7 Mechanism Interaction Analysis",
    "### 4.9 Hardware Platform Scope",
    "### 5.3 Handling Architectural Asymmetry",
)

# strength.md sections that name the expected score of specific systems.
STRENGTH_DROPPED_SECTIONS = ("## 11. Reviewed cross-OS equivalence profiles",)

OS_ID_PATTERN = "^[a-z0-9][a-z0-9_]*(-arm64)?$"

_HINTS_KEY_RE = re.compile(r"^    os_hints:\s*$")
_HEADING_RE = re.compile(r"^(#{1,6}) ")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def strip_os_hints(taxonomy_text: str) -> str:
    """Replace every mechanism's ``os_hints`` block with an empty mapping.

    Done on the text so comments, key order and formatting of the catalogue
    survive; the caller verifies the result parses to the same data minus hints.
    """
    out: list[str] = []
    skipping = False
    for line in taxonomy_text.splitlines(keepends=True):
        if skipping:
            if line.startswith("      ") or not line.strip():
                if not line.strip():
                    out.append(line)
                    skipping = False
                continue
            skipping = False
        if _HINTS_KEY_RE.match(line):
            out.append("    os_hints: {}\n")
            skipping = True
            continue
        out.append(line)
    return "".join(out)


def _verify_stripped(original_text: str, stripped_text: str) -> None:
    original = yaml.safe_load(original_text)
    stripped = yaml.safe_load(stripped_text)
    for mech in original["mechanisms"].values():
        mech["os_hints"] = {}
    if original != stripped:
        raise SystemExit(
            "catalog: stripping os_hints changed more than the hints; "
            "the taxonomy layout no longer matches what strip_os_hints expects"
        )


def _split_sections(text: str) -> list[tuple[str, int, list[str]]]:
    """Split Markdown into ``(heading line, level, lines)`` blocks."""
    sections: list[tuple[str, int, list[str]]] = []
    heading, level, lines = "", 0, []
    in_fence = False
    for line in text.splitlines(keepends=True):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
        match = None if in_fence else _HEADING_RE.match(line)
        if match:
            sections.append((heading, level, lines))
            heading, level, lines = line.rstrip("\n"), len(match.group(1)), [line]
        else:
            lines.append(line)
    sections.append((heading, level, lines))
    return sections


def extract_sections(text: str, headings: tuple[str, ...]) -> str:
    """Return the named sections (each with its sub-sections), in the given order."""
    sections = _split_sections(text)
    chunks: list[str] = []
    for wanted in headings:
        for index, (heading, level, lines) in enumerate(sections):
            if heading != wanted:
                continue
            block = list(lines)
            for sub_heading, sub_level, sub_lines in sections[index + 1 :]:
                if sub_level <= level and sub_heading:
                    break
                block.extend(sub_lines)
            chunks.append("".join(block).rstrip("\n") + "\n")
            break
        else:
            raise SystemExit(f"catalog: section {wanted!r} not found in the source document")
    return "\n".join(chunks)


def drop_sections(text: str, headings: tuple[str, ...]) -> str:
    """Return the document without the named sections and their sub-sections."""
    sections = _split_sections(text)
    kept: list[str] = []
    skip_level: int | None = None
    found: set[str] = set()
    for heading, level, lines in sections:
        if skip_level is not None and heading and level <= skip_level:
            skip_level = None
        if heading in headings:
            skip_level = level
            found.add(heading)
        if skip_level is None:
            kept.extend(lines)
    missing = [heading for heading in headings if heading not in found]
    if missing:
        raise SystemExit(f"catalog: sections {missing} not found in strength.md")
    return "".join(kept).rstrip("\n") + "\n"


def generalise_evaluation_schema(schema_text: str) -> str:
    """Let the evaluation schema accept any OS id instead of a fixed roster."""
    schema = json.loads(schema_text)
    schema["properties"]["os"] = {"type": "string", "pattern": OS_ID_PATTERN}
    return json.dumps(schema, indent=2, ensure_ascii=False) + "\n"


def build_snapshot(research_root: Path) -> dict[str, str]:
    """Derive every snapshot file from a research repository checkout.

    Returns ``{relative path: text}``, ``SNAPSHOT.json`` included. The manifest
    records the hash of each input and each output and nothing that changes
    between two builds from the same inputs.
    """
    evaluation = research_root / "evaluation"
    inputs = {
        "evaluation/taxonomy.yaml": evaluation / "taxonomy.yaml",
        "evaluation/schema/taxonomy.schema.json": evaluation / "schema" / "taxonomy.schema.json",
        "evaluation/schema/evaluation.schema.json": evaluation
        / "schema"
        / "evaluation.schema.json",
        "os-hardening-research-spec.md": research_root / "os-hardening-research-spec.md",
        "strength.md": research_root / "strength.md",
    }
    texts = {}
    for name, path in inputs.items():
        if not path.is_file():
            raise SystemExit(f"catalog: {path} not found; is {research_root} the research repo?")
        texts[name] = path.read_text(encoding="utf-8")

    taxonomy_text = strip_os_hints(texts["evaluation/taxonomy.yaml"])
    _verify_stripped(texts["evaluation/taxonomy.yaml"], taxonomy_text)
    taxonomy = yaml.safe_load(taxonomy_text)

    rubric = (
        "# Scoring rubric\n\n"
        "Verbatim sections of the research specification that define how a\n"
        "mechanism is scored. Generated by `evalos catalog sync`; do not edit.\n\n"
        + extract_sections(texts["os-hardening-research-spec.md"], RUBRIC_SECTIONS)
    )
    strength = drop_sections(texts["strength.md"], STRENGTH_DROPPED_SECTIONS)

    files = {
        "taxonomy.yaml": taxonomy_text,
        "schema/taxonomy.schema.json": texts["evaluation/schema/taxonomy.schema.json"],
        "schema/evaluation.schema.json": generalise_evaluation_schema(
            texts["evaluation/schema/evaluation.schema.json"]
        ),
        "rubric.md": rubric,
        "strength.md": strength,
    }

    counts: dict[str, int] = {}
    for mech in taxonomy["mechanisms"].values():
        counts[mech["category"]] = counts.get(mech["category"], 0) + 1
    manifest = {
        "schema": "evalos.catalog-snapshot/1",
        "evaluation_review_date": taxonomy.get("evaluation_review_date"),
        "mechanisms": len(taxonomy["mechanisms"]),
        "category_counts": dict(sorted(counts.items())),
        "operating_systems": list(taxonomy["operating_systems"]),
        "inputs_sha256": {name: sha256_text(text) for name, text in sorted(texts.items())},
        "files_sha256": {name: sha256_text(text) for name, text in sorted(files.items())},
    }
    files[SNAPSHOT_NAME] = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    return files


def sync(research_root: Path, catalog_dir: Path) -> list[str]:
    """Write the snapshot; return the relative paths that changed."""
    changed = []
    for name, text in build_snapshot(research_root).items():
        target = catalog_dir / name
        if target.is_file() and target.read_text(encoding="utf-8") == text:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        changed.append(name)
    return changed


def check(research_root: Path, catalog_dir: Path) -> list[str]:
    """Return one message per snapshot file that differs from a fresh build."""
    problems = []
    for name, text in build_snapshot(research_root).items():
        target = catalog_dir / name
        if not target.is_file():
            problems.append(f"{name}: missing from {catalog_dir}")
        elif target.read_text(encoding="utf-8") != text:
            problems.append(f"{name}: stale (differs from a fresh build)")
    return problems


def verify_integrity(catalog_dir: Path) -> list[str]:
    """Check the snapshot against its own manifest (no research repo needed)."""
    manifest_path = catalog_dir / SNAPSHOT_NAME
    if not manifest_path.is_file():
        return [f"{SNAPSHOT_NAME}: missing from {catalog_dir}"]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    problems = []
    for name, expected in manifest["files_sha256"].items():
        target = catalog_dir / name
        if not target.is_file():
            problems.append(f"{name}: missing")
        elif sha256_text(target.read_text(encoding="utf-8")) != expected:
            problems.append(f"{name}: edited by hand (hash differs from {SNAPSHOT_NAME})")
    return problems


def load_manifest(catalog_dir: Path) -> dict:
    return json.loads((catalog_dir / SNAPSHOT_NAME).read_text(encoding="utf-8"))
