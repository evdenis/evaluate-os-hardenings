"""Read and write evaluation YAML without disturbing what is already there.

Two jobs:

* **Render** a mechanism row (or a whole evaluation) in one canonical layout,
  so a pipeline run that produces the same data produces the same bytes.
* **Splice** a rendered row into an existing evaluation file as text. The
  reference files were written by hand over a long time and differ in indent,
  quoting and block style; re-dumping one through any YAML library rewrites
  hundreds of unrelated lines. Splicing replaces exactly the lines of one row
  and leaves every other byte — comments included — alone.
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass

import yaml
from ruamel.yaml import YAML
from ruamel.yaml.scalarstring import LiteralScalarString

MECHANISMS_KEY_RE = re.compile(r"^mechanisms:\s*(#.*)?$")
ROW_KEY_RE = re.compile(r"^  (C[0-9]+[a-z]?\.[0-9]+):\s*(#.*)?$")
TOP_LEVEL_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*:")

# Field order of a rendered row; anything else follows alphabetically.
ROW_FIELD_ORDER = (
    "status",
    "P",
    "D",
    "S",
    "A",
    "T",
    "T_age",
    "T_maintained",
    "implementation",
    "commits",
    "discussions",
    "references",
    "bypass_references",
    "fork_notes",
    "rationale",
    "last_updated",
    "arm64",
)
IMPLEMENTATION_FIELD_ORDER = ("status", "config_options", "source_files", "default_state")
COMMIT_FIELD_ORDER = ("hash", "repo", "date", "description")
HEADER_FIELD_ORDER = (
    "os",
    "schema_version",
    "baseline_class",
    "default_config",
    "comparator_configs",
    "arm64_default_config",
    "arm64_comparator_configs",
)

# Prose longer than this is written as a literal block instead of one long line.
LITERAL_BLOCK_MIN = 80
WRAP_WIDTH = 78


@dataclass(frozen=True)
class RowSpan:
    """Half-open line range ``[start, end)`` of one mechanism row."""

    start: int
    end: int


def row_spans(text: str) -> dict[str, RowSpan]:
    """Locate every mechanism row of an evaluation file.

    A row runs from its ``  C1a.1:`` key line through its last line of content.
    Blank lines and comments that sit between rows at row indent or shallower
    (section banners, separators) belong to no row, so replacing a row never
    moves them.
    """
    lines = text.splitlines(keepends=True)
    start_of_block = next(
        (index for index, line in enumerate(lines) if MECHANISMS_KEY_RE.match(line)), None
    )
    if start_of_block is None:
        raise ValueError("no top-level `mechanisms:` key")

    spans: dict[str, RowSpan] = {}
    current: str | None = None
    current_start = 0
    last_content = 0
    for index in range(start_of_block + 1, len(lines)):
        line = lines[index]
        if TOP_LEVEL_KEY_RE.match(line):
            break
        match = ROW_KEY_RE.match(line)
        if match:
            if current is not None:
                spans[current] = RowSpan(current_start, last_content + 1)
            current = match.group(1)
            if current in spans:
                raise ValueError(f"duplicate mechanism row {current}")
            current_start = last_content = index
            continue
        if current is not None and line.startswith("    ") and line.strip():
            last_content = index
    if current is not None:
        spans[current] = RowSpan(current_start, last_content + 1)
    return spans


def row_text(text: str, mechanism_id: str) -> str:
    """Return the exact text of one row, key line included."""
    span = row_spans(text)[mechanism_id]
    return "".join(text.splitlines(keepends=True)[span.start : span.end])


def replace_row(text: str, mechanism_id: str, new_block: str) -> str:
    """Return ``text`` with one row replaced by ``new_block``.

    ``new_block`` must be a complete row starting at its key line. The result
    is re-parsed: the replaced row must parse to what ``new_block`` says and no
    other row may change.
    """
    if not new_block.endswith("\n"):
        new_block += "\n"
    if not ROW_KEY_RE.match(new_block.splitlines()[0]) or not new_block.startswith(
        f"  {mechanism_id}:"
    ):
        raise ValueError(f"replacement block does not start with the `  {mechanism_id}:` key line")
    spans = row_spans(text)
    if mechanism_id not in spans:
        raise KeyError(mechanism_id)
    span = spans[mechanism_id]
    lines = text.splitlines(keepends=True)
    result = "".join(lines[: span.start]) + new_block + "".join(lines[span.end :])

    before = yaml.safe_load(text)["mechanisms"]
    after = yaml.safe_load(result)["mechanisms"]
    expected = yaml.safe_load("mechanisms:\n" + new_block)["mechanisms"][mechanism_id]
    if after.get(mechanism_id) != expected:
        raise ValueError(f"{mechanism_id}: spliced row does not parse to the replacement")
    if list(before) != list(after):
        raise ValueError(f"{mechanism_id}: splice changed the set or order of rows")
    for other, row in before.items():
        if other != mechanism_id and after[other] != row:
            raise ValueError(f"{mechanism_id}: splice changed unrelated row {other}")
    return result


# ---------------------------------------------------------------------------
# Canonical rendering
# ---------------------------------------------------------------------------


def _yaml() -> YAML:
    writer = YAML()
    writer.default_flow_style = False
    writer.width = 4096  # never fold: long scalars become literal blocks instead
    writer.indent(mapping=2, sequence=4, offset=2)
    writer.representer.add_representer(
        type(None),
        lambda representer, _value: representer.represent_scalar("tag:yaml.org,2002:null", "null"),
    )
    return writer


def _wrap(text: str) -> str:
    """Wrap prose to WRAP_WIDTH, keeping existing paragraph breaks."""
    paragraphs = []
    for paragraph in text.strip().split("\n\n"):
        words = paragraph.split()
        lines, line = [], ""
        for word in words:
            if line and len(line) + 1 + len(word) > WRAP_WIDTH:
                lines.append(line)
                line = word
            else:
                line = f"{line} {word}" if line else word
        if line:
            lines.append(line)
        paragraphs.append("\n".join(lines))
    return "\n\n".join(paragraphs) + "\n"


def _prose(value: object) -> object:
    if isinstance(value, str) and (len(value) > LITERAL_BLOCK_MIN or "\n" in value.strip()):
        return LiteralScalarString(_wrap(value))
    if isinstance(value, str):
        return value.strip()
    return value


def _ordered(data: dict, order: tuple[str, ...]) -> dict:
    keys = [key for key in order if key in data] + sorted(key for key in data if key not in order)
    return {key: data[key] for key in keys}


def canonical_row(row: dict) -> dict:
    """Return ``row`` with canonical key order and prose as wrapped literal blocks."""
    out = _ordered(row, ROW_FIELD_ORDER)
    implementation = out.get("implementation")
    if isinstance(implementation, dict):
        implementation = _ordered(implementation, IMPLEMENTATION_FIELD_ORDER)
        for key in ("status", "default_state"):
            if key in implementation:
                implementation[key] = _prose(implementation[key])
        out["implementation"] = implementation
    if isinstance(out.get("commits"), list):
        out["commits"] = [_ordered(commit, COMMIT_FIELD_ORDER) for commit in out["commits"]]
    for key in ("rationale", "fork_notes"):
        if key in out:
            out[key] = _prose(out[key])
    if isinstance(out.get("arm64"), dict):
        out["arm64"] = canonical_row(out["arm64"])
    return out


def _dump(data: dict) -> str:
    stream = io.StringIO()
    _yaml().dump(data, stream)
    return stream.getvalue()


def render_row(mechanism_id: str, row: dict) -> str:
    """Render one row as the text block that sits under ``mechanisms:``."""
    body = _dump({mechanism_id: canonical_row(row)})
    return "".join(f"  {line}" if line.strip() else line for line in body.splitlines(keepends=True))


def render_evaluation(evaluation: dict, header_comment: str = "") -> str:
    """Render a whole evaluation file in the canonical layout."""
    header = {key: value for key, value in evaluation.items() if key != "mechanisms"}
    header = _ordered(header, HEADER_FIELD_ORDER)
    parts = ["# yaml-language-server: $schema=schema/evaluation.schema.json\n"]
    if header_comment:
        parts += [f"# {line}".rstrip() + "\n" for line in header_comment.strip().splitlines()]
    parts.append(_dump(header))
    parts.append("\nmechanisms:\n")
    parts += [render_row(mid, row) for mid, row in evaluation.get("mechanisms", {}).items()]
    return "".join(parts)
