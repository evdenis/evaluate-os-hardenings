"""Run-time settings declared in a source file.

A mechanism is often switched not by a build option but by a setting read at
boot or changed while running: a sysctl, a tunable, a boot or command-line
parameter, a boot-option table entry. These are recognised by the declaration
macros and calls that register them, in whatever file they appear. For a
setting backed by a variable, the variable's initialiser in the same file is
reported as written; what that value means for a mechanism is not decided
here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_TEXT = 200
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "sysctl",
        re.compile(
            r"\bSYSCTL_(?:INT|UINT|LONG|ULONG|BOOL|PROC|U8|U16|U32|U64|S8|S16|S32|S64|QUAD|"
            r"UQUAD|STRING|OPAQUE|STRUCT)\s*\("
        ),
    ),
    ("sysctl", re.compile(r"\bsysctl_createv\s*\(")),
    ("sysctl", re.compile(r"\.procname\s*=\s*\"")),
    (
        "tunable",
        re.compile(r"\bTUNABLE_(?:INT|LONG|ULONG|BOOL|QUAD|STR|UINT64|INT64)(?:_FETCH)?\s*\("),
    ),
    (
        "boot parameter",
        re.compile(r"\b(?:__setup|early_param|core_param|module_param(?:_named)?)\s*\("),
    ),
    ("boot option", re.compile(r"\bDEFINE_OPTION\s*\(")),
)
_STRING_RE = re.compile(r'"([^"\n]*)"')
_ADDRESS_RE = re.compile(r"&\s*([A-Za-z_]\w*)\b")
_BRACE_RE = re.compile(r"\{([^{}]*)\}")


@dataclass(frozen=True)
class Setting:
    kind: str
    name: str
    line: int
    text: str
    variable: str | None
    initial: str | None


def _statement(lines: list[str], index: int) -> str:
    """The declaration starting on a line, joined until its parentheses close."""
    depth = 0
    parts = []
    for raw in lines[index : index + 14]:
        code = raw.split("//", 1)[0]
        parts.append(code.strip())
        depth += code.count("(") - code.count(")")
        if depth <= 0 and "(" in " ".join(parts):
            break
    return " ".join(parts)


def _initialiser(lines: list[str], variable: str) -> str | None:
    pattern = re.compile(
        rf"^[\w\s\*]*\b{re.escape(variable)}\b(?:\s+__\w+(?:\([^)]*\))?)*\s*=\s*([^;]+);"
    )
    bare = re.compile(rf"^(?:static\s+)?[\w\s\*]*\b{re.escape(variable)}\b(?:\s+__\w+)*\s*;")
    for number, raw in enumerate(lines, start=1):
        if raw[:1].isspace():  # a file-scope definition starts in the first column
            continue
        match = pattern.match(raw)
        if match:
            return f"{match.group(1).strip()[:60]} (line {number})"
        if bare.match(raw):
            return f"not initialised, so zero (line {number})"
    return None


def settings(text: str) -> list[Setting]:
    lines = text.splitlines()
    out: list[Setting] = []
    for index, raw in enumerate(lines):
        for kind, pattern in _PATTERNS:
            if not pattern.search(raw):
                continue
            statement = _statement(lines, index)
            strings = _STRING_RE.findall(statement)
            name = strings[0] if strings else ""
            variable = None
            initial = None
            if kind == "boot option":
                default = _BRACE_RE.search(statement)
                initial = f"{default.group(1).strip()} (declared default)" if default else None
            else:
                addresses = _ADDRESS_RE.findall(statement)
                if addresses:
                    # A node-creating call passes node pointers first and the
                    # variable it exposes last.
                    variable = addresses[-1] if "createv" in statement else addresses[0]
                    initial = _initialiser(lines, variable)
            if name or variable:
                out.append(Setting(kind, name, index + 1, statement[:MAX_TEXT], variable, initial))
            break
    return out
