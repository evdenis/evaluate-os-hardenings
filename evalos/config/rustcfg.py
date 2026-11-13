"""Rust conditional compilation: which ``cfg`` conditions cover a line.

An outer attribute ``#[cfg(…)]`` covers the item that follows it, found by
brace matching; an inner ``#![cfg(…)]`` covers the whole file; ``cfg!(…)`` on a
line conditions that line. Only ``feature = "name"`` atoms become options;
target tests and the like are unknown.
"""

from __future__ import annotations

import re

from .cond import UNKNOWN, Cond, all_of, any_of, negate, sym

_ATTR_RE = re.compile(r"^\s*#(!?)\[cfg\((.*)\)\]\s*$")
_INLINE_RE = re.compile(r"cfg!\(((?:[^()]|\([^()]*\))*)\)")
FEATURE = "feature:"


def parse_cfg(text: str) -> Cond:
    text = text.strip()
    match = re.fullmatch(r'feature\s*=\s*"([^"]+)"', text)
    if match:
        return sym(FEATURE + match.group(1))
    match = re.fullmatch(r"(not|all|any)\s*\((.*)\)", text, re.S)
    if not match:
        return UNKNOWN
    parts = [parse_cfg(item) for item in _split_args(match.group(2))]
    if match.group(1) == "not":
        return negate(parts[0]) if parts else UNKNOWN
    return all_of(parts) if match.group(1) == "all" else any_of(parts)


def _split_args(text: str) -> list[str]:
    out, depth, start = [], 0, 0
    quote = False
    for position, char in enumerate(text):
        if char == '"':
            quote = not quote
        elif quote:
            continue
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            out.append(text[start:position])
            start = position + 1
    tail = text[start:].strip()
    if tail:
        out.append(tail)
    return [item for item in out if item.strip()]


def line_conditions(text: str) -> list[Cond]:
    """For every line (index 0 = line 1), the cfg condition it is compiled under."""
    lines = text.splitlines()
    covering: list[list[Cond]] = [[] for _ in lines]
    whole: list[Cond] = []
    for index, raw in enumerate(lines):
        match = _ATTR_RE.match(raw)
        if not match:
            continue
        cond = parse_cfg(match.group(2))
        if match.group(1):
            whole.append(cond)
            continue
        start = index + 1
        while start < len(lines) and (
            not lines[start].strip() or lines[start].lstrip().startswith(("#[", "//"))
        ):
            start += 1
        if start >= len(lines):
            continue
        end = _item_end(lines, start)
        for covered in range(start, end + 1):
            covering[covered].append(cond)
    out: list[Cond] = []
    for index, raw in enumerate(lines):
        parts = [*whole, *covering[index]]
        parts.extend(parse_cfg(item) for item in _INLINE_RE.findall(raw))
        out.append(all_of(parts))
    return out


def _item_end(lines: list[str], start: int) -> int:
    depth = 0
    opened = False
    for index in range(start, len(lines)):
        code = lines[index].split("//", 1)[0]
        depth += code.count("{") - code.count("}")
        opened = opened or "{" in code
        if opened and depth <= 0:
            return index
        if not opened and code.rstrip().endswith((";", ",")):
            return index
    return len(lines) - 1
