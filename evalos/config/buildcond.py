"""Build files: under which options a source file is built, or a flag applied.

Recognised by syntax:

* Kbuild object lists — ``obj-$(CONFIG_X) += name.o``, composite objects
  (``foo-$(CONFIG_Y) += name.o``) and the directory chain above the file
  (``obj-$(CONFIG_X) += dir/``);
* CMake helper calls that take an option first — ``*_ifdef(CONFIG_X … name.c)``
  and ``*_ifndef``;
* conditional blocks in make and CMake files — ``ifdef`` / ``ifeq`` / ``ifneq``
  / ``else`` / ``endif``, ``if(CONFIG_X)`` / ``else()`` / ``endif()`` — around a
  line that names the file or carries a compiler flag;
* an inline option suffix on the line itself (``flags-$(CONFIG_X) += …``).

Variables other than options (``MK_SSP``, toolchain tests) are unknown.
"""

from __future__ import annotations

import re

from .cond import TRUE, UNKNOWN, Cond, all_of, negate, sym

_OPTION = r"CONFIG_[A-Za-z0-9_]+"
_INLINE_RE = re.compile(rf"-\$\(({_OPTION})\)")
_MAKE_IF_RE = re.compile(r"^\s*\.?\s*(ifdef|ifndef|ifeq|ifneq|if|else|elif|endif)\b(.*)$")
_CMAKE_RE = re.compile(r"^\s*(if|elseif|else|endif)\s*\((.*)\)\s*$", re.IGNORECASE)
_IFDEF_CALL_RE = re.compile(rf"\b\w+_(ifdef|ifndef)\s*\(\s*({_OPTION})\b([^)]*)\)", re.S)
BUILD_NAMES = ("Makefile", "Kbuild", "Make.defs", "CMakeLists.txt")
MAX_CHAIN = 12


def is_make_like(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return (
        name.startswith(("Makefile", "Kbuild", "Make.defs"))
        or name.endswith((".mk", ".mak", ".defs", ".build"))
        or name == "GNUmakefile"
    )


def is_cmake(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name == "CMakeLists.txt" or name.endswith(".cmake")


def _make_condition(kind: str, rest: str) -> Cond:
    rest = rest.strip()
    if kind in ("ifdef", "ifndef"):
        match = re.match(rf"({_OPTION})\b", rest)
        if not match:
            return UNKNOWN
        return sym(match.group(1)) if kind == "ifdef" else negate(sym(match.group(1)))
    if kind in ("ifeq", "ifneq"):
        match = re.match(rf"\(\s*\$\(({_OPTION})\)\s*,\s*([^)]*)\)", rest)
        if not match:
            return UNKNOWN
        value = match.group(2).strip()
        if value in ("y", "m", "1"):
            base = sym(match.group(1))
        elif value in ("", "n", "0"):
            base = negate(sym(match.group(1)))
        else:
            return UNKNOWN
        return base if kind == "ifeq" else negate(base)
    return UNKNOWN


def _cmake_condition(text: str) -> Cond:
    text = text.strip()
    match = re.fullmatch(rf"(NOT\s+)?({_OPTION})", text)
    if not match:
        return UNKNOWN
    return negate(sym(match.group(2))) if match.group(1) else sym(match.group(2))


def block_conditions(path: str, text: str) -> list[Cond]:
    """For every line of a make or CMake file, the block condition it sits under."""
    cmake = is_cmake(path)
    out: list[Cond] = []
    stack: list[tuple[list[Cond], Cond]] = []

    def current() -> Cond:
        parts: list[Cond] = []
        for earlier, branch in stack:
            parts.extend(negate(item) for item in earlier)
            parts.append(branch)
        return all_of(parts)

    for raw in text.splitlines():
        if cmake:
            match = _CMAKE_RE.match(raw)
            kind = match.group(1).lower() if match else None
            rest = match.group(2) if match else ""
            if kind == "if":
                out.append(current())
                stack.append(([], _cmake_condition(rest)))
                continue
            if kind in ("elseif", "else") and stack:
                earlier, branch = stack[-1]
                new = _cmake_condition(rest) if kind == "elseif" else TRUE
                stack[-1] = ([*earlier, branch], new)
                out.append(current())
                continue
            if kind == "endif" and stack:
                stack.pop()
        else:
            match = _MAKE_IF_RE.match(raw)
            kind = match.group(1) if match else None
            rest = match.group(2) if match else ""
            if kind in ("ifdef", "ifndef", "ifeq", "ifneq", "if"):
                out.append(current())
                stack.append(([], _make_condition(kind, rest)))
                continue
            if kind in ("else", "elif") and stack:
                earlier, branch = stack[-1]
                nested = re.match(r"\s*(ifdef|ifndef|ifeq|ifneq)\b(.*)$", rest)
                new = _make_condition(nested.group(1), nested.group(2)) if nested else TRUE
                if kind == "elif":
                    new = UNKNOWN
                stack[-1] = ([*earlier, branch], new)
                out.append(current())
                continue
            if kind == "endif" and stack:
                stack.pop()
        out.append(current())
    return out


def line_condition(path: str, text: str, line: int) -> Cond:
    """The condition under which line ``line`` of a build file takes effect."""
    lines = text.splitlines()
    if not 1 <= line <= len(lines):
        return TRUE
    parts = [block_conditions(path, text)[line - 1]]
    parts.extend(sym(name) for name in _INLINE_RE.findall(lines[line - 1]))
    if is_cmake(path):
        # A helper call may span lines: find the call that contains this line.
        for match in _IFDEF_CALL_RE.finditer(text):
            first = text.count("\n", 0, match.start()) + 1
            last = text.count("\n", 0, match.end()) + 1
            if first <= line <= last:
                option = sym(match.group(2))
                parts.append(option if match.group(1) == "ifdef" else negate(option))
    return all_of(part for part in parts if part != TRUE)


def _logical(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    pending = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        if not pending:
            start = number
        if raw.rstrip().endswith("\\"):
            pending += raw.rstrip()[:-1] + " "
            continue
        out.append((start, pending + raw))
        pending = ""
    if pending:
        out.append((start, pending))
    return out


def object_conditions(path: str, text: str, stem: str) -> list[tuple[Cond, int]]:
    """Conditions under which a build file in the same directory builds ``stem``.

    ``stem`` is the file name without extension, or ``name/`` for a directory.
    Returns one condition per rule that mentions it; an unconditional rule
    yields TRUE.
    """
    out: list[tuple[Cond, int]] = []
    if is_cmake(path):
        blocks = block_conditions(path, text)
        for match in _IFDEF_CALL_RE.finditer(text):
            names = re.findall(r"[\w./${}-]+", match.group(3))
            if any(_same(item, stem) for item in names):
                option = sym(match.group(2))
                line = text.count("\n", 0, match.start()) + 1
                cond = option if match.group(1) == "ifdef" else negate(option)
                out.append((all_of([blocks[line - 1], cond]), line))
        return out
    blocks = block_conditions(path, text)
    wanted = stem if stem.endswith("/") else stem + ".o"
    composite: list[tuple[str, Cond, int]] = []
    for number, line in _logical(text):
        match = re.match(
            r"^\s*([\w.-]+?)(?:-\$\((CONFIG_[A-Za-z0-9_]+)\)|-(y|m|objs))?\s*[:+]?=\s*(.*)$", line
        )
        if not match:
            continue
        target, option, _plain, values = match.groups()
        items = values.split()
        direct = wanted in items or (not stem.endswith("/") and f"{stem}.c" in items)
        if not direct and not any(_same(item, stem) for item in items if "." in item):
            continue
        block = blocks[number - 1] if number - 1 < len(blocks) else TRUE
        cond = all_of([block, sym(option)]) if option else block
        if target in ("obj", "lib", "CSRCS", "ASRCS", "CMN_CSRCS", "CHIP_CSRCS", "extra") or (
            target.endswith(("SRCS", "srcs"))
        ):
            out.append((cond, number))
        else:
            composite.append((target, cond, number))
    for target, cond, number in composite:
        outer = object_conditions(path, text, target) if target != stem else []
        if outer:
            out.extend((all_of([cond, other]), number) for other, _ in outer)
        else:
            out.append((cond, number))
    return out


def _same(item: str, stem: str) -> bool:
    name = item.rsplit("/", 1)[-1]
    return name.rsplit(".", 1)[0] == stem and name.rsplit(".", 1)[-1] in (
        "c",
        "S",
        "s",
        "rs",
        "cc",
        "cpp",
        "o",
    )
