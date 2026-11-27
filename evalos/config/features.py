"""The smaller option formats: Cargo features, CMake option tables, C defaults.

Each reader returns plain records; ``resolve`` turns them into options.
"""

from __future__ import annotations

import re
import tomllib

# ---------------------------------------------------------------------------
# Cargo
# ---------------------------------------------------------------------------


def cargo_features(text: str) -> tuple[dict[str, list[str]], set[str], dict[str, int]]:
    """Features of a manifest, the set on by default, and their line numbers."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return {}, set(), {}
    features = {
        name: [str(item) for item in items]
        for name, items in (data.get("features") or {}).items()
        if isinstance(items, list)
    }
    enabled: set[str] = set()
    pending = list(features.get("default", []))
    while pending:
        name = pending.pop()
        if name in enabled or name not in features:
            continue
        enabled.add(name)
        pending.extend(features[name])
    lines: dict[str, int] = {}
    in_features = False
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if stripped.startswith("["):
            in_features = stripped == "[features]"
            continue
        match = re.match(r"([A-Za-z0-9_-]+)\s*=", stripped)
        if in_features and match:
            lines.setdefault(match.group(1), number)
    features.pop("default", None)
    return features, enabled, lines


def cargo_requested(text: str) -> set[str]:
    """Features a manifest asks of its dependencies (``features = ["x"]``)."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return set()
    out: set[str] = set()
    for table in ("dependencies", "build-dependencies"):
        for spec in (data.get(table) or {}).values():
            if isinstance(spec, dict):
                out.update(str(item) for item in spec.get("features") or [])
    return out


# ---------------------------------------------------------------------------
# CMake option tables
# ---------------------------------------------------------------------------

_CONFIG_OPTION_RE = re.compile(
    r"\bconfig_option\s*\(\s*(\w+)\s+(\w+)\s+((?:\"(?:[^\"\\]|\\.)*\"|[^\"()])*?)\)", re.S
)
_CACHE_SET_RE = re.compile(r"\bset\s*\(\s*(\w+)\s+\"?([^\s\")]+)\"?\s+CACHE\b", re.S)
_INCLUDE_RE = re.compile(r"\binclude\s*\(\s*([^)\s]+)\s*\)")


def cmake_options(text: str) -> list[dict]:
    """``config_option(Name C_NAME "doc" DEFAULT ON …)`` declarations."""
    out = []
    for match in _CONFIG_OPTION_RE.finditer(text):
        body = match.group(3)
        default = re.search(r"\bDEFAULT\s+(\w+)", body)
        out.append(
            {
                "name": match.group(1),
                "c_name": "CONFIG_" + match.group(2),
                "default": default.group(1).upper() if default else None,
                "depends": bool(re.search(r"\bDEPENDS\b", body)),
                "line": text.count("\n", 0, match.start()) + 1,
            }
        )
    return out


def cmake_cache(text: str) -> dict[str, tuple[str, int]]:
    return {
        match.group(1): (match.group(2), text.count("\n", 0, match.start()) + 1)
        for match in _CACHE_SET_RE.finditer(text)
    }


def cmake_includes(text: str) -> list[str]:
    return _INCLUDE_RE.findall(text)


def cmake_truth(value: str) -> bool | None:
    upper = value.upper()
    if upper in ("ON", "TRUE", "YES", "1", "Y"):
        return True
    if upper in ("OFF", "FALSE", "NO", "0", "N", ""):
        return False
    return None


# ---------------------------------------------------------------------------
# C default macros
# ---------------------------------------------------------------------------

_DEFAULT_MACRO_RE = re.compile(
    r"^[ \t]*#[ \t]*ifndef[ \t]+(\w+)[ \t]*\n(?:[ \t]*\n)*"
    r"[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+(\S[^\n]*)\n",
    re.M,
)
_DEFINE_RE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+(\S[^\n]*)$", re.M)


def default_macros(text: str) -> list[tuple[str, str, int]]:
    """``#ifndef X`` / ``#define X value``: a setting a project may override."""
    out = []
    for match in _DEFAULT_MACRO_RE.finditer(text):
        if match.group(1) != match.group(2):
            continue
        value = match.group(3).split("/*", 1)[0].split("//", 1)[0].strip()
        if value:
            out.append((match.group(1), value, text.count("\n", 0, match.start()) + 2))
    return out


def defined_macros(text: str) -> dict[str, tuple[str, int]]:
    out: dict[str, tuple[str, int]] = {}
    for match in _DEFINE_RE.finditer(text):
        value = match.group(2).split("/*", 1)[0].split("//", 1)[0].strip()
        out[match.group(1)] = (value, text.count("\n", 0, match.start()) + 1)
    return out


def macro_truth(value: str) -> bool | None:
    """On or off when the value is a plain number or boolean word, else unknown."""
    cleaned = value.strip().strip("()").strip()
    cleaned = re.sub(r"^\(\s*\w+\s*\)\s*", "", cleaned)  # a leading cast
    cleaned = re.sub(r"[uUlL]+$", "", cleaned)
    if re.fullmatch(r"0[xX][0-9a-fA-F]+", cleaned):
        return int(cleaned, 16) != 0
    if re.fullmatch(r"\d+", cleaned):  # decimal, or octal as C writes it: 01000
        return cleaned.strip("0") != ""
    if cleaned in ("pdTRUE", "true", "TRUE"):
        return True
    if cleaned in ("pdFALSE", "false", "FALSE"):
        return False
    return None
