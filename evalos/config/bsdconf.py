"""BSD config(8): machine description files, option declarations, file lists.

Three kinds of file, recognised by content:

machine file   ``options FOO`` / ``device bar`` lines describing one kernel
               (``GENERIC``). Includes are followed; a ``DEFAULTS`` file in the
               same directory is read first, as config(8) does. An option a
               machine file does not mention is off.
options list   one declared option per line with the header it is written to
               (``KASAN  opt_global.h``), or ``defflag`` / ``defparam`` /
               ``defopt`` lines inside a file list.
file list      which source files are built, each under a condition over
               option and attribute names (``file kern/subr_asan.c kasan`` or
               ``kern/subr_asan.c optional kasan``).

Attribute names in file lists are lower-case; the options that provide them
are written upper-case in machine files. Matching is case-insensitive, as in
config(8).

A machine file also includes whole subsystems by name: ``pseudo-device bpf``,
``file-system NFS``. Such a line is something a person configuring the kernel
can remove, so the name on it is an option like any other, with its state
looked up the same way. A hardware attachment (``wd0 at ata?``) is not: it
describes the machine, and is used only to tell which files are built. Nor is
a ``device`` line of the dialect that writes drivers and subsystems alike
with that keyword: nearly all of them are drivers, and the format does not
tell the two apart.

That dialect's config(8) does give every ``device foo`` line an option of its
own, ``DEV_FOO``, which code tests where an options list declares it
(``DEV_BPF  opt_bpf.h``). So a ``device`` line sets that option, and
``nodevice`` takes it away, exactly as an ``options`` line would.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .cond import TRUE, UNKNOWN, Cond, all_of, any_of, negate, sym

_MACHINE_RE = re.compile(
    r"^\s*(options?|device|pseudo-device|machine|ident|maxusers|cpu|makeoptions?)\s+\S", re.M
)
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# Lines of a machine file that include a subsystem by name.
SUBSYSTEM_KEYWORDS = ("pseudo-device", "file-system")
# How a file list declares what such a line may name.
_SUBSYSTEM_DECLARATIONS = {
    "defpseudo": "pseudo-device",
    "defpseudodev": "pseudo-device",
    "pseudo-device": "pseudo-device",
    "deffs": "file-system",
}
_SUBSYSTEM_LINE_RE = re.compile(r"^\s*(#+)?\s*(pseudo-device|file-system)\s+(\S.*)$")
# The option a ``device foo`` line defines, and the lines that set or drop it.
DEVICE_OPTION_PREFIX = "DEV_"
_DEVICE_LINE_RE = re.compile(r"^\s*(?:device|devices|nodevice|nodevices)\s+([^#]+)")
_SUBSYSTEM_OFF_RE = re.compile(r"^\s*#+(pseudo-device|file-system)\s")
# Words that end the condition of a file-list entry.
_FILE_TAIL = (
    "needs-flag",
    "needs-count",
    "compile-with",
    "no-obj",
    "no-implicit-rule",
    "dependency",
    "clean",
    "before-depend",
    "local",
    "obj-prefix",
    "warning",
    "no-ctfconvert",
    "profiling-routine",
)


def looks_like_machine_file(text: str) -> bool:
    return len(_MACHINE_RE.findall(text[:40000])) >= 3


@dataclass
class Machine:
    """What a machine file, with its includes, turns on."""

    enabled: dict[str, tuple[str, int]] = field(default_factory=dict)  # lower name -> (file, line)
    standard: set[str] = field(default_factory=set)  # selected unconditionally, not a switch
    commented: dict[str, tuple[str, int]] = field(default_factory=dict)
    removed: dict[str, tuple[str, int]] = field(default_factory=dict)
    names: dict[str, str] = field(default_factory=dict)  # lower -> as written
    # Subsystems named on their own line, included or commented out:
    # lower name -> (keyword, name as written).
    subsystems: dict[str, tuple[str, str]] = field(default_factory=dict)
    files: list[str] = field(default_factory=list)

    def state(self, name: str) -> tuple[bool, str]:
        key = name.lower()
        if key in self.enabled:
            path, line = self.enabled[key]
            return True, f"set in {path}:{line}"
        if key in self.removed:
            path, line = self.removed[key]
            return False, f"removed in {path}:{line}"
        if key in self.commented:
            path, line = self.commented[key]
            return False, f"commented out in {path}:{line}"
        return False, "not in the baseline machine file"


def read_machine(root: Path, path: Path, label: str, machine: Machine | None = None) -> Machine:
    """Read a machine file and everything it includes.

    ``root`` bounds where includes may resolve (the tree); ``label`` is how the
    file is named in provenance strings.
    """
    machine = machine or Machine()
    seen = {entry for entry in machine.files}
    if label in seen or not path.is_file():
        return machine
    machine.files.append(label)
    defaults = path.parent / "DEFAULTS"
    if path.name != "DEFAULTS" and defaults.is_file():
        read_machine(root, defaults, _relabel(label, "DEFAULTS"), machine)
    for number, raw in enumerate(path.read_text(errors="replace").splitlines(), start=1):
        commented = raw.lstrip().startswith("#")
        # "#options FOO  # why" is an option left out; the trailing remark is prose.
        body = raw.lstrip().lstrip("#") if commented else raw
        body = body.split("#", 1)[0].strip()
        if not body:
            continue
        fields = body.replace('"', " ").split()
        keyword = fields[0]
        if keyword == "no" and len(fields) > 2 and fields[1] in ("options", "option"):
            if not commented:
                for name in _option_names(fields[2:]):
                    _remove(machine, name, label, number)
            continue
        if keyword in ("nooptions", "nooption", "rmoption", "rmoptions"):
            if not commented:
                for name in _option_names(fields[1:]):
                    _remove(machine, name, label, number)
            continue
        if keyword in ("nodevice", "nodevices"):
            if not commented:
                for name in _device_names(fields[1:]):
                    _remove(machine, name, label, number)
                    _remove(machine, device_option(name), label, number)
            continue
        if keyword == "no" and len(fields) > 2 and fields[1] in SUBSYSTEM_KEYWORDS:
            if not commented and "at" not in fields[2:]:
                for name in _subsystem_names(fields[1], fields[2:]):
                    _remove(machine, name, label, number)
            continue
        if keyword == "include" and len(fields) > 1 and not commented:
            target = _resolve_include(root, path, fields[1])
            if target is not None:
                read_machine(root, target, _label(root, target, fields[1]), machine)
            continue
        if keyword in ("option", "options"):
            for name in _option_names(fields[1:]):
                key = name.lower()
                machine.names.setdefault(key, name)
                if commented:
                    machine.commented.setdefault(key, (label, number))
                else:
                    machine.enabled[key] = (label, number)
                    machine.removed.pop(key, None)
            continue
        if keyword in SUBSYSTEM_KEYWORDS:
            # "#pseudo-device foo" is a subsystem left out; "# file-system
            # options follow" is prose.
            if commented and not _SUBSYSTEM_OFF_RE.match(raw):
                continue
            for name in _subsystem_names(keyword, fields[1:]):
                machine.subsystems.setdefault(name.lower(), (keyword, name))
                if commented:
                    machine.commented.setdefault(name.lower(), (label, number))
                else:  # under its full name too: a unit number is not always one
                    machine.enabled.setdefault(name.lower(), (label, number))
        if commented:
            continue
        if keyword in ("device", "devices") and (names := _device_names(fields[1:])):
            # The dialect without unit numbers: the name is the attribute as
            # written, and the line defines the option DEV_<NAME>.
            for name in names:
                machine.enabled.setdefault(name.lower(), (label, number))
                machine.enabled[device_option(name).lower()] = (label, number)
                machine.removed.pop(device_option(name).lower(), None)
        if keyword in ("device", "pseudo-device") and len(fields) > 1:
            if "disable" in fields[2:]:
                continue
            name = re.sub(r"[0-9*?]+$", "", fields[1])
            if name:
                machine.enabled.setdefault(name.lower(), (label, number))
        elif len(fields) >= 3 and fields[1] == "at":
            if "disable" in fields[2:]:
                continue
            name = re.sub(r"[0-9*?]+$", "", fields[0])
            if name:
                machine.enabled.setdefault(name.lower(), (label, number))
        elif keyword in ("file-system", "select") and len(fields) > 1:
            for name in _NAME_RE.findall(" ".join(fields[1:])):
                machine.enabled.setdefault(name.lower(), (label, number))
                if keyword == "select":
                    machine.standard.add(name.lower())
    return machine


def _option_names(fields: list[str]) -> list[str]:
    """Names on an ``options`` line. Options are written in capitals; anything
    else after the keyword is prose from a comment."""
    out = []
    for item in " ".join(fields).split(","):
        match = _NAME_RE.match(item.strip())
        if match and re.fullmatch(r"[A-Z][A-Z0-9_]*", match.group(0)):
            out.append(match.group(0))
        elif match and not out:
            return []
    return out


def _subsystem_names(keyword: str, fields: list[str]) -> list[str]:
    """Names on a line that includes subsystems: one pseudo-device, optionally
    with a count; one or more file systems, separated by commas."""
    if not fields or "disable" in fields[1:]:
        return []
    if keyword == "file-system":
        names = [item.strip() for item in " ".join(fields).split(",")]
        return names if all(_NAME_RE.fullmatch(name) for name in names) else []
    name = fields[0]
    rest = fields[1:]
    if not _NAME_RE.fullmatch(name) or len(rest) > 1 or any(not item.isdigit() for item in rest):
        return []
    return [name]


def device_option(name: str) -> str:
    """The option config(8) defines for ``device <name>``."""
    return DEVICE_OPTION_PREFIX + name.upper()


def _device_names(fields: list[str]) -> list[str]:
    """Names on a ``device`` line of the dialect that has no unit numbers and
    no attachments: one name, or several separated by commas."""
    names = [item.strip() for item in " ".join(fields).split(",")]
    return names if names and all(_NAME_RE.fullmatch(name) for name in names) else []


def device_options_on_line(text: str) -> list[str]:
    """Options that a ``device`` or ``nodevice`` line of a machine file sets or drops."""
    match = _DEVICE_LINE_RE.match(text)
    if not match:
        return []
    return [device_option(name) for name in _device_names(match.group(1).replace('"', " ").split())]


def subsystems_on_line(text: str) -> list[str]:
    """Subsystems a line of a machine file includes or leaves commented out."""
    match = _SUBSYSTEM_LINE_RE.match(text)
    if not match or (match.group(1) and not _SUBSYSTEM_OFF_RE.match(text)):
        return []
    fields = match.group(3).split("#", 1)[0].replace('"', " ").split()
    return _subsystem_names(match.group(2), fields)


def subsystems_declared_on_line(text: str) -> list[str]:
    """Subsystems a line of a file list declares (``defpseudo bpf: ifnet``)."""
    fields = text.split("#", 1)[0].split()
    if len(fields) < 2 or fields[0] not in _SUBSYSTEM_DECLARATIONS:
        return []
    if fields[0] == "deffs":
        return [item for item in fields[1:] if _NAME_RE.fullmatch(item)]
    name = fields[1].rstrip(":")
    return [name] if _NAME_RE.fullmatch(name) else []


def _remove(machine: Machine, name: str, label: str, number: int) -> None:
    machine.enabled.pop(name.lower(), None)
    machine.removed[name.lower()] = (label, number)


def _label(root: Path, target: Path, written: str) -> str:
    try:
        return target.relative_to(root).as_posix()
    except ValueError:
        return written.rsplit("/", 1)[-1]


def _relabel(label: str, target: str) -> str:
    base = label.rsplit("/", 1)[0] if "/" in label else ""
    name = target.rsplit("/", 1)[-1]
    return f"{base}/{name}" if base else name


def _resolve_include(root: Path, including: Path, target: str) -> Path | None:
    """Includes resolve against the including file's directory, then against
    each ancestor inside the tree (config(8) uses the kernel source root)."""
    candidates = [including.parent / target]
    for ancestor in including.parents:
        candidates.append(ancestor / target)
        if ancestor == root:
            break
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


# ---------------------------------------------------------------------------
# Declarations and file lists
# ---------------------------------------------------------------------------


def is_file_list(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name == "files" or (name.startswith("files.") and not name.endswith((".c", ".h")))


def is_options_list(path: str) -> bool:
    parts = path.split("/")
    return len(parts) >= 2 and parts[-2] == "conf" and parts[-1].startswith("options")


def _joined(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    pending = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].rstrip()
        if not pending:
            start = number
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        out.append((start, pending + line))
        pending = ""
    return out


def read_options_list(path: str, text: str) -> dict[str, tuple[str, int]]:
    """``NAME  opt_header.h`` lines: declared options, by name."""
    out: dict[str, tuple[str, int]] = {}
    for number, line in _joined(text):
        fields = line.split()
        if fields and _NAME_RE.fullmatch(fields[0]) and (len(fields) == 1 or "." in fields[1]):
            out.setdefault(fields[0], (path, number))
    return out


def included_lists(text: str) -> list[str]:
    """Paths a file list includes (``include "external/bsd/drm2/files.drm"``),
    as written: relative to the kernel source root."""
    out = []
    for _, line in _joined(text):
        fields = line.replace('"', " ").split()
        if len(fields) >= 2 and fields[0] == "include" and "$" not in fields[1]:
            out.append(fields[1])
    return out


@dataclass
class FileList:
    declared: dict[str, tuple[str, int]] = field(default_factory=dict)
    conditions: dict[str, tuple[Cond, str, int]] = field(default_factory=dict)  # path -> cond
    # ``define kern: machdep, uvm``: what an attribute brings with it.
    depends: dict[str, set[str]] = field(default_factory=dict)
    # ``defpseudo bpf`` / ``deffs NFS``: subsystems a machine file may include,
    # lower name -> (keyword of the machine-file line, name as written, file, line).
    subsystems: dict[str, tuple[str, str, str, int]] = field(default_factory=dict)

    def closure(self, names: set[str]) -> set[str]:
        out = set(names)
        pending = list(names)
        while pending:
            for dep in self.depends.get(pending.pop(), ()):
                if dep not in out:
                    out.add(dep)
                    pending.append(dep)
        return out


def read_file_list(path: str, text: str, prefix: str, into: FileList) -> None:
    """Add one file list. ``prefix`` is the directory its entries are relative to."""
    for number, line in _joined(text):
        fields = line.split()
        if not fields:
            continue
        keyword = fields[0]
        if keyword in ("defflag", "defparam", "defopt"):
            names = [item for item in fields[1:] if not item.endswith(".h")]
            for item in names:
                name = item.split("=", 1)[0].rstrip(":,")
                if item.endswith(":") or item == ":":
                    into.declared.setdefault(name, (path, number))
                    break  # what follows the colon are dependencies
                if _NAME_RE.fullmatch(name):
                    into.declared.setdefault(name, (path, number))
            continue
        if keyword == "deffs":
            for item in fields[1:]:
                if _NAME_RE.fullmatch(item):
                    into.subsystems.setdefault(item.lower(), ("file-system", item, path, number))
            continue
        if keyword in ("define", "device", *_SUBSYSTEM_DECLARATIONS) and len(fields) >= 2:
            body = re.sub(r"\{[^}]*\}", "", line[len(keyword) :])
            name, _, deps = body.partition(":")
            written = name.strip().split()[0] if name.strip() else ""
            if written:
                into.depends.setdefault(written.lower(), set()).update(
                    item.strip().lower() for item in deps.split(",") if item.strip()
                )
                if keyword in _SUBSYSTEM_DECLARATIONS and _NAME_RE.fullmatch(written):
                    into.subsystems.setdefault(
                        written.lower(), (_SUBSYSTEM_DECLARATIONS[keyword], written, path, number)
                    )
            continue
        if keyword == "file" and len(fields) >= 2:
            target, rest = fields[1], fields[2:]
            condition = _file_condition(rest)
        elif len(fields) >= 2 and fields[1] in ("optional", "standard", "mandatory"):
            target = fields[0]
            condition = TRUE if fields[1] != "optional" else _file_condition(fields[2:])
        else:
            continue
        if "$" in target:
            continue
        full = f"{prefix}/{target}" if prefix else target
        into.conditions[full] = (condition, path, number)


def _file_condition(fields: list[str]) -> Cond:
    kept: list[str] = []
    for item in fields:
        if item in _FILE_TAIL:
            break
        kept.append(item)
    if not kept:
        return TRUE
    text = " ".join(kept).replace("(", " ( ").replace(")", " ) ")
    text = text.replace("|", " | ").replace("&", " & ").replace("!", " ! ")
    tokens = text.split()
    position = 0

    def parse_or() -> Cond:
        nonlocal position
        parts = [parse_and()]
        while position < len(tokens) and tokens[position] == "|":
            position += 1
            parts.append(parse_and())
        return any_of(parts)

    def parse_and() -> Cond:
        nonlocal position
        parts = [parse_atom()]
        while position < len(tokens) and tokens[position] not in ("|", ")"):
            if tokens[position] == "&":
                position += 1
                continue
            parts.append(parse_atom())
        return all_of(parts)

    def parse_atom() -> Cond:
        nonlocal position
        if position >= len(tokens):
            return UNKNOWN
        token = tokens[position]
        position += 1
        if token == "(":
            inner = parse_or()
            position += 1
            return inner
        if token == "!":
            return negate(parse_atom())
        return sym(token.lower())

    try:
        return parse_or()
    except IndexError:
        return UNKNOWN


_MANUAL_RE = re.compile(r"^\.It Cd options?\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)


def is_options_manual(path: str) -> bool:
    return path.rsplit("/", 1)[-1] == "options.4"


def read_options_manual(path: str, text: str) -> dict[str, tuple[str, int]]:
    """Options documented in an ``options(4)`` page: the only declaration some
    trees have."""
    out: dict[str, tuple[str, int]] = {}
    for match in _MANUAL_RE.finditer(text):
        out.setdefault(match.group(1), (path, text.count("\n", 0, match.start()) + 1))
    return out
