"""One answer per tree to: what options are there, how is each set in the
evaluated baseline, and which of them does this line depend on.

``ConfigFacts`` reads the tree once. The baseline is whatever files the run
names: a ``.config`` or fragment, a BSD machine file, a CMake cache script, a
Cargo manifest, a C configuration header. Each is recognised by content. An
option no baseline file mentions takes its declared default, except where the
format itself says otherwise (a full ``.config`` or a machine file states
everything that is on).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .. import probes
from . import bsdconf, buildcond, cpp, features, kconfig, knobs, rustcfg
from .cond import TRUE, Cond, Truth, all_of, any_of, dependence, needs

ON, OFF, UNKNOWN_STATE = "on", "off", "unknown"
C_SUFFIXES = (".c", ".h", ".S", ".s", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc", ".ld", ".lds")
_IDENT_RE = re.compile(r"[A-Za-z_]\w*")
_FEATURE_RE = re.compile(r'feature\s*=\s*"([^"]+)"')
MAX_DEFAULT_HEADERS = 4000


@dataclass(frozen=True)
class Option:
    key: str
    system: str
    settable: bool
    declared: str | None
    text: str
    default: str | None


@dataclass(frozen=True)
class State:
    state: str
    why: str

    @property
    def truth(self) -> Truth:
        return {ON: True, OFF: False}.get(self.state)


@dataclass(frozen=True)
class Guard:
    option: str
    polarity: int
    via: str


class ConfigFacts:
    def __init__(
        self,
        repo: Path,
        files: Sequence[str],
        profile: probes.Profile,
        baseline: Sequence[tuple[str, Path]] = (),
    ) -> None:
        self.repo = repo
        self.profile = profile
        self.files = [
            path
            for path in files
            if not profile.ignored(path) and profile.tier(path) in probes.IN_TARGET_TIERS
        ]
        self._present = set(files)
        self._text: dict[str, str] = {}
        self._options: dict[str, Option | None] = {}
        self._states: dict[str, State] = {}
        self._conditions: dict[str, list[Cond]] = {}
        self._settings: dict[str, list[knobs.Setting]] = {}

        # Kconfig
        self.kconfig = kconfig.Index()
        for path in self.files:
            if kconfig.is_kconfig_file(path):
                self.kconfig.add_file(path, self.text(path))
        self._kconfig_explicit: dict[str, tuple[str | None, str, int]] = {}
        self._kconfig_full: str | None = None

        # BSD config(8)
        self.machine: bsdconf.Machine | None = None
        self.bsd_declared: dict[str, tuple[str, int]] = {}
        self.file_list = bsdconf.FileList()
        roots = sorted({p[: -len("/conf/files")] for p in files if p.endswith("/conf/files")})
        roots += [""] if "conf/files" in self._present else []
        for path in files:
            if bsdconf.is_options_manual(path):  # documentation, outside the searched set
                for name, where in bsdconf.read_options_manual(path, self.text(path)).items():
                    self.bsd_declared.setdefault(name, where)
        for path in self.files:
            if bsdconf.is_options_list(path):
                self.bsd_declared.update(bsdconf.read_options_list(path, self.text(path)))
            elif bsdconf.is_file_list(path):
                prefix = next(
                    (r for r in sorted(roots, key=len, reverse=True) if path.startswith(r)), ""
                )
                bsdconf.read_file_list(path, self.text(path), prefix, self.file_list)
        self.bsd_declared.update(self.file_list.declared)
        self._bsd_names = {name.lower(): name for name in self.bsd_declared}
        self._subsystem_keys: set[str] = set()

        # Cargo
        self._manifests: dict[str, tuple[dict[str, list[str]], set[str], dict[str, int]]] = {}
        for path in self.files:
            if path.rsplit("/", 1)[-1] == "Cargo.toml":
                self._manifests[path] = features.cargo_features(self.text(path))
        self._cargo_requested: set[str] = set()

        # CMake option tables
        self._cmake: dict[str, dict] = {}
        self._cmake_c_names: dict[str, str] = {}
        for path in self.files:
            if buildcond.is_cmake(path) and "config_option" in self.text(path):
                for item in features.cmake_options(self.text(path)):
                    item["path"] = path
                    self._cmake.setdefault(item["name"], item)
                    self._cmake_c_names.setdefault(item["c_name"], item["name"])
        self._cmake_cache: dict[str, tuple[str, str, int]] = {}

        # C default macros: the configuration system of a tree that has no other
        self._macros: dict[str, tuple[str, str, int]] = {}
        self._macro_explicit: dict[str, tuple[str, str, int]] = {}
        other_systems = (
            self.kconfig.symbols or self.bsd_declared or self._cmake or self.file_list.conditions
        )
        if not other_systems:
            headers = [path for path in self.files if path.endswith(".h")][:MAX_DEFAULT_HEADERS]
            for path in headers:
                for name, value, line in features.default_macros(self.text(path)):
                    self._macros.setdefault(name, (value, path, line))

        self.baseline_kinds: dict[str, str] = {}
        for label, path in baseline:
            self._read_baseline(label, path)
        if self.machine is not None:
            # What the machine file turns on brings its attributes with it, and
            # whatever is selected unconditionally is part of every kernel.
            where = {name: self.machine.enabled[name] for name in self.machine.enabled}
            for name in self.file_list.closure(set(where)):
                self.machine.enabled.setdefault(
                    name, ("an attribute of what the baseline enables", 0)
                )
            self.machine.standard = self.file_list.closure(self.machine.standard)
        self._kconfig_value = self.kconfig.evaluator(
            {
                name: kconfig.value_truth(value)
                for name, (value, _, _) in self._kconfig_explicit.items()
            }
        )

    # -- reading ------------------------------------------------------------

    def text(self, path: str) -> str:
        if path not in self._text:
            try:
                self._text[path] = (self.repo / path).read_bytes().decode("utf-8", "replace")
            except OSError:
                self._text[path] = ""
        return self._text[path]

    def _read_baseline(self, label: str, path: Path) -> None:
        try:
            text = path.read_bytes().decode("utf-8", "replace")
        except OSError:
            self.baseline_kinds[label] = "unreadable"
            return
        name = path.name
        if name == "Cargo.toml":
            self.baseline_kinds[label] = "cargo manifest"
            self._cargo_requested |= features.cargo_requested(text)
            _, enabled, _ = features.cargo_features(text)
            self._cargo_requested |= enabled
        elif name.endswith(".cmake") or name == "CMakeCache.txt":
            self.baseline_kinds[label] = "cmake cache script"
            self._read_cmake_cache(label, path, text, set())
        elif kconfig.looks_like_dotconfig(text):
            entries = kconfig.parse_dotconfig(text)
            full = len(entries) >= kconfig.FULL_CONFIG_ENTRIES
            self.baseline_kinds[label] = "full configuration" if full else "configuration fragment"
            if full:
                self._kconfig_full = label
            for symbol, (value, line) in entries.items():
                self._kconfig_explicit[symbol] = (value, label, line)
        elif bsdconf.looks_like_machine_file(text):
            self.baseline_kinds[label] = "machine file"
            self.machine = bsdconf.read_machine(
                self.repo.resolve(), path.resolve(), label, self.machine
            )
        elif name.endswith(".h"):
            self.baseline_kinds[label] = "configuration header"
            for macro, (value, line) in features.defined_macros(text).items():
                self._macro_explicit[macro] = (value, label, line)
        else:
            self.baseline_kinds[label] = "unrecognised"

    def _read_cmake_cache(self, label: str, path: Path, text: str, seen: set[Path]) -> None:
        if path in seen:
            return
        seen.add(path)
        for target in features.cmake_includes(text):
            cleaned = re.sub(r"\$\{[^}]*\}/?", "", target).strip('"')
            for base in (path.parent, self.repo):
                candidate = base / cleaned
                if candidate.is_file():
                    self._read_cmake_cache(
                        f"{label.rsplit('/', 1)[0]}/{cleaned}" if "/" in label else cleaned,
                        candidate,
                        candidate.read_bytes().decode("utf-8", "replace"),
                        seen,
                    )
                    break
        for name, (value, line) in features.cmake_cache(text).items():
            self._cmake_cache[name] = (value, label, line)

    # -- options --------------------------------------------------------------

    def option(self, name: str, near: str | None = None) -> Option | None:
        """The option a name written in the tree refers to, if any.

        ``near`` is the file the name was seen in; a Cargo feature is looked up
        in the manifest of that file's crate.
        """
        if name.startswith(rustcfg.FEATURE):
            return self._cargo_option(name[len(rustcfg.FEATURE) :], near)
        if name not in self._options:
            self._options[name] = self._find(name)
        return self._options[name]

    def _find(self, name: str) -> Option | None:
        if name.startswith(kconfig.PREFIX):
            bare = name[len(kconfig.PREFIX) :]
            if bare.endswith("_MODULE") and bare[: -len("_MODULE")] in self.kconfig.symbols:
                bare = bare[: -len("_MODULE")]
            symbol = self.kconfig.symbols.get(bare)
            if symbol is not None:
                definition = self.kconfig.declared(bare)
                assert definition is not None
                default = definition.defaults[0][0] if definition.defaults else None
                return Option(
                    kconfig.PREFIX + bare,
                    "kconfig",
                    # A numeric or string symbol is a parameter, not a switch.
                    symbol.settable and definition.kind in (None, "bool", "tristate"),
                    f"{definition.path}:{definition.line}",
                    definition.text or f"config {bare}",
                    default,
                )
            if name in self._cmake_c_names:
                return self._find(self._cmake_c_names[name])
        if name in self._cmake:
            item = self._cmake[name]
            return Option(
                name,
                "cmake",
                True,
                f"{item['path']}:{item['line']}",
                f"config_option({name})",
                item["default"],
            )
        declared = self._bsd_names.get(name.lower())
        if declared is not None and name in (declared, declared.lower()):
            path, line = self.bsd_declared[declared]
            standard = self.machine is not None and declared.lower() in self.machine.standard
            return Option(
                declared, "bsd", not standard, f"{path}:{line}", f"option {declared}", None
            )
        if self.machine is not None:
            # Not every tree declares its options: one that a machine file sets
            # or lists commented out is an option all the same.
            written = self.machine.names.get(name.lower())
            if written == name:
                return Option(name, "bsd", True, None, f"option {name}", None)
        subsystem = self._subsystem(name)
        if subsystem is not None:
            # A subsystem a machine file includes by name is switched by that
            # line. The name is written as on the line or, in a file list's
            # conditions, in lower case.
            keyword, written, declared = subsystem
            if name in (written, written.lower()):
                standard = self.machine is not None and written.lower() in self.machine.standard
                self._subsystem_keys.add(written)
                return Option(written, "bsd", not standard, declared, f"{keyword} {written}", None)
        if name in self._macros:
            value, path, line = self._macros[name]
            return Option(name, "cmacro", True, f"{path}:{line}", f"#define {name} {value}", value)
        return None

    def _subsystem(self, name: str) -> tuple[str, str, str | None] | None:
        """``(keyword, name as written, where declared)`` of a subsystem that a
        machine file includes with a line of its own, by any spelling of its name."""
        key = name.lower()
        listed = self.file_list.subsystems.get(key)
        in_machine = self.machine.subsystems.get(key) if self.machine is not None else None
        declared = f"{listed[2]}:{listed[3]}" if listed is not None else None
        if in_machine is not None:
            return (*in_machine, declared)
        if listed is not None:
            return listed[0], listed[1], declared
        return None

    def _cargo_option(self, feature: str, near: str | None) -> Option | None:
        manifest = self._manifest_for(near) if near else None
        candidates = [manifest] if manifest else sorted(self._manifests)
        for path in candidates:
            if path is None:
                continue
            known, _, lines = self._manifests[path]
            if feature in known:
                return Option(
                    rustcfg.FEATURE + feature,
                    "cargo",
                    True,
                    f"{path}:{lines.get(feature, 1)}",
                    f'feature "{feature}"',
                    None,
                )
        return None

    def _manifest_for(self, path: str) -> str | None:
        parts = path.split("/")
        for depth in range(len(parts) - 1, -1, -1):
            candidate = "/".join([*parts[:depth], "Cargo.toml"])
            if candidate in self._manifests:
                return candidate
        return None

    # -- state ----------------------------------------------------------------

    def state(self, option: Option) -> State:
        if option.key not in self._states:
            self._states[option.key] = self._state(option)
        return self._states[option.key]

    def _state(self, option: Option) -> State:
        if option.system == "kconfig":
            bare = option.key[len(kconfig.PREFIX) :]
            if bare in self._kconfig_explicit:
                value, label, line = self._kconfig_explicit[bare]
                if kconfig.value_truth(value):
                    return State(ON, f"{option.key}={value} in {label}:{line}")
                return State(OFF, f"not set in {label}:{line}")
            if self._kconfig_full is not None:
                return State(OFF, f"absent from {self._kconfig_full}, a full configuration")
            truth, why = self._kconfig_value(bare)
            return State(_word(truth), why)
        if option.system == "cmake":
            if option.key in self._cmake_cache:
                value, label, line = self._cmake_cache[option.key]
                return State(
                    _word(features.cmake_truth(value)), f"set to {value} in {label}:{line}"
                )
            default = self._cmake[option.key]["default"]
            if default is None:
                return State(UNKNOWN_STATE, "no declared default")
            return State(_word(features.cmake_truth(default)), f"declared default {default}")
        if option.system == "bsd":
            if self.machine is None:
                return State(UNKNOWN_STATE, "no baseline machine file was given")
            on, why = self.machine.state(option.key)
            return State(ON if on else OFF, why)
        if option.system == "cargo":
            feature = option.key[len(rustcfg.FEATURE) :]
            manifest = (option.declared or "").rsplit(":", 1)[0]
            _, enabled, _ = self._manifests.get(manifest, ({}, set(), {}))
            if feature in enabled:
                return State(ON, f"a default feature of {manifest}")
            if feature in self._cargo_requested:
                return State(ON, "requested by the baseline manifest")
            return State(OFF, f"not a default feature of {manifest}")
        if option.system == "cmacro":
            if option.key in self._macro_explicit:
                value, label, line = self._macro_explicit[option.key]
                return State(
                    _word(features.macro_truth(value)), f"defined as {value} in {label}:{line}"
                )
            value = option.default or ""
            return State(_word(features.macro_truth(value)), f"default {value} ({option.declared})")
        return State(UNKNOWN_STATE, "unrecognised option system")

    def truth(self, name: str, near: str | None = None) -> Truth:
        option = self.option(name, near)
        return None if option is None else self.state(option).truth

    def _attribute_truth(self, name: str) -> Truth:
        """Truth of a lower-case name in a BSD file-list condition."""
        if self.machine is not None and name in self.machine.enabled:
            return True
        declared = self._bsd_names.get(name)
        known = declared is not None or self._subsystem(name) is not None
        if known or (self.machine is not None and name in self.machine.names):
            return False if self.machine is not None else None
        return None

    # -- guards ---------------------------------------------------------------

    def _line_conditions(self, path: str) -> list[Cond]:
        if path not in self._conditions:
            text = self.text(path)
            if path.endswith(".rs"):
                self._conditions[path] = rustcfg.line_conditions(text)
            elif buildcond.is_make_like(path) or buildcond.is_cmake(path):
                count = len(text.splitlines())
                self._conditions[path] = [
                    buildcond.line_condition(path, text, number) for number in range(1, count + 1)
                ]
            elif path.endswith(C_SUFFIXES):
                self._conditions[path] = cpp.line_conditions(text)
            else:
                self._conditions[path] = []
        return self._conditions[path]

    def file_condition(self, path: str) -> tuple[Cond, str] | None:
        """The build rule a source file is compiled under, if one is found."""
        listed = self.file_list.conditions.get(path)
        if listed is not None:
            cond, where, line = listed
            return cond, f"{where}:{line}"
        if path.endswith((".h", ".hpp", ".hh", ".inc")) or "/" not in path:
            return None
        directory, name = path.rsplit("/", 1)
        stem = name.rsplit(".", 1)[0]
        parts: list[Cond] = []
        where = ""
        for _ in range(buildcond.MAX_CHAIN):
            rules: list[tuple[Cond, int]] = []
            build_path = ""
            for candidate in buildcond.BUILD_NAMES:
                build_path = f"{directory}/{candidate}" if directory else candidate
                if build_path in self._present:
                    rules = buildcond.object_conditions(build_path, self.text(build_path), stem)
                    if rules:
                        break
            if not rules:
                break
            where = where or f"{build_path}:{rules[0][1]}"
            parts.append(any_of(cond for cond, _ in rules))
            if not directory:
                break
            directory, _, last = directory.rpartition("/")
            stem = last + "/"
        if not parts:
            return None
        return all_of(part for part in parts if part != TRUE), where

    def guards(self, path: str, lines: Sequence[int]) -> list[Guard]:
        """Options that decide whether these lines of a file are compiled."""
        found: dict[str, Guard] = {}

        def collect(cond: Cond, via: str, lookup) -> None:
            # Compiled in the baseline: the options whose flip alone would
            # remove it. Not compiled: the options standing in its way.
            if cond.evaluate(lookup) is False:
                signs = dict(sorted(needs(cond, True, lookup)))
            else:
                signs = {name: dependence(cond, name, lookup) for name in sorted(cond.names())}
            for name, sign in signs.items():
                option = self.option(name, path) or self._attribute_option(name)
                if option is not None and sign and option.key not in found:
                    found[option.key] = Guard(option.key, sign, via)

        conditions = self._line_conditions(path)
        kind = (
            "build file" if buildcond.is_make_like(path) or buildcond.is_cmake(path) else "source"
        )
        for number in lines:
            if 1 <= number <= len(conditions):
                collect(conditions[number - 1], kind, lambda name: self.truth(name, path))
        rule = self.file_condition(path)
        if rule is not None:
            cond, where = rule
            if path in self.file_list.conditions:
                collect(cond, f"build rule {where}", self._attribute_truth)
            else:
                collect(cond, f"build rule {where}", lambda name: self.truth(name, path))
        return list(found.values())

    def _attribute_option(self, name: str) -> Option | None:
        declared = self._bsd_names.get(name)
        if declared is not None:
            return self.option(declared)
        if self.machine is not None and name in self.machine.names:
            return self.option(self.machine.names[name])
        if self._subsystem(name) is not None:
            return self.option(name)
        return None

    # -- run-time settings ------------------------------------------------------

    def settings(self, path: str) -> list[knobs.Setting]:
        """Run-time settings a source file declares."""
        if path not in self._settings:
            code = path.endswith((*C_SUFFIXES, ".cc", ".inc")) and not kconfig.is_kconfig_file(path)
            self._settings[path] = knobs.settings(self.text(path)) if code else []
        return self._settings[path]

    def declares_options(self, path: str) -> bool:
        """Whether a file is one where options are declared or set."""
        name = path.rsplit("/", 1)[-1]
        return (
            kconfig.is_kconfig_file(path)
            or bsdconf.is_options_list(path)
            or name == "Cargo.toml"
            or (name.isupper() and "/conf/" in f"/{path}")
            or (buildcond.is_cmake(path) and "config_option" in self.text(path))
        )

    # -- options named on a line ----------------------------------------------

    def named(self, path: str, lines: Sequence[tuple[int, str]]) -> list[Option]:
        """Options a hit's lines declare or test by name."""
        out: dict[str, Option] = {}

        def add(option: Option | None) -> None:
            if option is not None:
                out.setdefault(option.key, option)

        if kconfig.is_kconfig_file(path):
            for number, _ in lines:
                symbol = self.kconfig.symbol_at(path, number)
                if symbol:
                    add(self.option(kconfig.PREFIX + symbol))
        config_like = (
            bsdconf.is_options_list(path)
            or bsdconf.is_file_list(path)
            or path.rsplit("/", 1)[-1].isupper()
        )
        # A subsystem is named only by the line that includes it or the line
        # that declares it: its name is an ordinary word everywhere else.
        in_machine = self.machine is not None and path in self.machine.files
        if in_machine:
            on_line = bsdconf.subsystems_on_line
        elif bsdconf.is_file_list(path):
            on_line = bsdconf.subsystems_declared_on_line
        else:
            on_line = None
        for _, text in lines:
            directive = bool(cpp.DIRECTIVE_RE.match(text))
            for feature in _FEATURE_RE.findall(text):
                add(self.option(rustcfg.FEATURE + feature, path))
            for name in on_line(text) if on_line else ():
                add(self.option(name))
            if in_machine:  # "device foo" sets DEV_FOO where that option is declared
                for name in bsdconf.device_options_on_line(text):
                    if name in self.bsd_declared:
                        add(self.option(name))
            for name in _IDENT_RE.findall(text):
                option = self.option(name, path)
                if option is None or option.key in self._subsystem_keys:
                    continue
                if option.system == "bsd" and not (directive or config_like):
                    continue  # an upper-case word in ordinary code is not an option
                add(option)
        return list(out.values())


def _word(truth: Truth) -> str:
    return {True: ON, False: OFF}.get(truth, UNKNOWN_STATE)
