"""Kconfig: which symbols exist, who can set them, and what they default to.

The index is built by a line-oriented reader of every Kconfig file, without
following ``source`` statements: a symbol's definition does not depend on how
the files are stitched together, only its position in menus does, and that is
not needed here. What is needed:

* whether a user can set the symbol at all (it has a prompt) — a symbol
  without one is an internal capability flag, not a switch;
* its declared defaults and dependencies, to answer "on or off when nothing
  sets it";
* which symbol a given line of a Kconfig file belongs to.

Evaluation of defaults is deliberately small. It handles the forms hardening
options actually use (``default y``, ``default y if X``, ``def_bool``,
``depends on``, ``select``, choice defaults) and answers "unknown" for the
rest. Toolchain probes (``$(cc-option,…)`` and friends) are taken as passing:
the baseline is assumed to be built with a toolchain that supports what it
enables.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .cond import FALSE, TRUE, UNKNOWN, Cond, Truth, all_of, and3, any_of, negate, sym

PREFIX = "CONFIG_"
_ENTRY_RE = re.compile(r"^\s*(config|menuconfig)\s+([A-Za-z0-9_]+)\s*$")
_TYPE_RE = re.compile(r"^\s*(bool|tristate|int|hex|string)\b\s*(.*)$")
_DEF_RE = re.compile(r"^\s*(def_bool|def_tristate)\s+(.*)$")
_KEYWORDS = (
    "config",
    "menuconfig",
    "choice",
    "endchoice",
    "menu",
    "endmenu",
    "if",
    "endif",
    "source",
    "osource",
    "rsource",
    "orsource",
    "comment",
    "mainmenu",
)
# Macros that probe the toolchain; see the module docstring.
_TOOLCHAIN_MACROS = (
    "cc-option",
    "ld-option",
    "as-instr",
    "as-option",
    "rustc-option",
    "success",
    "cc-option-bit",
    "m32-flag",
    "m64-flag",
)
_TOKEN_RE = re.compile(
    r"\s*(?:(\$\((?:[^()]|\([^()]*\))*\))|(\"[^\"]*\"|'[^']*')|([A-Za-z0-9_.\-]+)"
    r"|(&&|\|\||!=|<=|>=|[!()=<>]))"
)


_IF_RE = re.compile(r"\s+if\s+")


def is_kconfig_file(path: str) -> bool:
    return path.rsplit("/", 1)[-1].startswith("Kconfig")


@dataclass
class Definition:
    path: str
    line: int
    end: int
    kind: str | None = None
    prompt: bool = False
    text: str = ""
    defaults: list[tuple[str, str | None, int]] = field(default_factory=list)
    depends: list[str] = field(default_factory=list)
    choice: int | None = None


@dataclass
class Symbol:
    name: str
    definitions: list[Definition] = field(default_factory=list)

    @property
    def settable(self) -> bool:
        return any(definition.prompt for definition in self.definitions)


@dataclass
class Choice:
    members: list[str] = field(default_factory=list)
    defaults: list[tuple[str, str | None]] = field(default_factory=list)
    optional: bool = False
    depends: list[str] = field(default_factory=list)


class Index:
    """Symbols of a set of Kconfig files and a small evaluator over them."""

    def __init__(self) -> None:
        self.symbols: dict[str, Symbol] = {}
        self.selectors: dict[str, list[tuple[str, str | None]]] = {}
        self.choices: list[Choice] = []
        self._spans: dict[str, list[tuple[int, int, str]]] = {}

    # -- reading ----------------------------------------------------------

    def add_file(self, path: str, text: str) -> None:
        lines = _logical_lines(text)
        context: list[tuple[str, list[str]]] = []  # ("if"|"menu"|"choice", conditions)
        choice_stack: list[int] = []
        current: Definition | None = None
        current_name = ""
        head: str | None = None  # "choice" or "menu" while reading its own attributes
        help_indent: int | None = None

        def close(end: int) -> None:
            nonlocal current
            if current is not None:
                current.end = end
                self._spans.setdefault(path, []).append((current.line, end, current_name))
                current = None

        for number, raw in lines:
            stripped = raw.strip()
            indent = len(raw) - len(raw.lstrip())
            if help_indent is not None:
                if not stripped or indent > help_indent:
                    continue
                help_indent = None
            if not stripped or stripped.startswith("#"):
                continue
            word = stripped.split(None, 1)[0]
            if word in _KEYWORDS:
                close(number - 1)
                head = None
                entry = _ENTRY_RE.match(raw)
                if entry:
                    current_name = entry.group(2)
                    inherited = [cond for _, conds in context for cond in conds]
                    created = Definition(path, number, number, depends=inherited)
                    if choice_stack:
                        created.choice = choice_stack[-1]
                        self.choices[choice_stack[-1]].members.append(current_name)
                    symbol = self.symbols.setdefault(current_name, Symbol(current_name))
                    symbol.definitions.append(created)
                    current = created
                elif word == "if":
                    context.append(("if", [stripped[2:].strip()]))
                elif word == "endif":
                    _pop(context, "if")
                elif word == "menu":
                    context.append(("menu", []))
                    head = "menu"
                elif word == "endmenu":
                    _pop(context, "menu")
                elif word == "choice":
                    self.choices.append(Choice())
                    choice_stack.append(len(self.choices) - 1)
                    context.append(("choice", []))
                    head = "choice"
                elif word == "endchoice":
                    _pop(context, "choice")
                    if choice_stack:
                        choice_stack.pop()
                continue
            if word in ("help", "---help---"):
                help_indent = indent
                continue
            if current is None:
                if head and context:
                    if word == "depends" and stripped.startswith("depends on"):
                        context[-1][1].append(stripped[len("depends on") :].strip())
                        if head == "choice" and choice_stack:
                            self.choices[choice_stack[-1]].depends.append(context[-1][1][-1])
                    elif head == "choice" and choice_stack:
                        if word == "default":
                            value, cond = _split_if(stripped[len("default") :])
                            self.choices[choice_stack[-1]].defaults.append((value, cond))
                        elif word == "optional":
                            self.choices[choice_stack[-1]].optional = True
                continue
            self._attribute(current, current_name, stripped, number)
        close(lines[-1][0] if lines else 0)

    def _attribute(self, definition: Definition, name: str, text: str, number: int) -> None:
        match = _TYPE_RE.match(text)
        if match:
            definition.kind = match.group(1)
            rest = match.group(2).strip()
            if rest.startswith(('"', "'")):
                definition.prompt = True
                definition.text = text
            return
        match = _DEF_RE.match(text)
        if match:
            definition.kind = "bool" if match.group(1) == "def_bool" else "tristate"
            value, cond = _split_if(match.group(2))
            definition.defaults.append((value, cond, number))
            return
        word = text.split(None, 1)[0]
        rest = text[len(word) :].strip()
        if word == "prompt":
            definition.prompt = True
            definition.text = definition.text or text
        elif word == "default":
            value, cond = _split_if(rest)
            definition.defaults.append((value, cond, number))
        elif word == "depends" and rest.startswith("on"):
            definition.depends.append(rest[2:].strip())
        elif word == "select":
            target, cond = _split_if(rest)
            condition = _join([name, cond]) if cond else name
            self.selectors.setdefault(target.strip(), []).append((name, condition))

    # -- lookups ------------------------------------------------------------

    def symbol_at(self, path: str, line: int) -> str | None:
        for start, end, name in self._spans.get(path, ()):
            if start <= line <= end:
                return name
        return None

    def declared(self, name: str) -> Definition | None:
        symbol = self.symbols.get(name)
        if symbol is None:
            return None
        for definition in symbol.definitions:
            if definition.prompt:
                return definition
        return symbol.definitions[0]

    # -- evaluation -----------------------------------------------------------

    def evaluator(self, explicit: dict[str, Truth]) -> Callable[[str], tuple[Truth, str]]:
        """Return ``value(name) -> (truth, why)`` given explicitly set symbols.

        ``explicit`` holds what baseline fragments set; everything else falls
        back on declared defaults, dependencies and ``select``.
        """
        memo: dict[str, tuple[Truth, str]] = {}
        active: set[str] = set()

        def truth(name: str) -> Truth:
            return value(name)[0]

        def expression(text: str | None) -> Truth:
            if not text:
                return True
            return parse_expression(text).evaluate(truth)

        def value(name: str) -> tuple[Truth, str]:
            if name in ("y", "m"):
                return True, "constant"
            if name == "n":
                return False, "constant"
            if name in explicit:
                return explicit[name], "set in the baseline"
            if name in memo:
                return memo[name]
            if name in active:  # dependency cycle: do not guess
                return None, "circular"
            symbol = self.symbols.get(name)
            if symbol is None:
                return False, "not defined in this tree"
            active.add(name)
            result = compute(symbol)
            active.discard(name)
            memo[name] = result
            return result

        def compute(symbol: Symbol) -> tuple[Truth, str]:
            selected = None
            for selector, condition in self.selectors.get(symbol.name, ()):
                state = expression(condition)
                if state is True:
                    return True, f"selected by {selector}"
                if state is None:
                    selected = selector
            outcomes: list[tuple[Truth, str]] = []
            for definition in symbol.definitions:
                dependency = and3(expression(item) for item in definition.depends)
                if dependency is False:
                    continue
                if definition.choice is not None:
                    chosen = self._chosen(definition.choice, expression, truth)
                    if chosen is not None:
                        picked = chosen == symbol.name
                        outcomes.append((and3([dependency, picked]), f"choice default is {chosen}"))
                        continue
                found: tuple[Truth, str] | None = None
                unknown_before = False
                for text, cond, number in definition.defaults:
                    applies = expression(cond)
                    if applies is False:
                        continue
                    if applies is None:
                        unknown_before = True
                        continue
                    state = _default_truth(text, truth)
                    where = f"declared default {text} ({definition.path}:{number})"
                    found = (None if unknown_before else and3([dependency, state]), where)
                    break
                if found is None:
                    found = (
                        None if unknown_before else False,
                        f"no default applies ({definition.path}:{definition.line})",
                    )
                outcomes.append(found)
            if not outcomes:
                state: Truth = False
                why = "dependencies not met"
            else:
                state, why = outcomes[0]
                for other, other_why in outcomes[1:]:
                    if state is not True and other is True:
                        state, why = other, other_why
            if state is not True and selected is not None:
                return None, f"may be selected by {selected}"
            return state, why

        return value

    def _chosen(
        self,
        choice_id: int,
        expression: Callable[[str | None], Truth],
        truth: Callable[[str], Truth],
    ) -> str | None:
        """The member a choice picks when nothing sets it, or None if unknown."""
        choice = self.choices[choice_id]
        if choice.optional and not choice.defaults:
            return ""  # an optional choice with no default selects nothing
        for value, cond in choice.defaults:
            applies = expression(cond)
            if applies is True:
                return value.strip()
            if applies is None:
                return None
        for member in choice.members:
            definition = self.declared(member)
            if definition is None:
                continue
            state = and3(expression(item) for item in definition.depends)
            if state is True:
                return member
            if state is None:
                return None
        return ""


def _pop(context: list[tuple[str, list[str]]], kind: str) -> None:
    for position in range(len(context) - 1, -1, -1):
        if context[position][0] == kind:
            del context[position:]
            return


def _join(parts: Iterable[str | None]) -> str:
    return " && ".join(f"({part})" for part in parts if part)


def _split_if(text: str) -> tuple[str, str | None]:
    """Split ``VALUE if COND`` outside quotes and macros."""
    depth = 0
    quote = ""
    for position, char in enumerate(text):
        if quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif depth == 0 and char.isspace():
            match = _IF_RE.match(text, position)
            if match:
                return text[:position].strip(), text[match.end() :].strip()
    return text.strip(), None


def _logical_lines(text: str) -> list[tuple[int, str]]:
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


def _default_truth(text: str, truth: Callable[[str], Truth]) -> Truth:
    text = text.strip()
    if re.fullmatch(r'"[^"]*"', text):
        inner = text.strip('"')
        return bool(inner) and inner not in ("n", "0")
    if re.fullmatch(r"(0[xX][0-9a-fA-F]+|-?\d+)", text):
        return int(text, 0) != 0
    return parse_expression(text).evaluate(truth)


class _Parser:
    def __init__(self, text: str) -> None:
        self.tokens: list[tuple[str, str]] = []
        position = 0
        self.bad = False
        while position < len(text):
            match = _TOKEN_RE.match(text, position)
            if not match:
                self.bad = bool(text[position:].strip())
                break
            macro, quoted, word, operator = match.groups()
            if macro is not None:
                self.tokens.append(("macro", macro))
            elif quoted is not None:
                self.tokens.append(("str", quoted[1:-1]))
            elif word is not None:
                self.tokens.append(("word", word))
            else:
                self.tokens.append(("op", operator))
            position = match.end()
        self.position = 0

    def _peek(self) -> tuple[str, str] | None:
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def _accept(self, value: str) -> bool:
        if self._peek() == ("op", value):
            self.position += 1
            return True
        return False

    def parse(self) -> Cond:
        if self.bad or not self.tokens:
            return UNKNOWN if self.bad else TRUE
        try:
            result = self._or()
        except IndexError:
            return UNKNOWN
        return result if self.position == len(self.tokens) else UNKNOWN

    def _or(self) -> Cond:
        parts = [self._and()]
        while self._accept("||"):
            parts.append(self._and())
        return any_of(parts)

    def _and(self) -> Cond:
        parts = [self._unary()]
        while self._accept("&&"):
            parts.append(self._unary())
        return all_of(parts)

    def _unary(self) -> Cond:
        if self._accept("!"):
            return negate(self._unary())
        if self._accept("("):
            inner = self._or()
            self._accept(")")
            return inner
        left = self._operand()
        token = self._peek()
        if token is not None and token[0] == "op" and token[1] in ("=", "!=", "<", ">", "<=", ">="):
            self.position += 1
            right = self._operand()
            return _compare(left, token[1], right)
        return _as_cond(left)

    def _operand(self) -> tuple[str, str]:
        token = self.tokens[self.position]
        self.position += 1
        return token


def _as_cond(token: tuple[str, str]) -> Cond:
    kind, value = token
    if kind == "macro":
        name = value[2:-1].split(",", 1)[0].strip()
        return TRUE if name in _TOOLCHAIN_MACROS else UNKNOWN
    if kind == "str":
        return TRUE if value and value not in ("n", "0") else FALSE
    if kind == "word":
        if value in ("y", "m"):
            return TRUE
        if value == "n":
            return FALSE
        if re.fullmatch(r"(0[xX][0-9a-fA-F]+|\d+)", value):
            return TRUE if int(value, 0) else FALSE
        return sym(value)
    return UNKNOWN


def _compare(left: tuple[str, str], operator: str, right: tuple[str, str]) -> Cond:
    """``A = y``, ``A != n`` and the like; anything numeric is unknown."""
    if operator not in ("=", "!="):
        return UNKNOWN
    constants = {"y": True, "m": True, "n": False}
    for first, second in ((left, right), (right, left)):
        if second[0] == "word" and second[1] in constants and first[0] == "word":
            cond = _as_cond(first)
            wanted = constants[second[1]]
            positive = cond if wanted else negate(cond)
            return positive if operator == "=" else negate(positive)
    return UNKNOWN


def parse_expression(text: str) -> Cond:
    return _Parser(text).parse()


# ---------------------------------------------------------------------------
# Baseline files in .config syntax
# ---------------------------------------------------------------------------

_SET_RE = re.compile(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$")
_UNSET_RE = re.compile(r"^#\s*(CONFIG_[A-Za-z0-9_]+) is not set")
# A file listing this many symbols states every one it leaves off: a symbol it
# does not mention is off, not "whatever the default is".
FULL_CONFIG_ENTRIES = 1000


def parse_dotconfig(text: str) -> dict[str, tuple[str | None, int]]:
    """Map symbol name (without prefix) to ``(value or None if unset, line)``."""
    out: dict[str, tuple[str | None, int]] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        match = _SET_RE.match(line)
        if match:
            out[match.group(1)[len(PREFIX) :]] = (match.group(2).strip().strip('"'), number)
            continue
        match = _UNSET_RE.match(line)
        if match:
            out[match.group(1)[len(PREFIX) :]] = (None, number)
    return out


def looks_like_dotconfig(text: str) -> bool:
    head = text[:20000]
    return bool(
        re.search(r"^(CONFIG_[A-Za-z0-9_]+=|# CONFIG_[A-Za-z0-9_]+ is not set)", head, re.M)
    )


def value_truth(value: str | None) -> bool:
    return value is not None and value not in ("n", "0", "")
