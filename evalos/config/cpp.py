"""C preprocessor conditionals: what a source line is compiled under.

A file is scanned once into, for every line, the stack of conditional frames
that enclose it; each frame is the chain of branches up to the one the line
sits in (``#if A`` … ``#elif B`` … ``#else``). Expressions are parsed into
three-valued conditions; nothing is evaluated with ``eval``.
"""

from __future__ import annotations

import re

from .cond import TRUE, UNKNOWN, Cond, all_of, any_of, negate, sym

DIRECTIVE_RE = re.compile(r"^\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b(.*)$")
_TOKEN_RE = re.compile(
    r"\s*(?:(\d[\w.]*)|([A-Za-z_]\w*)|(\|\||&&|==|!=|<=|>=|<<|>>|[!()<>,+\-*/%&|^~?:]))"
)
# Function-like macros whose single argument is tested for being enabled.
ENABLED_MACROS = frozenset({"IS_ENABLED", "IS_BUILTIN", "IS_MODULE", "IS_REACHABLE", "defined"})


def _tokens(text: str) -> list[tuple[str, str]]:
    text = re.sub(r"/\*.*?\*/", " ", text.split("//", 1)[0])
    out: list[tuple[str, str]] = []
    position = 0
    while position < len(text):
        match = _TOKEN_RE.match(text, position)
        if not match:
            if text[position:].strip():
                out.append(("bad", text[position:].strip()))
            break
        number, name, operator = match.groups()
        if number is not None:
            out.append(("num", number))
        elif name is not None:
            out.append(("name", name))
        else:
            out.append(("op", operator))
        position = match.end()
    return out


class _Parser:
    """Recursive descent over ``||``, ``&&``, ``!`` and parentheses.

    Anything arithmetic or relational is unknown unless it is a bare literal:
    option values are known here only as on or off.
    """

    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.tokens = tokens
        self.position = 0

    def _peek(self) -> tuple[str, str] | None:
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def _take(self) -> tuple[str, str]:
        token = self.tokens[self.position]
        self.position += 1
        return token

    def _accept(self, value: str) -> bool:
        token = self._peek()
        if token is not None and token == ("op", value):
            self.position += 1
            return True
        return False

    def parse(self) -> Cond:
        if any(kind == "bad" for kind, _ in self.tokens):
            return UNKNOWN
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
        left = self._primary()
        token = self._peek()
        # A comparison or arithmetic tail makes the whole operand unknown:
        # consume it up to the next logical operator at this depth.
        if token is not None and token[0] == "op" and token[1] not in ("||", "&&", ")", ","):
            depth = 0
            while (token := self._peek()) is not None:
                if token == ("op", "("):
                    depth += 1
                elif token == ("op", ")"):
                    if depth == 0:
                        break
                    depth -= 1
                elif depth == 0 and token in (("op", "||"), ("op", "&&")):
                    break
                self.position += 1
            return UNKNOWN
        return left

    def _primary(self) -> Cond:
        kind, value = self._take()
        if kind == "op" and value == "(":
            inner = self._or()
            self._accept(")")
            return inner
        if kind == "num":
            try:
                return TRUE if int(re.sub(r"[uUlL]+$", "", value), 0) else negate(TRUE)
            except ValueError:
                return UNKNOWN
        if kind != "name":
            return UNKNOWN
        if value in ENABLED_MACROS:
            if self._accept("("):
                _, name = self._take()
                self._accept(")")
            else:  # ``defined NAME``
                _, name = self._take()
            return sym(name)
        if self._accept("("):  # some other function-like macro
            depth = 1
            while depth and self._peek() is not None:
                _, token = self._take()
                depth += (token == "(") - (token == ")")
            return UNKNOWN
        return sym(value)


def parse_expression(text: str) -> Cond:
    return _Parser(_tokens(text)).parse()


def _branch(kind: str, rest: str) -> Cond:
    rest = rest.strip()
    if kind in ("ifdef", "ifndef"):
        match = re.match(r"([A-Za-z_]\w*)", rest)
        if not match:
            return UNKNOWN
        return sym(match.group(1)) if kind == "ifdef" else negate(sym(match.group(1)))
    if kind == "else":
        return TRUE
    return parse_expression(rest)


def line_conditions(text: str) -> list[Cond]:
    """For every line of ``text`` (index 0 = line 1), the condition it is compiled under."""
    out: list[Cond] = []
    # Each frame: (conditions of earlier branches, condition of the current one).
    stack: list[tuple[list[Cond], Cond]] = []
    pending = ""
    for raw in text.splitlines():
        line = pending + raw
        if line.rstrip().endswith("\\") and DIRECTIVE_RE.match(line):
            pending = line.rstrip()[:-1] + " "
            out.append(_current(stack))
            continue
        pending = ""
        match = DIRECTIVE_RE.match(line)
        if match:
            kind, rest = match.groups()
            if kind in ("if", "ifdef", "ifndef"):
                out.append(_current(stack))  # the directive belongs to the outer region
                stack.append(([], _branch(kind, rest)))
                continue
            if kind in ("elif", "else") and stack:
                earlier, current = stack[-1]
                stack[-1] = ([*earlier, current], _branch("if" if kind == "elif" else kind, rest))
                out.append(_current(stack[:-1]))
                continue
            if kind == "endif" and stack:
                stack.pop()
        out.append(_current(stack))
    return out


def _current(stack: list[tuple[list[Cond], Cond]]) -> Cond:
    parts: list[Cond] = []
    for earlier, current in stack:
        if earlier:
            parts.append(negate(any_of(earlier)))
        parts.append(current)
    return all_of(parts)
