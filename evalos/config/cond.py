"""Three-valued conditions over option names.

A condition is true, false or unknown (``None``) given what is known about the
options it mentions. Unknown is not "false": a header guard, a compiler
feature test or a devicetree macro is simply something this analysis cannot
see, and a line behind it may or may not be compiled.

Conditions are small immutable trees so that the same question — "does
flipping this one option change whether the line is compiled?" — can be asked
of a preprocessor stack, a build-file rule and a Kconfig dependency alike.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

Truth = bool | None
Lookup = Callable[[str], Truth]


def and3(values: Iterable[Truth]) -> Truth:
    unknown = False
    for value in values:
        if value is False:
            return False
        if value is None:
            unknown = True
    return None if unknown else True


def or3(values: Iterable[Truth]) -> Truth:
    unknown = False
    for value in values:
        if value is True:
            return True
        if value is None:
            unknown = True
    return None if unknown else False


def not3(value: Truth) -> Truth:
    return None if value is None else not value


@dataclass(frozen=True)
class Cond:
    """``op`` is one of sym, const, not, all, any."""

    op: str
    name: str = ""
    value: Truth = None
    parts: tuple[Cond, ...] = ()

    def evaluate(self, lookup: Lookup) -> Truth:
        if self.op == "sym":
            return lookup(self.name)
        if self.op == "const":
            return self.value
        if self.op == "not":
            return not3(self.parts[0].evaluate(lookup))
        if self.op == "all":
            return and3(part.evaluate(lookup) for part in self.parts)
        return or3(part.evaluate(lookup) for part in self.parts)

    def names(self) -> set[str]:
        if self.op == "sym":
            return {self.name}
        out: set[str] = set()
        for part in self.parts:
            out |= part.names()
        return out


TRUE = Cond("const", value=True)
FALSE = Cond("const", value=False)
UNKNOWN = Cond("const", value=None)


def sym(name: str) -> Cond:
    return Cond("sym", name=name)


def negate(cond: Cond) -> Cond:
    return Cond("not", parts=(cond,))


def all_of(parts: Iterable[Cond]) -> Cond:
    items = tuple(parts)
    if not items:
        return TRUE
    return items[0] if len(items) == 1 else Cond("all", parts=items)


def any_of(parts: Iterable[Cond]) -> Cond:
    items = tuple(parts)
    if not items:
        return FALSE
    return items[0] if len(items) == 1 else Cond("any", parts=items)


def _evaluate2(cond: Cond, lookup: Lookup, default: bool) -> bool:
    """Two-valued evaluation with everything unknown taken as ``default``."""
    if cond.op == "sym":
        value = lookup(cond.name)
        return default if value is None else value
    if cond.op == "const":
        return default if cond.value is None else cond.value
    if cond.op == "not":
        return not _evaluate2(cond.parts[0], lookup, default)
    if cond.op == "all":
        return all(_evaluate2(part, lookup, default) for part in cond.parts)
    return any(_evaluate2(part, lookup, default) for part in cond.parts)


def dependence(cond: Cond, name: str, lookup: Lookup) -> int:
    """How ``cond`` depends on one option, everything else as ``lookup`` says.

    Returns +1 when setting the option makes the condition true where clearing
    it makes it false, -1 for the opposite, 0 when flipping that option alone
    changes nothing. An option mentioned in a condition does not necessarily
    control it: in ``#if defined(A) && !defined(B)`` with A off, B is
    irrelevant.

    What is unknown (header guards, compiler tests) is tried both ways —
    all taken as false, then all as true — and the first world in which the
    option matters decides. Undefined-until-proven is the usual case for a
    macro this analysis does not know, so that world goes first.
    """

    def forced(value: bool) -> Lookup:
        return lambda other: value if other == name else lookup(other)

    for default in (False, True):
        high = _evaluate2(cond, forced(True), default)
        low = _evaluate2(cond, forced(False), default)
        if high != low:
            return 1 if high else -1
    return 0


def needs(cond: Cond, want: bool, lookup: Lookup) -> set[tuple[str, int]]:
    """Single-option changes that would move ``cond`` towards ``want``.

    Each element is ``(name, +1)`` for "set it" or ``(name, -1)`` for "clear
    it". Used when a condition is false in the baseline: the options standing
    in its way are the ones to report, and only those. In
    ``defined(A) && !defined(B)`` with both off, A is in the way and B is not.
    """
    if cond.op == "sym":
        value = lookup(cond.name)
        if value is None or value == want:
            return set()
        return {(cond.name, 1 if want else -1)}
    if cond.op == "const":
        return set()
    if cond.op == "not":
        return needs(cond.parts[0], not want, lookup)
    out: set[tuple[str, int]] = set()
    # "all" wanted true and "any" wanted false need every offending part
    # fixed; the other two cases are satisfied by any one part.
    every = (cond.op == "all") == want
    for part in cond.parts:
        if every and part.evaluate(lookup) is not (not want):
            continue
        out |= needs(part, want, lookup)
    return out
