"""Which code in a tree is the evaluated kernel: what its build lists say.

Two questions, both answered from BSD config(8) file lists, the build lists
that name every file.

*Where is the kernel?* A tree may hold a whole system: the kernel in one
directory, user programs and libraries beside it. The directory that holds
the kernel's master file list (``conf/files``) is the kernel's; the list's
entries are relative to it. A tree whose master list sits at the root is all
kernel.

*Which third-party code is part of the kernel?*

A tree keeps third-party code apart (``external/``, ``contrib/``, ``vendor/`` …).
Most of it is userland, tools or firmware, and the search leaves it alone. Some
of it is compiled into the kernel: the kernel's own build lists name the files.
Those files are searched with the rest of the kernel and rank after the
kernel's own code.

Only build lists that name every file are read: BSD config(8) file lists
(``file external/bsd/drm2/dist/drm/drm_ioctl.c drmkms``) and the lists they
include. A list inside third-party code counts once a list outside it
includes it.

A build list never names a header: a header is compiled into whatever
includes it. So the third-party files that the compiled ones include, directly
or through one another, are part of the kernel too (``vendored_included``):
an inline function is implemented in its header. They are searched and are in
the evaluated target like the files that include them.

Nothing here names an operating system.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Sequence
from pathlib import Path

from .. import probes
from . import bsdconf

# A master file list names the kernel's files; a stray file called "files"
# in a directory called "conf" does not.
MASTER_LIST_ENTRIES = 20


def kernel_roots(repo: Path, files: Sequence[str], profile: probes.Profile) -> tuple[str, ...]:
    """Directories that hold the kernel when the tree holds more than the
    kernel: empty when no master file list is found or one is at the root."""
    roots = []
    for path in files:
        if path != "conf/files" and not path.endswith("/conf/files"):
            continue
        if profile.ignored(path):
            continue
        try:
            text = (repo / path).read_bytes().decode("utf-8", "replace")
        except OSError:
            continue
        entries = bsdconf.FileList()
        bsdconf.read_file_list(path, text, "", entries)
        if len(entries.conditions) < MASTER_LIST_ENTRIES:
            continue
        if path == "conf/files":
            return ()
        roots.append(path[: -len("/conf/files")])
    roots.sort()
    return tuple(root for root in roots if not any(root.startswith(other + "/") for other in roots))


def vendored_built(repo: Path, files: Sequence[str], profile: probes.Profile) -> frozenset[str]:
    """Files in third-party directories that the kernel's build lists compile,
    and the lists in such directories that say so."""
    tracked = set(files)
    roots = sorted(
        {path[: -len("/conf/files")] for path in files if path.endswith("/conf/files")},
        key=len,
        reverse=True,
    )
    roots += [""] if "conf/files" in tracked else []
    built: set[str] = set()

    def never(path: str) -> bool:  # tests, samples, toolchains: whatever lists them
        return any(pattern.search(path) for pattern in profile.ignore)

    pending = [path for path in files if bsdconf.is_file_list(path) and not profile.ignored(path)]
    seen: set[str] = set()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        try:
            text = (repo / path).read_bytes().decode("utf-8", "replace")
        except OSError:
            continue
        prefix = next((root for root in roots if path.startswith(root)), "")
        entries = bsdconf.FileList()
        bsdconf.read_file_list(path, text, prefix, entries)
        included = [
            f"{prefix}/{target}" if prefix else target for target in bsdconf.included_lists(text)
        ]
        included = [target for target in included if target in tracked and not never(target)]
        pending.extend(included)
        for target in (*entries.conditions, *included):
            if target in tracked and not never(target) and profile.is_vendored(target):
                built.add(target)
    return frozenset(built)


_INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"\n]+)[>"]', re.MULTILINE)


def _shared_dirs(first: str, second: str) -> int:
    """How many leading directories two paths have in common."""
    count = 0
    for one, two in zip(first.split("/")[:-1], second.split("/")[:-1], strict=False):
        if one != two:
            break
        count += 1
    return count


def vendored_included(repo: Path, files: Sequence[str], profile: probes.Profile) -> frozenset[str]:
    """Files in third-party directories that the compiled third-party files
    include, directly or through one another.

    An include is looked up as a compiler would, as far as the tree alone
    says: beside the including file first, then as the tail of a path among
    the third-party files, nearest the including file. Which directories a
    build searches is not known. So an include that could mean several files
    equally near is not followed: a package that carries the same header for
    several systems compiles one of them, and the tree does not say which.
    """

    def never(path: str) -> bool:
        return any(pattern.search(path) for pattern in profile.ignore)

    tracked = set(files)
    candidates = {
        path
        for path in files
        if profile.is_vendored(path)
        and path not in profile.built
        and not never(path)
        and not profile.is_userland(path)
    }
    by_name: dict[str, list[str]] = {}
    for path in sorted(candidates):
        by_name.setdefault(path.rsplit("/", 1)[-1], []).append(path)

    def resolve(name: str, includer: str) -> list[str]:
        beside = posixpath.normpath(posixpath.join(posixpath.dirname(includer), name))
        if beside in tracked:
            return [beside] if beside in candidates else []
        if name.startswith("."):
            return []
        tails = [
            path for path in by_name.get(name.rsplit("/", 1)[-1], ()) if path.endswith("/" + name)
        ]
        nearest = max((_shared_dirs(includer, path) for path in tails), default=0)
        found = [path for path in tails if _shared_dirs(includer, path) == nearest]
        return found if len(found) == 1 else []

    included: set[str] = set()
    pending = sorted(path for path in profile.built if not bsdconf.is_file_list(path))
    while pending:
        path = pending.pop()
        try:
            text = (repo / path).read_bytes().decode("utf-8", "replace")
        except OSError:
            continue
        for name in _INCLUDE.findall(text):
            for target in resolve(name.strip(), path):
                if target not in included:
                    included.add(target)
                    pending.append(target)
    return frozenset(included)
