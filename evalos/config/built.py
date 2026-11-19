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
includes it. Headers are not compiled on their own and stay out. Nothing here
names an operating system.
"""

from __future__ import annotations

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
