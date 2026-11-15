"""Which third-party code is part of the evaluated kernel.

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
