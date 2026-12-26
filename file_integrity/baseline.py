"""Snapshots of a directory tree, and the comparison between two of them."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import stat
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Entry:
    kind: str  # file, link or other
    digest: str
    size: int
    mode: str
    owner: str


@dataclass(frozen=True)
class Change:
    kind: str  # added, removed, modified, metadata or moved
    path: str
    detail: str = ""


def hash_file(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else _hash(handle)


def _hash(handle) -> str:  # Python 3.10
    digest = hashlib.sha256()
    while chunk := handle.read(1 << 20):
        digest.update(chunk)
    return digest.hexdigest()


def describe(path: Path) -> Entry:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        # The target is recorded, not followed: swapping a link is a change in itself.
        kind, digest = "link", os.readlink(path)
    elif stat.S_ISREG(info.st_mode):
        kind, digest = "file", hash_file(path)
    else:
        kind, digest = "other", ""
    return Entry(kind, digest, info.st_size if kind == "file" else 0,
                 stat.filemode(info.st_mode), f"{info.st_uid}:{info.st_gid}")


def walk(root: Path, exclude: Iterable[str] = ()) -> Iterator[tuple[str, Path]]:
    patterns = tuple(exclude)

    def excluded(relative: str) -> bool:
        return any(fnmatch.fnmatch(relative, p) or fnmatch.fnmatch(relative.rsplit("/", 1)[-1], p) for p in patterns)

    for folder, directories, names in os.walk(root):
        base = Path(folder)
        links = [d for d in directories if (base / d).is_symlink()]
        directories[:] = sorted(d for d in directories if d not in links
                                and not excluded((base / d).relative_to(root).as_posix()))
        for name in sorted(names + links):
            relative = (base / name).relative_to(root).as_posix()
            if not excluded(relative):
                yield relative, base / name


def snapshot(root: Path, exclude: Iterable[str] = ()) -> tuple[dict[str, Entry], list[str]]:
    """Return the entries and the paths that could not be read."""
    entries: dict[str, Entry] = {}
    unreadable: list[str] = []
    for relative, path in walk(root, exclude):
        try:
            entries[relative] = describe(path)
        except OSError:
            unreadable.append(relative)
    return entries, unreadable


def compare(old: dict[str, Entry], new: dict[str, Entry]) -> list[Change]:
    changes: list[Change] = []
    added, removed = set(new) - set(old), set(old) - set(new)

    # Same content under a new name is one event, not a deletion plus a creation.
    by_digest = {old[p].digest: p for p in sorted(removed) if old[p].kind == "file" and old[p].size}
    for path in sorted(added):
        source = by_digest.pop(new[path].digest, None) if new[path].kind == "file" else None
        if source:
            removed.discard(source)
            changes.append(Change("moved", path, f"from {source}"))
        else:
            changes.append(Change("added", path, f"{new[path].size} bytes, {new[path].mode}"))
    changes += [Change("removed", path) for path in sorted(removed)]

    for path in sorted(set(old) & set(new)):
        before, after = old[path], new[path]
        if (before.kind, before.digest) != (after.kind, after.digest):
            changes.append(Change("modified", path, f"{before.size} -> {after.size} bytes"))
        differences = [f"{name} {getattr(before, name)} -> {getattr(after, name)}"
                       for name in ("mode", "owner") if getattr(before, name) != getattr(after, name)]
        if differences:
            changes.append(Change("metadata", path, ", ".join(differences)))
    return changes
