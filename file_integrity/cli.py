"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from .baseline import compare, snapshot
from .store import TamperedError, load, save

KEY_VARIABLE = "FIM_KEY"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="file-integrity-monitor", description="Detect changed files.",
        epilog=f"The signing key is read from {KEY_VARIABLE}. Exit codes: 0 unchanged, 1 changes, 2 error, "
               "3 baseline tampered with.")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="record the current state")
    init.add_argument("root", type=Path)
    init.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    check = commands.add_parser("check", help="compare the current state with the baseline")
    check.add_argument("--json", action="store_true")
    for command in (init, check):
        command.add_argument("--baseline", type=Path, default=Path("baseline.json"))
    args = parser.parse_args(argv)

    key = os.environ.get(KEY_VARIABLE, "").encode()
    if len(key) < 16:
        print(f"error: set {KEY_VARIABLE} to at least 16 characters", file=sys.stderr)
        return 2

    try:
        if args.command == "init":
            if not args.root.is_dir():
                raise NotADirectoryError(f"{args.root} is not a directory")
            if args.baseline.resolve().is_relative_to(args.root.resolve()):
                raise ValueError("store the baseline outside the monitored directory")
            entries, unreadable = snapshot(args.root, args.exclude)
            save(args.baseline, args.root, args.exclude, entries, key)
            print(f"recorded {len(entries)} files")
            changes = []
        else:
            root, exclude, old = load(args.baseline, key)
            if not root.is_dir():
                raise NotADirectoryError(f"{root} no longer exists")
            new, unreadable = snapshot(root, exclude)
            changes = [c for c in compare(old, new) if c.path not in unreadable]
            if args.json:
                print(json.dumps([asdict(c) for c in changes], indent=2))
            else:
                for c in changes:
                    print(f"{c.kind.upper():<9} {c.path}  {c.detail}".rstrip())
                print(f"{len(changes)} change(s) in {len(new)} files")
    except TamperedError as exc:
        print(f"ALERT: {exc}", file=sys.stderr)
        return 3
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for path in unreadable:
        print(f"warning: could not read {path}", file=sys.stderr)
    return int(bool(changes))
