"""Baseline file with an HMAC, so an intruder cannot quietly update it."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .baseline import Entry


class TamperedError(Exception):
    """The baseline does not match its signature."""


def _sign(body: dict, key: bytes) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def save(path: Path, root: Path, exclude: list[str], entries: dict[str, Entry], key: bytes) -> None:
    body = {"root": str(root.resolve()), "exclude": exclude,
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "entries": {p: asdict(e) for p, e in entries.items()}}
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps({"body": body, "hmac": _sign(body, key)}), encoding="utf-8")
    os.replace(temporary, path)  # Atomic: a crash never leaves half a baseline.


def load(path: Path, key: bytes) -> tuple[Path, list[str], dict[str, Entry]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        body, signature = data["body"], str(data["hmac"])
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise TamperedError("baseline file is damaged") from exc
    if not hmac.compare_digest(signature, _sign(body, key)):
        raise TamperedError("baseline signature is invalid: wrong key, or the file was changed")
    return Path(body["root"]), body["exclude"], {p: Entry(**e) for p, e in body["entries"].items()}
