"""A log of every tool call, so an examiner can show what the AI looked at.

One JSON line per call. Each line holds the hash of the previous one, so a line that is
edited, removed or reordered later is detected by verify(). Removing the *last* lines can only
be detected if you noted the final hash elsewhere (for example in your report).
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path

GENESIS = "0" * 64


def _digest(entry: dict) -> str:
    return hashlib.sha256(json.dumps(entry, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


class AuditLog:
    def __init__(self, directory: Path | None) -> None:
        self._lock = threading.Lock()
        self._previous = GENESIS
        self.path: Path | None = None
        if directory:
            directory.mkdir(parents=True, exist_ok=True)
            # One file per server process: two AI clients never write to the same chain.
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
            self.path = directory / f"audit-{stamp}-{os.getpid()}.jsonl"

    def record(self, tool: str, arguments: dict, case: str | None, outcome: str, result: str) -> None:
        if self.path is None:
            return
        with self._lock:
            entry = {
                "time": datetime.now(UTC).isoformat(),
                "tool": tool,
                "arguments": arguments,
                "case": case,
                "outcome": outcome,
                "result_sha256": hashlib.sha256(result.encode("utf-8", "replace")).hexdigest(),
                "previous": self._previous,
            }
            entry["hash"] = _digest(entry)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._previous = entry["hash"]


def verify(path: Path) -> tuple[bool, str]:
    previous, count = GENESIS, 0
    with path.open(encoding="utf-8") as fh:
        for number, line in enumerate(fh, 1):
            try:
                entry = json.loads(line)
                claimed = entry.pop("hash")
            except (ValueError, KeyError, AttributeError):
                return False, f"line {number} is not a valid audit entry"
            if entry.get("previous") != previous or _digest(entry) != claimed:
                return False, f"the chain is broken at line {number}"
            previous, count = claimed, number
    return True, f"{count} entries, chain intact, final hash {previous}"
