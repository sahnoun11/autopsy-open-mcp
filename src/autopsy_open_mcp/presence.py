"""How the desktop app knows that an AI is really connected.

Every running server keeps a small file up to date in ~/.autopsy-open-mcp/sessions. A session counts as live while
its file is fresh, so a crashed server turns the lamp off by itself. The files hold no case data.
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

HEARTBEAT = 2.0
FRESH = 8.0


def sessions_dir() -> Path:
    return Path.home() / ".autopsy-open-mcp" / "sessions"


def _patiently(action: Callable[[], Any]) -> Any:
    """Windows refuses access while the window, the server or an antivirus has the file open: try for 0.2 s."""
    for _ in range(40):
        try:
            return action()
        except PermissionError:
            time.sleep(0.005)
    return action()


@dataclass(frozen=True)
class Session:
    client: str  # id given with --client, or empty
    reported_name: str  # what the AI app calls itself
    connected: bool  # False until the AI has sent its first message
    last_tool: str
    last_tool_time: float


class Presence:
    def __init__(self, client: str) -> None:
        self._state: dict[str, Any] = {"client": client, "name": "", "connected": False, "tool": "", "tool_time": 0.0}
        self._path = sessions_dir() / f"{os.getpid()}-{time.time_ns()}.json"
        self._lock = threading.Lock()
        self._stop = threading.Event()

    def __enter__(self) -> Presence:
        sessions_dir().mkdir(parents=True, exist_ok=True)
        self._write()
        threading.Thread(target=self._beat, daemon=True).start()
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        with self._lock, contextlib.suppress(OSError):
            self._path.unlink(missing_ok=True)

    def _beat(self) -> None:
        while not self._stop.wait(HEARTBEAT):
            self._write()

    def _write(self) -> None:
        # Showing a lamp must never stop the server, for example when the disk is full.
        with self._lock, contextlib.suppress(OSError):
            if not self._stop.is_set():
                temporary = self._path.with_suffix(".tmp")
                temporary.write_text(json.dumps(self._state), encoding="utf-8")
                _patiently(lambda: os.replace(temporary, self._path))

    async def middleware(self, ctx: Any, call_next: Any) -> Any:
        """Seen by the MCP server for each message from the AI."""
        params = ctx.params if isinstance(ctx.params, dict) else {}
        if ctx.method == "initialize":
            self._state["name"] = str((params.get("clientInfo") or {}).get("name", ""))[:80]
        if ctx.method == "tools/call":
            self._state.update(tool=str(params.get("name", ""))[:80], tool_time=time.time())
        changed = not self._state["connected"] or ctx.method in ("initialize", "tools/call")
        self._state["connected"] = True
        if changed:
            self._write()
        return await call_next(ctx)


def live_sessions() -> list[Session]:
    found = []
    now = time.time()
    for path in sessions_dir().glob("*.json"):
        try:
            age = now - path.stat().st_mtime
            if age > 3600:
                path.unlink()  # left behind by a server that was killed
            elif age <= FRESH:
                s = json.loads(_patiently(partial(path.read_text, encoding="utf-8")))
                found.append(Session(s["client"], s["name"], s["connected"], s["tool"], s["tool_time"]))
        except (OSError, ValueError, KeyError):
            continue
    return found
