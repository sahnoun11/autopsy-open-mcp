"""Finding Autopsy cases and opening their database strictly read-only."""

from __future__ import annotations

import os
import re
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from .config import Config, UserError, autopsy_user_dir

DB_NAME = "autopsy.db"
SCHEMA_MAJOR = 9  # Autopsy 4.19 and later
MAX_DEPTH = 3


@dataclass(frozen=True)
class Case:
    name: str
    directory: Path

    @property
    def db_path(self) -> Path:
        return self.directory / DB_NAME

    @contextmanager
    def connect(self, timeout: float = 45.0) -> Iterator[sqlite3.Connection]:
        """One short-lived connection per call: SQLite itself refuses every write."""
        posix = self.db_path.as_posix()
        uri = "file:" + ("" if posix.startswith("/") else "/") + quote(posix, safe="/:") + "?mode=ro"
        con = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA query_only=ON")
            deadline = time.monotonic() + timeout
            con.set_progress_handler(lambda: int(time.monotonic() > deadline), 100_000)
            yield con
        except sqlite3.OperationalError as exc:
            text = str(exc)
            if "interrupted" in text:
                raise UserError(
                    f"The query took longer than {timeout:.0f}s. Narrow it down with more filters."
                ) from exc
            if "locked" in text or "busy" in text:
                raise UserError("Autopsy is writing to this case right now. Try again in a few seconds.") from exc
            raise UserError(f"Could not read the case database: {text}") from exc
        except sqlite3.DatabaseError as exc:
            raise UserError(f"The case database is damaged or is not an Autopsy case: {exc}") from exc
        finally:
            con.close()

    def check(self) -> None:
        with self.connect() as con:
            row = con.execute("SELECT schema_ver FROM tsk_db_info").fetchone()
        if row is None or row[0] != SCHEMA_MAJOR:
            raise UserError(
                f"Unsupported case schema {row[0] if row else '?'}; version {SCHEMA_MAJOR} is needed. "
                "Open the case once in Autopsy 4.19 or later to upgrade it (work on a copy)."
            )


def _recent_case_dirs() -> list[Path]:
    """Cases in Autopsy's own 'recent cases' menu (a Java .properties file)."""
    props = autopsy_user_dir() / "config" / "Case.properties"
    try:
        text = props.read_text(encoding="latin-1")
    except OSError:
        return []
    found = []
    for match in re.finditer(r"^LBL_RecentCase_Path\d+=(.+)$", text, re.MULTILINE):
        value = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), match[1].strip())
        value = re.sub(r"\\(.)", r"\1", value)
        found.append(Path(value).parent)
    return found


def _walk(root: Path, depth: int) -> Iterator[Path]:
    if (root / DB_NAME).is_file():
        yield root  # a case never contains another case
        return
    if depth == 0:
        return
    try:
        children = sorted(e.path for e in os.scandir(root) if e.is_dir(follow_symlinks=False))
    except OSError:
        return
    for child in children:
        yield from _walk(Path(child), depth - 1)


def discover(config: Config) -> list[Case]:
    candidates: list[Path] = []
    for root in config.cases_dirs:
        candidates += _walk(root, MAX_DEPTH)
    if config.use_recent:
        candidates += [d for d in _recent_case_dirs() if (d / DB_NAME).is_file()]
    unique = {os.path.normcase(d.resolve()): d.resolve() for d in candidates}
    return [Case(d.name, d) for d in unique.values()]


def resolve(config: Config, wanted: str) -> Case:
    """Match a case by name or path, but only among the discovered (allowed) ones."""
    cases = discover(config)
    path = Path(wanted).expanduser()
    if path.suffix.lower() == ".aut" or path.name.lower() == DB_NAME:
        path = path.parent
    hits = [c for c in cases if c.name.lower() == wanted.lower()]
    if not hits and path.is_absolute():
        key = os.path.normcase(path.resolve())
        hits = [c for c in cases if os.path.normcase(c.directory) == key]
    if len(hits) == 1:
        return hits[0]
    if hits:
        raise UserError("Several cases have this name, use the full path: " + "; ".join(str(c.directory) for c in hits))
    known = ", ".join(c.name for c in cases) or "none"
    raise UserError(
        f"Case '{wanted}' is not available. Available: {known}. "
        "The user can add its parent folder to AUTOPSY_MCP_CASES_DIRS."
    )
