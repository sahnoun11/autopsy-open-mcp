"""Settings, from environment variables or, for the choices made in the desktop app, from a small file."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path


class UserError(Exception):
    """An expected problem whose message is safe and useful to show to the AI client."""


def settings_file() -> Path:
    return Path.home() / ".autopsy-open-mcp" / "settings.json"


def load_settings() -> dict:
    """Which cases the AI may see, as chosen in the desktop app. An unreadable file must not widen access."""
    path = settings_file()
    if not path.is_file():
        return {"cases_dirs": [], "use_recent": True}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {"cases_dirs": [str(d) for d in data["cases_dirs"]], "use_recent": data["use_recent"] is True}
    except (OSError, ValueError, KeyError, TypeError):
        return {"cases_dirs": [], "use_recent": False}


def save_settings(cases_dirs: list[str], use_recent: bool) -> None:
    path = settings_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"cases_dirs": cases_dirs, "use_recent": use_recent}, indent=2), encoding="utf-8")
    os.replace(temporary, path)


def _dirs(name: str) -> list[Path]:
    raw = os.environ.get(name, "")
    return [Path(p.strip()).expanduser().resolve() for p in raw.split(os.pathsep) if p.strip()]


def _dir(name: str) -> Path | None:
    found = _dirs(name)
    return found[0] if found else None


@dataclass(frozen=True)
class Config:
    cases_dirs: list[Path] = field(default_factory=list)
    use_recent: bool = True
    evidence_dirs: list[Path] = field(default_factory=list)
    allow_ingest: bool = False
    export_dir: Path | None = None
    audit_dir: Path | None = None
    autopsy_bin: Path | None = None
    query_timeout: float = 45.0

    @classmethod
    def from_env(cls) -> Config:
        audit = os.environ.get("AUTOPSY_MCP_AUDIT_DIR", "").strip()
        if audit.lower() == "off":
            audit_dir = None
        else:
            audit_dir = Path(audit).expanduser() if audit else Path.home() / ".autopsy-open-mcp" / "audit"
        settings = load_settings()
        recent = os.environ.get("AUTOPSY_MCP_USE_RECENT")
        return cls(
            cases_dirs=_dirs("AUTOPSY_MCP_CASES_DIRS") or [Path(d).resolve() for d in settings["cases_dirs"]],
            use_recent=settings["use_recent"] if recent is None else recent != "0",
            evidence_dirs=_dirs("AUTOPSY_MCP_EVIDENCE_DIRS"),
            allow_ingest=os.environ.get("AUTOPSY_MCP_ALLOW_INGEST", "0") == "1",
            export_dir=_dir("AUTOPSY_MCP_EXPORT_DIR"),
            audit_dir=audit_dir,
            autopsy_bin=_dir("AUTOPSY_MCP_AUTOPSY_BIN"),
            query_timeout=float(os.environ.get("AUTOPSY_MCP_QUERY_TIMEOUT", "45")),
        )


def autopsy_user_dir() -> Path:
    """Where Autopsy keeps its own settings on this platform."""
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA", Path.home() / "AppData/Roaming")) / "autopsy" / "dev"
    if sys.platform == "darwin":
        return Path.home() / "Library/Application Support/autopsy/dev"
    return Path.home() / ".autopsy" / "dev"
