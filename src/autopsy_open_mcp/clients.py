"""Finding AI apps on this computer and adding this server to their settings.

Rules for touching someone else's settings file: only our own entry changes, a backup is written first, the new file
replaces the old one in one step, and a file that cannot be parsed is left alone.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import sys
import tempfile
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import __version__
from .config import UserError

ENTRY = "autopsy-open"
BACKUP_SUFFIX = ".before-autopsy-open"


def _roaming() -> Path:
    """The folder where desktop apps keep their settings."""
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")


def _local() -> Path:
    return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")


def _claude_desktop() -> Path | None:
    """Claude Desktop has used several places on Windows, depending on version and installer."""
    folders = [_roaming() / "Claude"]
    if sys.platform == "win32":
        folders += _local().glob("Packages/Claude_*/LocalCache/Roaming/Claude")
        folders += _local().glob("Claude-Data/claude_*")
    files = [f / "claude_desktop_config.json" for f in folders if f.is_dir()]
    in_use = [f for f in files if f.is_file()]
    if in_use:
        return max(in_use, key=lambda f: f.stat().st_mtime)
    return files[-1] if files else None


def _if_dir(folder: Path, file: str) -> Path | None:
    return folder / file if folder.is_dir() else None


def _claude_code() -> Path | None:
    path = Path.home() / ".claude.json"
    return path if path.is_file() else None


def _antigravity() -> Path | None:
    gemini = Path.home() / ".gemini"
    if not (gemini / "antigravity").is_dir():
        return None
    return gemini / "config" / "mcp_config.json"


def _gemini_cli() -> Path | None:
    path = Path.home() / ".gemini" / "settings.json"
    return path if path.is_file() else None


@dataclass(frozen=True)
class AIClient:
    id: str
    name: str
    find: Callable[[], Path | None]
    key: str = "mcpServers"
    start_hint: str = "Close it completely and open it again."


CLIENTS = [
    AIClient(
        "claude-desktop", "Claude Desktop (chat)", _claude_desktop,
        start_hint="Quit Claude from the icon next to the clock, then open it again.",
    ),
    AIClient("claude-code", "Claude Code", _claude_code, start_hint="Start a new Claude Code session."),
    AIClient("codex", "OpenAI Codex", lambda: _if_dir(Path.home() / ".codex", "config.toml"), key="mcp_servers"),
    AIClient("vscode", "VS Code (Copilot)", lambda: _if_dir(_roaming() / "Code" / "User", "mcp.json"), key="servers",
             start_hint="In VS Code, open the chat in Agent mode and start the server if it asks."),
    AIClient("antigravity", "Google Antigravity", _antigravity),
    AIClient("gemini-cli", "Gemini CLI", _gemini_cli, start_hint="Start a new Gemini CLI session."),
    AIClient("cursor", "Cursor", lambda: _if_dir(Path.home() / ".cursor", "mcp.json")),
    AIClient("windsurf", "Windsurf", lambda: _if_dir(Path.home() / ".codeium" / "windsurf", "mcp_config.json")),
    AIClient("lmstudio", "LM Studio (local models)", lambda: _if_dir(Path.home() / ".lmstudio", "mcp.json")),
    AIClient("opencode", "opencode", lambda: _if_dir(Path.home() / ".config" / "opencode", "opencode.json"), key="mcp",
             start_hint="Start a new opencode session."),
]  # fmt: skip


def installed() -> list[AIClient]:
    return [c for c in CLIENTS if c.find() is not None]


# --- the command that AI apps run -------------------------------------------------------------


def frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def install_program() -> Path:
    """Copy the exe to a permanent place, so moving or deleting the download does not break the connection."""
    source = Path(sys.executable).resolve()
    if sys.platform == "darwin" and str(source).startswith(("/Volumes/", "/private/var/folders/")):
        raise UserError("Move the app to your Applications folder first, then open it from there.")
    if sys.platform != "win32":
        return source  # already installed by a package, together with the files next to it
    target = Path.home() / ".autopsy-open-mcp" / "bin" / f"autopsy-open-mcp-{__version__}{source.suffix}"
    if source == target.resolve():
        return target
    if target.is_file() and target.read_bytes() == source.read_bytes():
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(".new")
    shutil.copyfile(source, temporary)
    try:
        os.replace(temporary, target)
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        raise UserError("An AI app is using the older copy of this program. Close that AI app and try again.") from exc
    return target


def server_command(client_id: str, *, install: bool = True) -> list[str]:
    arguments = ["stdio", "--client", client_id]
    if frozen():
        return [str(install_program() if install else Path(sys.executable)), *arguments]
    return [sys.executable, "-m", "autopsy_open_mcp", *arguments]


# --- reading and writing settings files -------------------------------------------------------


def _parse(client: AIClient, text: str) -> dict:
    try:
        data = tomllib.loads(text) if client.id == "codex" else json.loads(text) if text.strip() else {}
    except ValueError as exc:
        raise UserError(f"The settings file of {client.name} has comments or errors, so it was not changed.") from exc
    if not isinstance(data, dict) or not isinstance(data.get(client.key, {}), dict):
        raise UserError(f"The settings file of {client.name} has an unexpected layout, so it was not changed.")
    return data


def _load(client: AIClient) -> tuple[Path, str, dict]:
    path = client.find()
    if path is None:
        raise UserError(f"{client.name} was not found on this computer.")
    path = path.resolve()  # keep symbolic links to dotfiles working
    try:
        text = path.read_text(encoding="utf-8-sig") if path.is_file() else ""
    except (OSError, UnicodeDecodeError) as exc:
        raise UserError(f"The settings file of {client.name} cannot be read: {exc}") from exc
    return path, text, _parse(client, text)


def _save(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        shutil.copy2(path, path.with_name(path.name + BACKUP_SUFFIX))
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=path.name, suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as out:
            out.write(text)
        os.replace(temporary, path)
    except OSError as exc:
        Path(temporary).unlink(missing_ok=True)
        raise UserError(f"Could not save {path}: {exc}") from exc


def _entry(client: AIClient, command: list[str]) -> dict:
    if client.id == "opencode":
        return {"type": "local", "command": command, "enabled": True}
    entry = {"command": command[0], "args": command[1:]}
    if client.id in ("vscode", "claude-code"):
        entry = {"type": "stdio", **entry}
    if client.id == "codex":
        entry["startup_timeout_sec"] = 60  # the single-file exe unpacks itself first
    return entry


def _toml_without_entry(text: str) -> str:
    """Remove our tables by text, because re-writing the whole file would lose the user's comments."""
    header = re.compile(r"^\s*\[+\s*([^\]]+?)\s*\]+\s*(?:#.*)?$")
    ours = re.compile(rf"""^mcp_servers\s*\.\s*["']?{re.escape(ENTRY)}["']?(?:\s*\..*)?$""")
    kept, skipping = [], False
    for line in text.splitlines(keepends=True):
        if match := header.match(line):
            skipping = bool(ours.match(match[1]))
        if not skipping:
            kept.append(line)
    return "".join(kept)


def _render(client: AIClient, text: str, data: dict, entry: dict | None) -> str:
    others = {k: v for k, v in data.get(client.key, {}).items() if k != ENTRY}
    wanted = {**data, client.key: {**others, **({ENTRY: entry} if entry else {})}}
    if client.id != "codex":
        return json.dumps(wanted, indent=2, ensure_ascii=False) + "\n"

    result = _toml_without_entry(text)
    if entry:
        # JSON strings, numbers and lists of strings are valid TOML
        lines = [f"{key} = {json.dumps(value, ensure_ascii=False)}" for key, value in entry.items()]
        result = (
            result.rstrip() + ("\n\n" if result.strip() else "") + "\n".join([f"[mcp_servers.{ENTRY}]", *lines, ""])
        )
    check = _parse(client, result)
    if (check.get(client.key) or {}) != wanted[client.key] or {**check, client.key: 0} != {**data, client.key: 0}:
        raise UserError("The Codex settings file has an unusual layout, so it was not changed.")
    return result


def is_added(client: AIClient) -> bool:
    """Entries made by hand or by version 0.1 do not say which AI they belong to: connecting again updates them."""
    return "--client" in json.dumps(_load(client)[2].get(client.key, {}).get(ENTRY, {}))


def add(client: AIClient, command: list[str]) -> Path:
    path, text, data = _load(client)
    _save(path, _render(client, text, data, _entry(client, command)))
    if not is_added(client):
        raise UserError(f"{client.name} changed its settings at the same moment. Close it and try again.")
    return path


def remove(client: AIClient) -> None:
    path, text, data = _load(client)
    if ENTRY in data.get(client.key, {}):
        _save(path, _render(client, text, data, None))


def connect(client: AIClient) -> Path:
    """Add the server to an AI app, but only after checking that it really starts and answers."""
    command = server_command(client.id)
    asyncio.run(asyncio.wait_for(self_test(command), 90))
    return add(client, command)


async def self_test(command: list[str]) -> int:
    """Start the server exactly as an AI app would, talk to it, and return how many cases it finds."""
    from mcp import Client, StdioServerParameters

    command = ["self-test" if part in {c.id for c in CLIENTS} else part for part in command]
    # Without this, a PyInstaller program that starts itself again would share temporary files with its parent
    environment = {**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"}
    async with Client(StdioServerParameters(command=command[0], args=command[1:], env=environment)) as client:
        result = await client.call_tool("list_cases", {})
        if result.is_error:
            raise UserError(result.content[0].text)
        return len(json.loads(result.content[0].text)["cases"])
