"""The desktop app and the settings files of AI apps, always in an invented home folder."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
import time
import tkinter as tk
import tomllib

import pytest

from autopsy_open_mcp import app as desktop
from autopsy_open_mcp import clients, presence
from autopsy_open_mcp.config import Config, UserError, load_settings, save_settings, settings_file

BY_ID = {c.id: c for c in clients.CLIENTS}
COMMAND = ["C:\\Program Files\\x\\a.exe", "stdio", "--client", "codex"]


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "home"
    roaming = folder / "AppData" / "Roaming"
    roaming.mkdir(parents=True)
    for name, value in {
        "HOME": folder,
        "USERPROFILE": folder,
        "APPDATA": roaming,
        "LOCALAPPDATA": folder / "AppData" / "Local",
        "XDG_CONFIG_HOME": roaming,
    }.items():
        monkeypatch.setenv(name, str(value))
    for name in [n for n in os.environ if n.startswith("AUTOPSY_MCP_")]:
        monkeypatch.delenv(name)
    monkeypatch.setattr(clients, "_roaming", lambda: roaming)
    return folder


def test_only_installed_apps_are_offered(home):
    assert clients.installed() == []
    (home / ".cursor").mkdir()
    (home / ".codex").mkdir()
    assert [c.id for c in clients.installed()] == ["codex", "cursor"]


@pytest.mark.parametrize(
    ("client_id", "file", "key"),
    [
        ("claude-code", ".claude.json", "mcpServers"),
        ("cursor", ".cursor/mcp.json", "mcpServers"),
        ("vscode", "AppData/Roaming/Code/User/mcp.json", "servers"),
        ("opencode", ".config/opencode/opencode.json", "mcp"),
        ("lmstudio", ".lmstudio/mcp.json", "mcpServers"),
    ],
)
def test_json_settings_keep_everything_else(home, client_id, file, key):
    path = home / file
    path.parent.mkdir(parents=True, exist_ok=True)
    before = {"theme": "é", key: {"other": {"command": "x"}}}
    path.write_text(json.dumps(before), encoding="utf-8")
    client = BY_ID[client_id]

    assert not clients.is_added(client)
    clients.add(client, COMMAND)
    clients.add(client, COMMAND)  # connecting twice is harmless
    after = json.loads(path.read_text(encoding="utf-8"))
    entry = after[key].pop("autopsy-open")
    assert after == before
    command = entry["command"] if client_id == "opencode" else [entry["command"], *entry["args"]]
    assert command == COMMAND
    clients.remove(client)
    assert json.loads(path.read_text(encoding="utf-8")) == before


def test_entry_from_version_0_1_is_offered_again(home):
    path = home / ".claude.json"
    path.write_text(json.dumps({"mcpServers": {"autopsy-open": {"command": "old.exe", "args": []}}}))
    assert not clients.is_added(BY_ID["claude-code"])
    clients.add(BY_ID["claude-code"], COMMAND)
    assert clients.is_added(BY_ID["claude-code"]) and "old.exe" not in path.read_text()


def test_new_settings_file_is_created(home):
    (home / ".cursor").mkdir()
    clients.add(BY_ID["cursor"], COMMAND)
    assert clients.is_added(BY_ID["cursor"])


def test_backup_and_untouched_file_on_error(home):
    path = home / ".cursor" / "mcp.json"
    path.parent.mkdir()
    path.write_text('{"mcpServers": {}}')
    clients.add(BY_ID["cursor"], COMMAND)
    assert (home / ".cursor" / "mcp.json.before-autopsy-open").read_text() == '{"mcpServers": {}}'
    for broken in ('{ // comment\n "mcpServers": {} }', "[]", '{"mcpServers": []}'):
        path.write_text(broken)
        with pytest.raises(UserError, match="not changed"):
            clients.add(BY_ID["cursor"], COMMAND)
        assert path.read_text() == broken


CODEX = """# my notes
model = "x"

[mcp_servers.burp]
command = 'C:\\burp.exe' # keep

[mcp_servers.autopsy-open]
command = "old"

[mcp_servers.autopsy-open.env]
A = "1"

[[things]]
a = 1
"""


def test_codex_settings_keep_comments(home):
    path = home / ".codex" / "config.toml"
    path.parent.mkdir()
    path.write_text(CODEX, encoding="utf-8")
    clients.add(BY_ID["codex"], COMMAND)
    text = path.read_text(encoding="utf-8")
    assert "# my notes" in text and "# keep" in text and '"old"' not in text
    data = tomllib.loads(text)
    assert data["mcp_servers"]["autopsy-open"]["command"] == COMMAND[0]
    assert "env" not in data["mcp_servers"]["autopsy-open"]
    assert data["mcp_servers"]["burp"] == {"command": "C:\\burp.exe"} and data["things"] == [{"a": 1}]
    clients.remove(BY_ID["codex"])
    assert "autopsy" not in path.read_text(encoding="utf-8")


def test_codex_unusual_layout_is_refused(home):
    path = home / ".codex" / "config.toml"
    path.parent.mkdir()
    text = 'mcp_servers = { autopsy-open = { command = "x" } }\n'
    path.write_text(text)
    with pytest.raises(UserError, match="not changed"):
        clients.remove(BY_ID["codex"])
    assert path.read_text() == text


@pytest.mark.skipif(sys.platform != "win32", reason="Windows folders")
def test_claude_desktop_uses_the_file_in_use(home):
    old = home / "AppData" / "Roaming" / "Claude"
    new = home / "AppData" / "Local" / "Claude-Data" / "claude_abc"
    for folder in (old, new):
        folder.mkdir(parents=True)
        (folder / "claude_desktop_config.json").write_text("{}")
    os.utime(old / "claude_desktop_config.json", (1, 1))
    assert BY_ID["claude-desktop"].find() == new / "claude_desktop_config.json"


def test_settings_file(home, workspace):
    assert load_settings() == {"cases_dirs": [], "use_recent": True}
    save_settings([str(workspace)], False)
    config = Config.from_env()
    assert config.cases_dirs == [workspace.resolve()] and config.use_recent is False
    settings_file().write_text("broken")
    assert load_settings()["use_recent"] is False  # fail closed


# --- live status ---


def test_lamp_colours():
    waiting = presence.Session("codex", "", False, "", 0)
    active = presence.Session("codex", "Codex", True, "ioc_sweep", time.time() - 5)
    assert desktop.lamp_state(False, [])[0] == desktop.GREY
    assert desktop.lamp_state(True, [])[0] == desktop.AMBER
    assert desktop.lamp_state(True, [waiting])[0] == desktop.AMBER
    colour, text = desktop.lamp_state(True, [waiting, active])
    assert colour == desktop.GREEN and "ioc_sweep" in text


def test_session_is_live_only_while_the_ai_is_connected(home, workspace):
    from mcp import Client, StdioServerParameters

    save_settings([str(workspace)], False)
    command = clients.server_command("codex")
    assert asyncio.run(clients.self_test(command)) == 1

    async def go():
        async with Client(StdioServerParameters(command=command[0], args=command[1:], env=dict(os.environ))) as client:
            await client.call_tool("list_cases", {})
            return presence.live_sessions()

    (session,) = asyncio.run(go())
    assert (session.client, session.connected, session.last_tool) == ("codex", True, "list_cases")
    for _ in range(50):
        if not list(presence.sessions_dir().glob("*.json")):
            break
        time.sleep(0.1)
    # The file is removed at exit, or becomes old if the AI app killed the server
    for path in presence.sessions_dir().glob("*.json"):
        os.utime(path, (time.time() - 60,) * 2)
    assert presence.live_sessions() == []


def test_lamp_does_not_flicker_while_the_status_is_written(home):
    seen, stop = [], threading.Event()

    def look():
        while not stop.is_set():
            seen.append([s.last_tool for s in presence.live_sessions()])
            time.sleep(0.001)

    with presence.Presence("codex") as status:
        reader = threading.Thread(target=look)
        reader.start()
        for number in range(400):
            status._state["tool"] = str(number)
            status._write()
            assert json.loads(status._path.read_text(encoding="utf-8"))["tool"] == str(number)
        stop.set()
        reader.join()
    assert len(seen) > 20 and all(len(s) == 1 for s in seen)


@pytest.fixture(scope="module")
def root():
    """One main window for all tests, like the app: on a Mac, Tk is not reliable after its first one is destroyed."""
    if sys.platform.startswith("linux") and not os.environ.get("DISPLAY"):
        pytest.skip("no display")
    try:
        window = tk.Tk()
    except tk.TclError:  # on Windows, an antivirus can briefly lock Tk's own files
        time.sleep(1)
        window = tk.Tk()
    window.withdraw()
    yield window
    window.destroy()


@pytest.fixture
def window(home, root):
    (home / ".codex").mkdir()
    yield desktop.App(root)
    for job in root.tk.splitlist(root.tk.call("after", "info")):
        root.after_cancel(job)
    for child in root.winfo_children():
        child.destroy()


def press_and_wait(window, row, seconds=60):
    """Press the button and run the window's real main loop until the work is done."""
    limit = time.monotonic() + seconds

    def look():
        if row.busy and time.monotonic() < limit:
            window.root.after(50, look)
        else:
            window.root.quit()

    row.button.invoke()
    assert row.busy
    window.root.after(50, look)
    window.root.mainloop()
    assert not row.busy


def test_window_connect_and_disconnect(window, monkeypatch):
    monkeypatch.setattr(desktop.messagebox, "askokcancel", lambda *_, **__: True)
    (row,) = window.rows
    assert row.lamp.colour == window.main_lamp.colour == desktop.GREY

    press_and_wait(window, row)
    assert row.problem == "" and row.added and clients.is_added(row.client)
    assert window.main_lamp.colour == desktop.AMBER

    window.refresh([presence.Session("codex", "Codex", True, "", 0)])
    assert window.main_lamp.colour == row.lamp.colour == desktop.GREEN
    assert window.headline.cget("text") == "Connected: OpenAI Codex"

    press_and_wait(window, row)
    assert not row.added and not clients.is_added(row.client)


def test_window_shows_problems(window, monkeypatch):
    monkeypatch.setattr(desktop.messagebox, "askokcancel", lambda *_, **__: True)
    monkeypatch.setattr(clients, "server_command", lambda _: ["this-program-does-not-exist"])
    (row,) = window.rows
    press_and_wait(window, row)
    assert row.lamp.colour == desktop.RED and not clients.is_added(row.client)


def test_program_without_arguments_still_runs_the_server(home):
    # AI apps that were set up with version 0.1 start the program without arguments
    process = subprocess.run([sys.executable, "-m", "autopsy_open_mcp"], input=b"", capture_output=True, timeout=30)
    assert process.returncode == 0
