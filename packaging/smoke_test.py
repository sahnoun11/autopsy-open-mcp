"""Checks a packaged program: start it like an AI app does and read an invented case with it.

Usage: python packaging/smoke_test.py path/to/autopsy-open-mcp
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "tests"))

from conftest import make_case  # noqa: E402
from ewf_image import build_e01  # noqa: E402
from mcp import Client, StdioServerParameters  # noqa: E402


async def check(program: str, root: Path) -> None:
    raw_case, ewf_case = make_case(root, "Raw"), make_case(root, "Ewf")
    image = root / "Ewf.dd"
    (root / "Ewf.E01").write_bytes(build_e01(image.read_bytes()))
    con = sqlite3.connect(ewf_case / "autopsy.db")
    con.execute("UPDATE tsk_image_names SET name = ?", (str(root / "Ewf.E01"),))
    con.commit()
    con.close()

    environment = {
        **os.environ,
        "AUTOPSY_MCP_CASES_DIRS": str(root),
        "AUTOPSY_MCP_USE_RECENT": "0",
        "AUTOPSY_MCP_AUDIT_DIR": "off",
    }
    parameters = StdioServerParameters(command=program, args=["stdio", "--client", "self-test"], env=environment)
    async with Client(parameters) as client:
        for case in (raw_case.name, ewf_case.name):
            for tool, arguments in (("open_case", {"name": case}), ("verify_file_hash", {"file_id": 11})):
                result = await client.call_tool(tool, arguments)
                text = result.content[0].text
                if result.is_error or json.loads(text).get("result", "match") != "match":
                    raise SystemExit(f"FAILED: {case}: {tool}: {text}")
            print(f"{case}: file content matches its hash")


def check_window(program: str, home: Path) -> None:
    """Open the real window, in an empty home folder, and test a connection from it."""
    if sys.platform.startswith("linux") and not os.environ.get("DISPLAY"):
        print("Window: not checked, there is no screen")
        return
    home.mkdir()
    environment = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}
    result = subprocess.run([program, "app", "--check"], env=environment, timeout=110)
    if result.returncode:
        raise SystemExit("FAILED: the window did not work")
    print("Window: opens, tests a connection and closes")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        executable, workspace = str(Path(sys.argv[1]).resolve()), Path(folder).resolve()
        asyncio.run(asyncio.wait_for(check(executable, workspace), 120))
        check_window(executable, workspace / "home")
    print("OK")
