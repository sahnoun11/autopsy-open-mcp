# PyInstaller recipe:  pyinstaller packaging/autopsy-open-mcp.spec
#   Windows: one portable exe       Linux: a folder, packed as .deb and .rpm       macOS: an .app
# ruff: noqa: F821
import re
import sys
from pathlib import Path

from PyInstaller.utils.hooks import copy_metadata

ROOT = Path(SPECPATH).parent
PACKAGE = ROOT / "src" / "autopsy_open_mcp"
VERSION = re.search(r'__version__ = "(.+)"', (PACKAGE / "__init__.py").read_text())[1]
NAME = "autopsy-open-mcp"

analysis = Analysis(
    [str(ROOT / "packaging" / "launch.py")],
    pathex=[str(ROOT / "src")],
    datas=[(str(PACKAGE / "assets" / f), "autopsy_open_mcp/assets") for f in ("logo.png", "logo-72.png")]
    + [(str(ROOT / "LICENSE"), "."), *copy_metadata("mcp")],
    hiddenimports=["autopsy_open_mcp.app", "pytsk3", "pyewf", "uvicorn.lifespan.on", "uvicorn.loops.auto",
                   "uvicorn.protocols.http.auto", "uvicorn.protocols.websockets.auto"],
    excludes=["pytest", "PIL", "numpy", "IPython", "typer", "rich"],
)  # fmt: skip
pyz = PYZ(analysis.pure)

if sys.platform == "win32":
    EXE(pyz, analysis.scripts, analysis.binaries, analysis.datas, name=NAME, console=False, upx=False,
        icon=str(PACKAGE / "assets" / "logo.ico"))  # fmt: skip
else:
    exe = EXE(pyz, analysis.scripts, exclude_binaries=True, name=NAME, console=False, upx=False)
    folder = COLLECT(exe, analysis.binaries, analysis.datas, name=NAME, upx=False)
    if sys.platform == "darwin":
        BUNDLE(
            folder,
            name="Autopsy Open MCP.app",
            icon=str(PACKAGE / "assets" / "logo.icns"),
            bundle_identifier="io.github.autopsy-open-mcp",
            version=VERSION,
        )
