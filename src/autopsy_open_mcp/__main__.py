"""Command line: open the desktop app, run the server, check the setup, or verify an audit log."""

from __future__ import annotations

import argparse
import hmac
import os
import secrets
import sys
from pathlib import Path

from . import __version__
from .audit import verify
from .cases import discover
from .clients import CLIENTS, connect, frozen, remove
from .config import Config, UserError
from .ingest import find_autopsy
from .presence import Presence
from .server import build_server


def require_token(app, token: str):
    """Reject every HTTP request that does not carry the right bearer token."""
    expected = f"Bearer {token}".encode()

    async def guarded(scope, receive, send):
        if scope["type"] == "http":
            given = dict(scope["headers"]).get(b"authorization", b"")
            if not hmac.compare_digest(given, expected):
                headers = [(b"content-type", b"text/plain"), (b"www-authenticate", b"Bearer")]
                await send({"type": "http.response.start", "status": 401, "headers": headers})
                await send({"type": "http.response.body", "body": b"Missing or wrong bearer token\n"})
                return
        await app(scope, receive, send)

    return guarded


def doctor(config: Config) -> int:
    print(f"autopsy-open-mcp {__version__}")
    try:
        print(f"Autopsy:         {find_autopsy(config)}")
    except UserError as exc:
        print(f"Autopsy:         {exc} (only needed for ingest)")
    for module, purpose in (("pytsk3", "file content"), ("pyewf", "E01 images")):
        try:
            __import__(module)
            print(f"{module + ':':<16} installed ({purpose})")
        except ImportError:
            print(f"{module + ':':<16} MISSING ({purpose} not available)")
    ingest_on = config.allow_ingest and config.evidence_dirs and config.cases_dirs
    print(f"Export tool:     {config.export_dir or 'off'}")
    print(f"Ingest tools:    {'on' if ingest_on else 'off'}")
    print(f"Audit log:       {config.audit_dir or 'off'}")
    cases = discover(config)
    print(f"Cases:           {len(cases)}")
    for case in cases:
        try:
            case.check()
            state = "ok"
        except UserError as exc:
            state = str(exc)
        print(f"  - {case.name}  [{case.directory}]  {state}")
    if not cases:
        print("  Set AUTOPSY_MCP_CASES_DIRS to the folder that contains your cases.")
    return 0 if cases else 1


def main() -> int:
    parser = argparse.ArgumentParser(prog="autopsy-open-mcp", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command")
    window = commands.add_parser("app", help="open the desktop app to connect an AI")
    window.add_argument("--check", action="store_true", help="open the window for a few seconds to test it, then close")
    stdio = commands.add_parser("stdio", help="run over stdin/stdout (default, used by AI clients)")
    stdio.add_argument("--client", default="", help="which AI app started this, shown in the desktop app")
    http = commands.add_parser("http", help="run as a local HTTP server at /mcp")
    http.add_argument("--port", type=int, default=8765)
    for verb, text in (("connect", "add this server to an AI app"), ("disconnect", "remove it from an AI app")):
        commands.add_parser(verb, help=text).add_argument("ai", choices=[c.id for c in CLIENTS])
    commands.add_parser("doctor", help="check the setup and list the cases found")
    check = commands.add_parser("verify-audit", help="check that an audit log was not modified")
    check.add_argument("file", type=Path)
    args = parser.parse_args()

    if args.command == "verify-audit":
        ok, message = verify(args.file)
        print(("OK: " if ok else "FAILED: ") + message)
        return 0 if ok else 1

    if args.command == "app" or (args.command is None and frozen()):  # a double-click on the exe
        from .app import run

        return run(check=getattr(args, "check", False))

    if args.command in ("connect", "disconnect"):
        client = next(c for c in CLIENTS if c.id == args.ai)
        try:
            if args.command == "connect":
                print(f"Added to {connect(client)}\n{client.start_hint}")
            else:
                remove(client)
                print(f"Removed from {client.name}")
        except (UserError, TimeoutError) as exc:
            print(f"FAILED: {exc or 'the server did not answer in time'}", file=sys.stderr)
            return 1
        return 0

    config = Config.from_env()
    if args.command == "doctor":
        return doctor(config)
    if args.command == "http":
        server = build_server(config)
        import uvicorn

        token = os.environ.get("AUTOPSY_MCP_TOKEN") or secrets.token_urlsafe(32)
        print(f"Listening on http://127.0.0.1:{args.port}/mcp", file=sys.stderr)
        if not os.environ.get("AUTOPSY_MCP_TOKEN"):
            print(f"Send this header:  Authorization: Bearer {token}", file=sys.stderr)
        # Only this computer can connect: evidence should not be served to a network without TLS.
        uvicorn.run(
            require_token(server.streamable_http_app(), token), host="127.0.0.1", port=args.port, log_level="warning"
        )
        return 0
    with Presence(getattr(args, "client", "")) as presence:
        build_server(config, middleware=[presence.middleware]).run("stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())
