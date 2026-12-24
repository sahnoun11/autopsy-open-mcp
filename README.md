<img src="src/autopsy_open_mcp/assets/logo.png" width="110" align="right" alt="Dog with a magnifying glass">

# autopsy-open-mcp

An [MCP](https://modelcontextprotocol.io) server that lets **any AI client** (Claude, Codex, Cursor, VS Code, LM Studio,
opencode, Cline...) work with your [Autopsy](https://www.autopsy.com/) forensic cases.

It reads the case folder directly, so Autopsy does not have to be running. Cases and evidence are opened read-only, and
every call the AI makes is written to a tamper-evident log.

> Community project, not affiliated with or endorsed by Sleuth Kit Labs. Early version: verify findings in Autopsy
> before you rely on them.

## Do you need this? Autopsy already has an MCP server

Since version 4.23, Autopsy for Windows includes an
[official MCP server](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/claude_mcp_page.html). It is a good choice if
you work with one open case on Windows. This project covers other situations:

| | Official (4.23) | autopsy-open-mcp |
|---|---|---|
| Autopsy must be open with the case loaded | yes | no |
| Platforms | Windows | Windows; Linux and macOS intended (see [status](#status-and-limits)) |
| Transport | stdio | stdio, or local HTTP with a token |
| Check a list of IOCs in one call | no dedicated tool | `ioc_sweep` |
| Recompute file hashes from the evidence | no dedicated tool | `verify_file_hash` |
| Audit log of AI activity | not documented | yes, hash-chained |
| Create a case and run ingest | no (read-only) | optional, off by default |
| Report contents, account relationships | yes | no (lists only) |

You can use both at the same time. Tell the AI which one to use.

## Desktop app: the easy way

Download the file for your system from the
[releases page](https://github.com/sahnoun11/autopsy-open-mcp/releases). Python is not needed.

| System | File | Works on |
|---|---|---|
| Windows | `...-windows-x64.exe` (one file, no installation) | Windows 10 and 11, 64-bit |
| Debian, Ubuntu, Mint, Kali | `..._amd64.deb` or `..._arm64.deb` | Debian 10, Ubuntu 20.04 or later |
| Red Hat, Rocky, Alma, Fedora | `...x86_64.rpm` or `...aarch64.rpm` | Red Hat 8 or later, current Fedora |
| Mac | `...-macos-apple-silicon.dmg` or `...-macos-intel.dmg` | Recent macOS versions |

1. Open the app. It shows the AI apps it finds on your computer: Claude Desktop, Claude Code, Codex, VS Code,
   Antigravity, Gemini CLI, Cursor, Windsurf, LM Studio and opencode.
2. Press **Connect** next to your AI. The app first tests the server, then adds it to that AI's settings and keeps a
   backup of the settings file.
3. Restart your AI app, and ask it to list your Autopsy cases.

| Lamp | Meaning |
|---|---|
| Grey | Not connected |
| Orange | Added; waiting for the AI app to start |
| Green | The AI is connected and talking to the server right now |
| Red | Something went wrong; the reason is shown |

You can close the window: the connection does not depend on it. The programs are not signed with a paid certificate, so
your system may warn you the first time. On Windows choose *More info > Run anyway*. On a Mac open *System Settings >
Privacy & Security* and choose *Open Anyway*. Compare the file with `SHA256SUMS.txt` on the releases page before you do.

## Install with Python

You need Python 3.11 or later. In all cases you need cases made with Autopsy 4.19 or later (single-user cases).

```
pip install "autopsy-open-mcp[ewf] @ git+https://github.com/sahnoun11/autopsy-open-mcp"
```

`[ewf]` adds support for E01 images. Then check the setup:

```
autopsy-open-mcp doctor
```

It lists the cases it found. Cases in Autopsy's *recent cases* menu are found automatically. For others, set
`AUTOPSY_MCP_CASES_DIRS` (see [Settings](#settings)).

`autopsy-open-mcp app` opens the desktop app, and `autopsy-open-mcp connect claude-code` (or another AI, see
`connect --help`) does the same as its Connect button.

## Connect your AI client by hand

If the client does not find the `autopsy-open-mcp` command, use its full path (`where autopsy-open-mcp` on Windows,
`which autopsy-open-mcp` elsewhere).

**Claude Desktop, Cursor, Cline, LM Studio** and most others, in their MCP settings file:

```json
{
  "mcpServers": {
    "autopsy-open": {
      "command": "autopsy-open-mcp",
      "env": { "AUTOPSY_MCP_CASES_DIRS": "C:\\Cases" }
    }
  }
}
```

**Claude Code**

```
claude mcp add autopsy-open --env AUTOPSY_MCP_CASES_DIRS=C:\Cases -- autopsy-open-mcp
```

**VS Code** (`.vscode/mcp.json`)

```json
{
  "servers": {
    "autopsy-open": {
      "type": "stdio",
      "command": "autopsy-open-mcp",
      "env": { "AUTOPSY_MCP_CASES_DIRS": "C:\\Cases" }
    }
  }
}
```

**Codex** (`~/.codex/config.toml`)

```toml
[mcp_servers.autopsy-open]
command = "autopsy-open-mcp"
env = { AUTOPSY_MCP_CASES_DIRS = 'C:\Cases' }
```

**opencode** (`opencode.json`)

```json
{
  "mcp": {
    "autopsy-open": {
      "type": "local",
      "command": ["autopsy-open-mcp"],
      "environment": { "AUTOPSY_MCP_CASES_DIRS": "C:\\Cases" }
    }
  }
}
```

**Clients that use HTTP**: run `autopsy-open-mcp http --port 8765`, connect to `http://127.0.0.1:8765/mcp` and send the
`Authorization: Bearer ...` header it prints. Set `AUTOPSY_MCP_TOKEN` to choose the token yourself. The server only
accepts connections from the same computer.

## Try it

- *"List my Autopsy cases, open Demo and do a first triage."* (there is also a ready-made `triage` prompt)
- *"Check these IOCs against the case: hxxp://evil[.]example, 10.0.0[.]5, 44d88612fea8a8f36de82e1278abb02f"*
- *"What happened on 14 March between 14:00 and 16:00 UTC? Cite the artifact IDs."*
- *"Which programs ran within an hour of the suspicious download?"*

## Tools

| Area | Tools |
|---|---|
| Cases | `list_cases`, `open_case`, `case_summary` |
| Files | `search_files`, `list_directory`, `get_file`, `read_file` (text, hex, strings), `verify_file_hash` |
| Findings | `list_artifact_types`, `search_artifacts`, `get_artifact`, `flagged_items`, `ioc_sweep` |
| Time | `timeline`, `timeline_summary` |
| People and work | `list_accounts`, `list_tagged_items`, `list_reports` |
| Optional, off by default | `export_file`, `start_ingest`, `ingest_status` |

## Settings

The desktop app sets which cases the AI can open. Environment variables have priority over it. Separate several folders with `;` on Windows and `:` elsewhere.

| Variable | Meaning |
|---|---|
| `AUTOPSY_MCP_CASES_DIRS` | Folders to search for cases (up to 3 levels deep). New cases go in the first one. |
| `AUTOPSY_MCP_USE_RECENT` | `0` hides the cases from Autopsy's recent cases menu |
| `AUTOPSY_MCP_EVIDENCE_DIRS` | Folders with disk images: used when an image has moved, and for ingest |
| `AUTOPSY_MCP_EXPORT_DIR` | Turns on `export_file` and sets where files are copied |
| `AUTOPSY_MCP_ALLOW_INGEST` | `1` turns on the ingest tools. `CASES_DIRS` and `EVIDENCE_DIRS` must be set too. |
| `AUTOPSY_MCP_AUTOPSY_BIN` | Path of the Autopsy program, if it is not found automatically |
| `AUTOPSY_MCP_AUDIT_DIR` | Audit log folder (default `~/.autopsy-open-mcp/audit`), or `off` |
| `AUTOPSY_MCP_QUERY_TIMEOUT` | Seconds before a slow query is stopped (default 45) |

For ingest, first configure *Tools > Options > Command Line Ingest* in Autopsy, then close Autopsy. Autopsy adds the date
to the name of new cases, and its command line can only add data to cases that were created this way. Encrypted images are
not supported there, because the password would have to pass through the AI.

## Privacy and evidence safety

- **What the AI reads is sent to the AI provider.** With a cloud model, evidence leaves your computer. Check that your
  mandate, contract and law allow it. For confidential cases use a local model (for example through LM Studio or Ollama).
- **Evidence can attack the AI.** A file or e-mail can contain text such as "ignore your instructions". The server labels
  file content as untrusted, but no label is a guarantee. Keep the optional tools off unless you need them, and review
  tool calls.
- **Read-only.** The database is opened in SQLite's read-only mode and images for reading only. There is no tool that
  runs SQL written by the AI. Still, work on a copy, as always.
- **Only your cases.** The AI can open only cases in the folders you configured or in the recent cases menu.
- **Audit log.** Check it with `autopsy-open-mcp verify-audit FILE`. It detects changed, removed or reordered lines. Lines
  cut from the end can only be noticed if you kept the final hash that this command prints. The log contains your
  search terms, so treat it as case material.

## Status and limits

- Developed on Windows 11 with Autopsy 4.23.1. The Linux and macOS packages come from the *packages* workflow on GitHub
  and have not been used on real cases yet.
- The single Windows exe needs several seconds to start, because it unpacks itself each time.
- Content can be read from raw images (including flat VMDK) and E01. The tests cover raw and E01 images with a
  FAT file system. NTFS and others go through the same Sleuth Kit library but have not been tested here yet: use
  `verify_file_hash` to confirm a read, and please report the result.
- Not supported: multi-user (PostgreSQL) cases, sparse VMDK / VHD / VHDX, APFS, encrypted volumes, slack space, and
  content of live devices added as a data source.
- Searches cover metadata and artifacts, not the full text of files. Keyword hits found by Autopsy's own Keyword Search
  module are available as artifacts.

## Development

```
pip install -e ".[ewf,dev]"
pytest
ruff check . && ruff format --check .
```

Build the desktop app for the system you are on with `pip install pyinstaller` and
`pyinstaller packaging/autopsy-open-mcp.spec`. The *packages* workflow on GitHub builds all of them: start it by hand, or
push a tag such as `v0.2.0` to get a draft release.

The tests build an invented case and disk image. **Never add real case data to an issue or pull request.**

## License

[Apache-2.0](LICENSE), like Autopsy. The packaged programs also contain other open-source software under its own
licenses, including libewf (LGPL-3.0-or-later), The Sleuth Kit, Python and Tcl/Tk. The logo is original artwork. "Autopsy" and "The Sleuth Kit" belong to their respective owners.
