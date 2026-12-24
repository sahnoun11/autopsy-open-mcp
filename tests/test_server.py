"""Every test talks to the server through a real MCP client, as an AI application would."""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import sqlite3
import subprocess
import sys

import pytest
from conftest import DELETED, DERIVED, NOTE, TOOL, make_case
from ewf_image import build_e01
from mcp import Client

from autopsy_open_mcp import ingest
from autopsy_open_mcp.audit import verify
from autopsy_open_mcp.cases import discover, resolve
from autopsy_open_mcp.config import Config, UserError
from autopsy_open_mcp.server import build_server


class Failed(Exception):
    pass


@pytest.fixture
def call(config):
    server = build_server(config)

    def run(tool: str, **arguments):
        async def go():
            async with Client(server) as client:
                return await client.call_tool(tool, arguments)

        result = asyncio.run(go())
        text = result.content[0].text if result.content else ""
        if result.is_error:
            raise Failed(text)
        return json.loads(text)

    return run


def ids(items, key="file_id"):
    return [i[key] for i in items]


# --- setup and safety ---


def tool_list(config):
    async def go():
        async with Client(build_server(config)) as client:
            return (await client.list_tools()).tools

    return {t.name: t for t in asyncio.run(go())}


def test_tools_that_write_are_off_by_default(config, workspace):
    plain = tool_list(dataclasses.replace(config, export_dir=None))
    assert not {"export_file", "start_ingest", "ingest_status"} & plain.keys()
    assert all(t.annotations.read_only_hint and t.description for t in plain.values())
    # Evidence folders alone must not switch ingest on
    assert "start_ingest" not in tool_list(dataclasses.replace(config, evidence_dirs=[workspace]))
    full = tool_list(dataclasses.replace(config, allow_ingest=True, evidence_dirs=[workspace]))
    assert full["start_ingest"].annotations.read_only_hint is False
    assert full["export_file"].annotations.read_only_hint is False


def test_case_is_never_modified(call, workspace):
    def fingerprint():
        return {
            str(p): hashlib.sha256(p.read_bytes()).hexdigest()
            for base in (workspace / "Demo", workspace / "Demo.dd")
            for p in ([base] if base.is_file() else base.rglob("*"))
            if p.is_file()
        }

    before = fingerprint()
    call("case_summary")
    call("read_file", file_id=10)
    call("ioc_sweep", indicators=["evil.example"])
    call("export_file", file_id=11)
    assert fingerprint() == before


def test_database_connection_refuses_writes(config):
    with resolve(config, "Demo").connect() as con, pytest.raises(sqlite3.OperationalError, match="readonly"):
        con.execute("DELETE FROM tsk_files")


def test_only_configured_cases_can_be_opened(call, tmp_path_factory):
    other = make_case(tmp_path_factory.mktemp("elsewhere"), "Secret")
    with pytest.raises(Failed, match="not available"):
        call("open_case", name=str(other))


def test_open_case_by_name_path_and_aut_file(call, workspace):
    for name in ("demo", str(workspace / "Demo"), str(workspace / "Demo" / "Demo.aut")):
        assert call("open_case", name=name)["case"] == "Demo"


def test_two_cases_need_an_explicit_choice(call, workspace):
    make_case(workspace, "Second")
    with pytest.raises(Failed, match="open_case"):
        call("case_summary")
    call("open_case", name="Second")
    assert call("case_summary")["case"] == "Second"


def test_old_schema_and_damaged_database(config, workspace):
    con = sqlite3.connect(workspace / "Demo" / "autopsy.db")
    con.execute("UPDATE tsk_db_info SET schema_ver = 8")
    con.commit()
    con.close()
    with pytest.raises(UserError, match="Unsupported case schema 8"):
        resolve(config, "Demo").check()
    (workspace / "Demo" / "autopsy.db").write_bytes(b"not a database" * 100)
    with pytest.raises(UserError, match="damaged"):
        resolve(config, "Demo").check()


def test_recent_cases_come_from_autopsy_settings(tmp_path, workspace, monkeypatch):
    settings = tmp_path / "home" / "config"
    settings.mkdir(parents=True)
    escaped = str(workspace / "Demo" / "Demo.aut").replace("\\", "\\\\").replace(":", "\\:")
    (settings / "Case.properties").write_text(f"LBL_RecentCase_Path1={escaped}\nLBL_RecentCase_Path2=\n")
    monkeypatch.setattr("autopsy_open_mcp.cases.autopsy_user_dir", lambda: tmp_path / "home")
    assert [c.name for c in discover(Config())] == ["Demo"]


# --- queries ---


def test_summary(call):
    summary = call("case_summary")
    source = summary["data_sources"][0]
    assert (source["host"], source["files"], source["name"]) == ("WS-01", 9, "Demo.dd")
    assert source["added"] == "2026-03-14T15:09:00Z"
    assert summary["scores"] == {"likely notable": 1, "none": 1, "notable": 1}
    assert summary["ingest_jobs"][0]["start"] == "2026-03-14T15:09:00Z"


@pytest.mark.parametrize(
    ("filters", "expected"),
    [
        ({"name": "note"}, [10]),
        ({"name": "*.txt"}, [10, 12, 13, 15, 17]),
        ({"name": "bad[1]*"}, [17]),
        ({"name": "%"}, []),
        ({"extensions": [".EXE"]}, [11]),
        ({"mime_type": "text/"}, [10]),
        ({"deleted_only": True}, [12]),
        ({"after": "2026-03-15"}, [11]),
        ({"before": "2026-03-14", "extensions": ["exe"]}, []),
        ({"path": "/note.txt/"}, [13]),
        ({"min_size": 1000}, [11]),
    ],
)
def test_search_files(call, filters, expected):
    assert ids(call("search_files", **filters)["files"]) == expected


def test_paging_and_missing_filter(call):
    first = call("search_files", name="txt", limit=2)
    assert first["has_more"] and first["next_offset"] == 2
    rest = call("search_files", name="txt", limit=200, offset=2)
    assert not rest["has_more"]
    assert ids(first["files"] + rest["files"]) == [10, 12, 13, 15, 17]
    with pytest.raises(Failed, match="at least one filter"):
        call("search_files")
    with pytest.raises(Failed, match="Invalid date"):
        call("search_files", after="yesterday")


def test_browse_tree(call):
    assert call("list_directory")["children"][0]["object_id"] == 1
    assert call("list_directory", parent_id=1)["children"][0]["kind"] == "file system"
    assert 10 in ids(call("list_directory", parent_id=2)["children"])
    assert ids(call("list_directory", parent_id=10)["children"]) == [13]


def test_artifacts(call):
    assert call("list_artifact_types")["artifact_types"][0] == {
        "type": "TSK_WEB_HISTORY", "name": "Web History", "category": "data artifact", "count": 5,
    }  # fmt: skip
    found = call("search_artifacts", types=["tsk_web_history"], text="EVIL.example")["artifacts"]
    assert ids(found, "artifact_id") == [1, 2]
    assert found[0]["attributes"]["TSK_DATETIME_ACCESSED"] == "2026-03-14T15:09:01Z"
    assert found[0]["source_path"] == "/NOTE.TXT"
    in_window = call("search_artifacts", after="2026-03-14T15:09:04Z")["artifacts"]
    assert ids(in_window, "artifact_id") == [4, 5]
    assert "more characters" in in_window[1]["attributes"]["TSK_URL"]
    assert len(call("get_artifact", artifact_id=5)["attributes"]["TSK_URL"]) == 900
    with pytest.raises(Failed, match="Unknown artifact type"):
        call("search_artifacts", types=["TSK_NOPE"])


def test_flagged_items(call):
    items = call("flagged_items")["items"]
    assert [(i["file_id"], i["score"]) for i in items] == [(11, "notable"), (12, "likely notable")]
    assert items[0]["reasons"][0]["conclusion"] == "Known RAT"
    assert ids(call("flagged_items", notable_only=True)["items"]) == [11]


def test_ioc_sweep(call):
    tool_hash = hashlib.sha256(TOOL).hexdigest()
    answer = call(
        "ioc_sweep",
        indicators=[
            "hxxp://evil[.]example/a",
            "evil[.]example",
            "10.0.0[.]1",
            tool_hash.upper(),
            "tool.exe",
            "absent.test",
        ],
    )
    hits = {r["indicator"]: r["hits"] for r in answer["results"]}
    assert hits == {
        "http://evil.example/a": 1,
        "evil.example": 1,  # not notevil.example
        "10.0.0.1": 1,  # with a port, but not 110.0.0.12
        tool_hash: 1,
        "tool.exe": 1,
        "absent.test": 0,
    }
    assert (answer["with_hits"], answer["checked"]) == (5, 6)
    with pytest.raises(Failed, match="at least 4 characters"):
        call("ioc_sweep", indicators=["a"])


def test_timeline(call):
    events = call("timeline", start="2026-03-14", end="2026-03-15")["events"]
    assert [e["event"] for e in events] == ["File Created", "Web History Accessed", "File Created"]
    parent = call("timeline", start="2026-03-14", end="2026-03-15", event_types=["web activity"])["events"]
    assert [e["description"] for e in parent] == ["http://evil.example/a"]
    periods = call("timeline_summary", start="2026-03-01", end="2026-03-31")["periods"]
    assert [(p["period"], p["total"]) for p in periods] == [("2026-03-14", 2), ("2026-03-15", 1)]


def test_accounts_tags_reports(call):
    accounts = call("list_accounts")
    assert accounts["os_accounts"][0]["sid"].endswith("-1001")
    assert accounts["communication_accounts"][0]["account"] == "alice@example.org"
    tagged = call("list_tagged_items", tag="bookmark")["items"]
    assert tagged[0]["artifact"]["artifact_id"] == 9 and tagged[1]["file"]["file_id"] == 10
    assert call("list_reports")["reports"][0]["name"] == "HTML Report"


# --- content ---


@pytest.mark.parametrize(
    ("file_id", "expected"), [(10, NOTE), (12, DELETED), (13, DERIVED), (14, NOTE[:8] + DELETED[:5]), (18, DELETED)]
)
def test_read_text(call, file_id, expected):
    answer = call("read_file", file_id=file_id)
    assert answer["untrusted_evidence_content"] == expected.decode()
    assert answer["end_of_file"]


def test_read_views_and_offsets(call):
    assert call("read_file", file_id=11, view="hex", offset=16, length=2)["untrusted_evidence_content"].startswith(
        "00000010  10 11"
    )
    assert "connect to evil.example" in call("read_file", file_id=11, view="strings")["untrusted_evidence_content"]
    assert (
        call("read_file", file_id=14, offset=6, length=4)["untrusted_evidence_content"]
        == (NOTE[6:8] + DELETED[:2]).decode()
    )
    assert call("read_file", file_id=10, offset=9999)["bytes_read"] == 0


def test_verify_hash(call):
    assert call("verify_file_hash", file_id=11)["result"] == "match"
    assert call("verify_file_hash", file_id=13)["result"] == "match"
    assert call("verify_file_hash", file_id=17)["result"] == "MISMATCH"


def test_content_errors_are_clear(call, workspace):
    with pytest.raises(Failed, match="outside the case folder"):
        call("read_file", file_id=15)
    with pytest.raises(Failed, match="directory"):
        call("read_file", file_id=16)
    with pytest.raises(Failed, match="No file with file_id"):
        call("read_file", file_id=999)
    (workspace / "Demo.dd").rename(workspace / "moved.dd")
    with pytest.raises(Failed, match="Evidence image not found"):
        call("read_file", file_id=10)


def test_read_from_e01(call, workspace):
    pytest.importorskip("pyewf")
    (workspace / "Demo.E01").write_bytes(build_e01((workspace / "Demo.dd").read_bytes()))
    (workspace / "Demo.dd").unlink()
    con = sqlite3.connect(workspace / "Demo" / "autopsy.db")
    con.execute("UPDATE tsk_image_names SET name = ?", (str(workspace / "Demo.E01"),))
    con.commit()
    con.close()
    assert call("verify_file_hash", file_id=11)["result"] == "match"  # through the file system
    assert call("verify_file_hash", file_id=18)["result"] == "match"  # through byte ranges


def test_live_device_is_never_read(call, workspace):
    con = sqlite3.connect(workspace / "Demo" / "autopsy.db")
    con.execute("UPDATE tsk_image_names SET name = ?", (r"\\.\D:",))
    con.commit()
    con.close()
    with pytest.raises(Failed, match="live device"):
        call("read_file", file_id=10)


def test_moved_image_is_found_in_evidence_dirs(config, workspace):
    (workspace / "new").mkdir()
    (workspace / "Demo.dd").rename(workspace / "new" / "Demo.dd")
    server = build_server(dataclasses.replace(config, evidence_dirs=[workspace / "new"]))

    async def go():
        async with Client(server) as client:
            return await client.call_tool("verify_file_hash", {"file_id": 10})

    assert json.loads(asyncio.run(go()).content[0].text)["result"] == "match"


def test_export(call, workspace):
    answer = call("export_file", file_id=11)
    target = workspace / "export" / "Demo" / "11_TOOL.EXE.evidence"
    assert answer["exported_to"] == str(target) and target.read_bytes() == TOOL
    assert answer["complete"] and answer["sha256"] == hashlib.sha256(TOOL).hexdigest()
    with pytest.raises(Failed, match="Already exported"):
        call("export_file", file_id=11)


# --- audit log ---


def test_audit_log_detects_changes(call, workspace):
    call("search_files", name="note")
    with pytest.raises(Failed):
        call("get_file", file_id=999)
    log = next((workspace / "audit").glob("*.jsonl"))
    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [(e["tool"], e["outcome"]) for e in entries] == [("search_files", "ok"), ("get_file", "error")]
    assert entries[0]["arguments"]["name"] == "note"
    assert verify(log)[0]
    log.write_text(log.read_text(encoding="utf-8").replace('"note"', '"other"'), encoding="utf-8")
    assert verify(log) == (False, "the chain is broken at line 1")


# --- ingest (Autopsy itself is replaced by a fake) ---


@pytest.fixture
def launched(monkeypatch, tmp_path):
    commands = []

    class FakeProcess:
        def __init__(self, command, **_):
            commands.append(command)

        def poll(self):
            return 0

    monkeypatch.setattr(ingest.subprocess, "Popen", FakeProcess)
    monkeypatch.setattr(ingest, "autopsy_running", lambda: False)
    monkeypatch.setattr(ingest.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(ingest, "_jobs", {})
    return commands


def start(config, workspace, **changes):
    options = dict(
        case_name="New case",
        base_dir=workspace,
        data_source=workspace / "Demo.dd",
        create=True,
        profile=None,
        report=True,
    )
    return ingest.start(config, **{**options, **changes})


def test_ingest_command(config, workspace, launched):
    binary = workspace / "autopsy64.exe"
    binary.touch()
    config = dataclasses.replace(config, evidence_dirs=[workspace], autopsy_bin=binary)
    job = start(config, workspace)
    assert launched[0] == [
        str(binary), "--nosplash", "--createCase", "--caseName=New case", f"--caseBaseDir={workspace}",
        "--addDataSource", f"--dataSourcePath={workspace / 'Demo.dd'}", "--runIngest", "--generateReports",
    ]  # fmt: skip
    assert ingest.status(job.id)["state"] == "finished"


def test_ingest_into_an_existing_case(config, workspace, launched):
    config = dataclasses.replace(config, evidence_dirs=[workspace], autopsy_bin=workspace / "Demo.dd")
    make_case(workspace, "Old_case_2026_03_14_15_09_26")
    start(config, workspace, case_name="Old_case_2026_03_14_15_09_26", create=False)
    assert "--caseName=Old_case" in launched[0] and "--createCase" not in launched[0]
    with pytest.raises(UserError, match="created with it"):
        start(config, workspace, case_name="Demo", create=False)
    with pytest.raises(UserError, match="no case folder"):
        start(config, workspace, case_name="Old_case", create=False)
    make_case(workspace, "Old_case_2026_03_15_10_00_00")
    with pytest.raises(UserError, match="share a name"):
        start(config, workspace, case_name="Old_case_2026_03_14_15_09_26", create=False)
    assert len(launched) == 1


def test_ingest_refuses_unsafe_input(config, workspace, launched, monkeypatch):
    config = dataclasses.replace(config, evidence_dirs=[workspace / "Demo"])
    with pytest.raises(UserError, match="AUTOPSY_MCP_EVIDENCE_DIRS"):
        start(config, workspace)
    for name in ("--createCase", "a/../b", "x" * 200):
        with pytest.raises(UserError, match="Case names"):
            start(config, workspace, case_name=name)
    config = dataclasses.replace(config, evidence_dirs=[workspace], autopsy_bin=workspace / "Demo.dd")
    monkeypatch.setattr(ingest, "autopsy_running", lambda: True)
    with pytest.raises(UserError, match="close it first"):
        start(config, workspace)
    assert launched == []


# --- real transports ---


def environment(workspace):
    import os

    return {
        **os.environ,
        "AUTOPSY_MCP_CASES_DIRS": str(workspace),
        "AUTOPSY_MCP_USE_RECENT": "0",
        "AUTOPSY_MCP_AUDIT_DIR": "off",
        "AUTOPSY_MCP_TOKEN": "test-token",
    }


def test_stdio(workspace):
    from mcp import StdioServerParameters

    async def go():
        parameters = StdioServerParameters(
            command=sys.executable, args=["-m", "autopsy_open_mcp"], env=environment(workspace)
        )
        async with Client(parameters) as client:
            return await client.call_tool("read_file", {"file_id": 10})

    assert "Meeting at noon" in asyncio.run(go()).content[0].text


def test_http_needs_the_token(workspace):
    import socket
    import time
    import urllib.error
    import urllib.request

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen(
        [sys.executable, "-m", "autopsy_open_mcp", "http", "--port", str(port)], env=environment(workspace)
    )

    info = {"name": "t", "version": "1"}

    def status(token: str) -> int:
        body = {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": info},
        }  # fmt: skip
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {token}",
        }
        request = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", json.dumps(body).encode(), headers)
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            return exc.code

    try:
        for _ in range(100):
            try:
                assert status("wrong") == 401
                break
            except urllib.error.URLError:
                time.sleep(0.1)
        else:
            pytest.fail("the HTTP server did not start")
        assert status("test-token") == 200
    finally:
        process.terminate()
        process.wait(10)
