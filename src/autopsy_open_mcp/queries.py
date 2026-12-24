"""All SQL lives here. Every value coming from the AI is passed as a bound parameter."""

from __future__ import annotations

import bisect
import ipaddress
import itertools
import re
import sqlite3
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime
from pathlib import PureWindowsPath
from typing import Any

from .config import UserError

MAX_TEXT = 500

FILE_TYPES = {
    0: "file system", 1: "carved", 2: "derived", 3: "local", 4: "unallocated blocks", 5: "unused blocks",
    6: "virtual directory", 7: "slack", 8: "local directory", 9: "layout file",
}  # fmt: skip
KNOWN = {0: "unknown", 1: "known", 2: "notable"}
SIGNIFICANCE = {0: "unknown", 8: "likely none", 9: "likely notable", 18: "none", 19: "notable"}
FLAGGED = (9, 19)
UNALLOCATED = 2
META_DIRECTORY = 2
TIMES = {"modified": "mtime", "accessed": "atime", "created": "crtime", "changed": "ctime"}


# --- small helpers ----------------------------------------------------------------------------


def iso(epoch: int | None) -> str | None:
    if not epoch:
        return None
    try:
        return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return f"invalid ({epoch})"


def iso_any_unit(value: int | None) -> str | None:
    """A few columns hold seconds or milliseconds, depending on how Autopsy wrote them."""
    return iso(value // 1000 if value and value > 100_000_000_000 else value)


def epoch(value: str, *, end: bool = False) -> int:
    """ISO 8601 to epoch, UTC unless an offset is given. A bare date used as an end covers that whole day."""
    try:
        moment = datetime.fromisoformat(value.strip())
    except ValueError as exc:
        raise UserError(f"Invalid date '{value}'. Use ISO 8601, e.g. 2026-01-31 or 2026-01-31T14:00:00Z.") from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    extra = 86399 if end and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value.strip()) else 0
    return int(moment.timestamp()) + extra


def clip(value: Any, limit: int = MAX_TEXT) -> Any:
    if isinstance(value, bytes):
        value = value.hex()
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + f"... [{len(value) - limit} more characters]"
    return value


def page(rows: list, limit: int, offset: int) -> tuple[list, dict]:
    """Queries fetch limit+1 rows, so 'is there more' never needs a second full scan."""
    more = len(rows) > limit
    return rows[:limit], {"has_more": more, **({"next_offset": offset + limit} if more else {})}


def _has_column(con: sqlite3.Connection, table: str, column: str) -> bool:
    return any(r["name"] == column for r in con.execute(f"PRAGMA table_info({table})"))


def _marks(values) -> str:
    return ",".join("?" * len(values))


# --- files ------------------------------------------------------------------------------------


def file_brief(row: sqlite3.Row) -> dict:
    return {
        "file_id": row["obj_id"],
        "path": (row["parent_path"] or "") + row["name"],
        "size": row["size"],
        "modified": iso(row["mtime"]),
        "created": iso(row["crtime"]),
        "mime_type": row["mime_type"],
        "md5": row["md5"],
        "kind": FILE_TYPES.get(row["type"], str(row["type"])),
        "is_directory": row["meta_type"] == META_DIRECTORY or row["type"] in (6, 8),
        "deleted": row["dir_flags"] == UNALLOCATED,
        "known": KNOWN.get(row["known"], "unknown"),
        "data_source_id": row["data_source_obj_id"],
    }


def get_file_row(con: sqlite3.Connection, file_id: int) -> sqlite3.Row:
    row = con.execute("SELECT * FROM tsk_files WHERE obj_id=?", (file_id,)).fetchone()
    if row is None:
        raise UserError(f"No file with file_id {file_id} in this case.")
    return row


def _name_condition(column: str, pattern: str) -> tuple[str, str]:
    if "*" in pattern or "?" in pattern:
        return f"lower({column}) GLOB ?", pattern.lower().replace("[", "[[]")
    return f"instr(lower({column}), ?) > 0", pattern.lower()


def search_files(con: sqlite3.Connection, f: dict, limit: int, offset: int) -> tuple[list[dict], dict]:
    where, args = ["1"], []

    def add(sql: str, *values) -> None:
        where.append(sql)
        args.extend(values)

    if f.get("name"):
        sql, value = _name_condition("name", f["name"])
        add(sql, value)
    if f.get("path"):
        sql, value = _name_condition("parent_path", f["path"].replace("\\", "/"))
        add(sql, value)
    if f.get("extensions"):
        extensions = [e.lower().lstrip(".") for e in f["extensions"]]
        add(f"extension IN ({_marks(extensions)})", *extensions)
    if f.get("mime_type"):
        add("mime_type LIKE ? ESCAPE '\\'", re.sub(r"([%_\\])", r"\\\1", f["mime_type"]) + "%")
    if f.get("min_size") is not None:
        add("size >= ?", f["min_size"])
    if f.get("max_size") is not None:
        add("size <= ?", f["max_size"])
    column = TIMES[f.get("time_field") or "modified"]
    if f.get("after"):
        add(f"{column} >= ?", epoch(f["after"]))
    if f.get("before"):
        add(f"{column} > 0 AND {column} <= ?", epoch(f["before"], end=True))
    if f.get("deleted_only"):
        add("dir_flags = ?", UNALLOCATED)
    if f.get("hide_known"):
        add("(known IS NULL OR known <> 1)")
    if f.get("data_source_id") is not None:
        add("data_source_obj_id = ?", f["data_source_id"])
    if not f.get("include_slack"):
        add("type <> 7")
    if len(where) == (1 if f.get("include_slack") else 2):
        raise UserError("Give at least one filter.")
    rows = con.execute(
        f"SELECT * FROM tsk_files WHERE {' AND '.join(where)} ORDER BY obj_id LIMIT ? OFFSET ?",
        (*args, limit + 1, offset),
    ).fetchall()
    rows, paging = page(rows, limit, offset)
    return [file_brief(r) for r in rows], paging


OBJECT_KINDS = {
    0: "image", 1: "volume system", 2: "volume", 3: "file system", 4: "file", 5: "artifact", 6: "report", 7: "pool",
    8: "os account", 9: "host address", 10: "unsupported",
}  # fmt: skip


def list_children(con: sqlite3.Connection, parent: int | None, limit: int, offset: int) -> tuple[list[dict], dict]:
    if parent is None:
        condition, args = "o.obj_id IN (SELECT obj_id FROM data_source_info)", ()
    else:
        condition, args = "o.par_obj_id = ? AND o.type IN (0,1,2,3,4,7)", (parent,)
    ids = con.execute(
        f"SELECT o.obj_id, o.type FROM tsk_objects o WHERE {condition} ORDER BY o.obj_id LIMIT ? OFFSET ?",
        (*args, limit + 1, offset),
    ).fetchall()
    ids, paging = page(ids, limit, offset)
    items = []
    for entry in ids:
        row = con.execute("SELECT * FROM tsk_files WHERE obj_id=?", (entry["obj_id"],)).fetchone()
        if row:
            items.append(file_brief(row))
            continue
        item = {"object_id": entry["obj_id"], "kind": OBJECT_KINDS.get(entry["type"], str(entry["type"]))}
        if entry["type"] == 0:
            name = con.execute(
                """SELECT coalesce(i.display_name, n.name) FROM tsk_image_info i
                   LEFT JOIN tsk_image_names n ON n.obj_id = i.obj_id AND n.sequence = 0 WHERE i.obj_id=?""",
                (entry["obj_id"],),
            ).fetchone()
            item["name"] = name[0] if name else None
        elif entry["type"] == 2:
            part = con.execute(
                "SELECT start, length, desc FROM tsk_vs_parts WHERE obj_id=?", (entry["obj_id"],)
            ).fetchone()
            item |= dict(part) if part else {}
        items.append(item)
    return items, paging


def file_details(con: sqlite3.Connection, file_id: int) -> dict:
    row = get_file_row(con, file_id)
    score = con.execute("SELECT significance FROM tsk_aggregate_score WHERE obj_id=?", (file_id,)).fetchone()
    artifacts = con.execute(
        "SELECT artifact_id FROM blackboard_artifacts WHERE obj_id=? ORDER BY artifact_id LIMIT 25", (file_id,)
    ).fetchall()
    tags = con.execute(
        "SELECT n.display_name, t.comment FROM content_tags t JOIN tag_names n USING(tag_name_id) WHERE t.obj_id=?",
        (file_id,),
    ).fetchall()
    return {
        **file_brief(row),
        "accessed": iso(row["atime"]),
        "changed": iso(row["ctime"]),
        "sha1": row["sha1"] if "sha1" in row.keys() else None,  # noqa: SIM118 - Row is not a dict
        "sha256": row["sha256"],
        "extension": row["extension"],
        "owner": row["owner_uid"],
        "metadata_address": row["meta_addr"],
        "score": SIGNIFICANCE.get(score[0], str(score[0])) if score else None,
        "tags": [{"tag": t[0], "comment": t[1]} for t in tags],
        "artifacts": artifacts_by_id(con, [a[0] for a in artifacts]),
    }


# --- artifacts --------------------------------------------------------------------------------


def _attribute_value(row: sqlite3.Row) -> Any:
    kind = row["value_type"]  # 0 text, 1 int, 2 long, 3 double, 4 bytes, 5 datetime, 6 JSON
    if kind == 5:
        return iso(row["value_int64"])
    return {1: row["value_int32"], 2: row["value_int64"], 3: row["value_double"], 4: row["value_byte"]}.get(
        kind, row["value_text"]
    )


def artifacts_by_id(con: sqlite3.Connection, ids: list[int], limit: int = MAX_TEXT) -> list[dict]:
    if not ids:
        return []
    rows = con.execute(
        f"""SELECT a.artifact_id, t.type_name, t.display_name, a.obj_id, a.data_source_obj_id,
                   f.parent_path, f.name, r.significance, r.conclusion, r.configuration, r.justification
            FROM blackboard_artifacts a
            JOIN blackboard_artifact_types t USING(artifact_type_id)
            LEFT JOIN tsk_files f ON f.obj_id = a.obj_id
            LEFT JOIN tsk_analysis_results r ON r.artifact_obj_id = a.artifact_obj_id
            WHERE a.artifact_id IN ({_marks(ids)}) ORDER BY a.artifact_id""",
        ids,
    ).fetchall()
    found = {}
    for r in rows:
        item = {
            "artifact_id": r["artifact_id"],
            "type": r["type_name"],
            "type_name": r["display_name"],
            "source_id": r["obj_id"],
            "source_path": (r["parent_path"] or "") + r["name"] if r["name"] is not None else None,
            "data_source_id": r["data_source_obj_id"],
            "attributes": {},
        }
        if r["significance"] is not None:
            item["score"] = SIGNIFICANCE.get(r["significance"], str(r["significance"]))
            for key in ("conclusion", "configuration", "justification"):
                if r[key]:
                    item[key] = clip(r[key], limit)
        found[r["artifact_id"]] = item
    for r in con.execute(
        f"""SELECT b.*, t.type_name FROM blackboard_attributes b
            JOIN blackboard_attribute_types t USING(attribute_type_id)
            WHERE b.artifact_id IN ({_marks(ids)})""",
        ids,
    ):
        if r["artifact_id"] not in found:
            continue
        attributes, key, value = found[r["artifact_id"]]["attributes"], r["type_name"], clip(_attribute_value(r), limit)
        if key in attributes:  # an attribute can legitimately be repeated
            if not isinstance(attributes[key], list):
                attributes[key] = [attributes[key]]
            attributes[key].append(value)
        else:
            attributes[key] = value
    return [found[i] for i in ids if i in found]


def artifact_types(con: sqlite3.Connection) -> list[dict]:
    rows = con.execute(
        """SELECT t.type_name, t.display_name, t.category_type, count(*) n
           FROM blackboard_artifacts a JOIN blackboard_artifact_types t USING(artifact_type_id)
           GROUP BY t.artifact_type_id ORDER BY n DESC"""
    )
    return [
        {
            "type": r["type_name"],
            "name": r["display_name"],
            "category": "analysis result" if r["category_type"] == 1 else "data artifact",
            "count": r["n"],
        }
        for r in rows
    ]


def search_artifacts(con: sqlite3.Connection, f: dict, limit: int, offset: int) -> tuple[list[dict], dict]:
    where, args = ["1"], []
    if f.get("types"):
        wanted = [t.upper() for t in f["types"]]
        ids = {
            r["type_name"].upper(): r["artifact_type_id"]
            for r in con.execute("SELECT artifact_type_id, type_name FROM blackboard_artifact_types")
        }
        if missing := [t for t in wanted if t not in ids]:
            raise UserError(f"Unknown artifact type(s): {', '.join(missing)}. Use list_artifact_types.")
        where.append(f"a.artifact_type_id IN ({_marks(wanted)})")
        args += [ids[t] for t in wanted]
    if f.get("text"):
        where.append(
            "a.artifact_id IN (SELECT artifact_id FROM blackboard_attributes WHERE instr(lower(value_text), ?) > 0)"
        )
        args.append(f["text"].lower())
    if f.get("after") or f.get("before"):
        low = epoch(f["after"]) if f.get("after") else 1
        high = epoch(f["before"], end=True) if f.get("before") else 2**62
        where.append(
            "a.artifact_id IN (SELECT artifact_id FROM blackboard_attributes "
            "WHERE value_type = 5 AND value_int64 BETWEEN ? AND ?)"
        )
        args += [low, high]
    if f.get("data_source_id") is not None:
        where.append("a.data_source_obj_id = ?")
        args.append(f["data_source_id"])
    if len(where) == 1:
        raise UserError("Give at least one filter.")
    rows = con.execute(
        f"SELECT a.artifact_id FROM blackboard_artifacts a WHERE {' AND '.join(where)} "
        "ORDER BY a.artifact_id LIMIT ? OFFSET ?",
        (*args, limit + 1, offset),
    ).fetchall()
    rows, paging = page(rows, limit, offset)
    return artifacts_by_id(con, [r[0] for r in rows]), paging


def flagged_items(con: sqlite3.Connection, notable_only: bool, limit: int, offset: int) -> tuple[list[dict], dict]:
    levels = (19,) if notable_only else FLAGGED
    rows = con.execute(
        f"""SELECT s.obj_id, s.significance FROM tsk_aggregate_score s
            WHERE s.significance IN ({_marks(levels)})
            ORDER BY s.significance DESC, s.priority DESC, s.obj_id LIMIT ? OFFSET ?""",
        (*levels, limit + 1, offset),
    ).fetchall()
    rows, paging = page(rows, limit, offset)
    items = []
    for r in rows:
        row = con.execute("SELECT * FROM tsk_files WHERE obj_id=?", (r["obj_id"],)).fetchone()
        reasons = con.execute(
            f"""SELECT a.artifact_id FROM blackboard_artifacts a JOIN tsk_analysis_results x USING(artifact_obj_id)
                WHERE a.obj_id=? AND x.significance IN ({_marks(FLAGGED)}) LIMIT 5""",
            (r["obj_id"], *FLAGGED),
        ).fetchall()
        items.append(
            {
                "score": SIGNIFICANCE[r["significance"]],
                **(file_brief(row) if row else {"object_id": r["obj_id"]}),
                "reasons": artifacts_by_id(con, [x[0] for x in reasons]),
            }
        )
    return items, paging


# --- timeline ---------------------------------------------------------------------------------


def _event_types(con: sqlite3.Connection, wanted: list[str]) -> list[int]:
    rows = con.execute(
        "SELECT event_type_id id, display_name name, super_type_id parent FROM tsk_event_types"
    ).fetchall()
    ids: set[int] = set()
    for name in wanted:
        matches = {r["id"] for r in rows if r["name"].strip().lower() == name.strip().lower()}
        if not matches:
            raise UserError(f"Unknown event type '{name}'. Available: " + ", ".join(r["name"].strip() for r in rows))
        while matches - ids:  # a parent such as 'Web Activity' includes its children
            ids |= matches
            matches = {r["id"] for r in rows if r["parent"] in ids}
    return sorted(ids)


def _timeline_filter(con: sqlite3.Connection, f: dict) -> tuple[str, list]:
    where = ["e.time BETWEEN ? AND ?"]
    args: list = [epoch(f["start"]), epoch(f["end"], end=True)]
    if f.get("event_types"):
        ids = _event_types(con, f["event_types"])
        where.append(f"e.event_type_id IN ({_marks(ids)})")
        args += ids
    if f.get("text"):
        where.append("instr(lower(d.full_description), ?) > 0")
        args.append(f["text"].lower())
    if f.get("data_source_id") is not None:
        where.append("d.data_source_obj_id = ?")
        args.append(f["data_source_id"])
    return " AND ".join(where), args


def timeline(con: sqlite3.Connection, f: dict, limit: int, offset: int) -> tuple[list[dict], dict]:
    where, args = _timeline_filter(con, f)
    rows = con.execute(
        f"""SELECT e.time, t.display_name, d.full_description, d.content_obj_id, d.artifact_id
            FROM tsk_events e JOIN tsk_event_descriptions d USING(event_description_id)
            JOIN tsk_event_types t USING(event_type_id)
            WHERE {where} ORDER BY e.time, e.event_id LIMIT ? OFFSET ?""",
        (*args, limit + 1, offset),
    ).fetchall()
    rows, paging = page(rows, limit, offset)
    return [
        {
            "time": iso(r[0]),
            "event": r[1].strip(),
            "description": clip(r[2]),
            "source_id": r[3],
            "artifact_id": r[4],
        }
        for r in rows
    ], paging


BUCKETS = {"hour": "%Y-%m-%dT%H:00Z", "day": "%Y-%m-%d", "month": "%Y-%m", "year": "%Y"}


def timeline_summary(con: sqlite3.Connection, f: dict, bucket: str) -> list[dict]:
    where, args = _timeline_filter(con, f)
    details = "JOIN tsk_event_descriptions d USING(event_description_id)" if " d." in where or "(d." in where else ""
    rows = con.execute(
        f"""SELECT strftime(?, e.time, 'unixepoch') period, t.display_name event, count(*) n
            FROM tsk_events e JOIN tsk_event_types t USING(event_type_id)
            {details} WHERE {where} GROUP BY 1, 2 ORDER BY 1, 3 DESC""",
        (BUCKETS[bucket], *args),
    ).fetchall()
    periods: dict[str, dict] = {}
    for r in rows:
        entry = periods.setdefault(r["period"], {"period": r["period"], "total": 0, "events": {}})
        entry["total"] += r["n"]
        entry["events"][r["event"].strip()] = r["n"]
    if len(periods) > 400:
        raise UserError(f"{len(periods)} periods would be returned. Use a larger bucket or a shorter range.")
    return list(periods.values())


# --- indicators of compromise -----------------------------------------------------------------

HASH_COLUMNS = {32: "md5", 40: "sha1", 64: "sha256"}


def normalise_ioc(raw: str) -> str:
    """Undo the usual defanging: hxxp://evil[.]com -> http://evil.com"""
    value = " ".join(raw.split()).lower()
    value = re.sub(r"^hxxp", "http", value)
    value = re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", value)
    return value.replace("[:]", ":").replace("[://]", "://").replace("[@]", "@").replace("[at]", "@")


def _boundary(value: str) -> re.Pattern:
    try:
        ipaddress.ip_address(value)
        before, after = r"(?<![\w.:])", r"(?![\w:]|\.\d)"
        if "." in value and ":" not in value:
            before, after = r"(?<![\w.])", r"(?!\w|\.\d)"  # allow 10.0.0.1:443
    except ValueError:
        before = r"(?<!\w)" if re.match(r"\w", value) else ""
        after = r"(?!\w)" if re.search(r"\w$", value) else ""
    return re.compile(before + re.escape(value) + after)


def _scan(rows: Iterable, patterns: dict[str, re.Pattern]) -> Iterator[tuple[int, str]]:
    """Yield (row id, indicator) for each match.

    Rows are joined into large blocks so that each indicator needs one fast substring search per block. Testing
    every indicator against every row in SQL took minutes on a case with a million files.
    """
    rows = iter(rows)
    while block := list(itertools.islice(rows, 20_000)):
        texts = [r[1].lower() for r in block]
        starts = list(itertools.accumulate((len(t) + 1 for t in texts), initial=0))
        joined = "\n".join(texts)
        for value, pattern in patterns.items():
            position = joined.find(value)
            while position != -1:
                index = bisect.bisect_right(starts, position) - 1
                if pattern.search(texts[index]):
                    yield block[index][0], value
                position = joined.find(value, starts[index + 1])  # count each row once


def _attribute_example(con: sqlite3.Connection, rowid: int) -> dict:
    r = con.execute(
        """SELECT b.artifact_id, y.type_name artifact_type, t.type_name attribute, b.value_text
           FROM blackboard_attributes b JOIN blackboard_attribute_types t USING(attribute_type_id)
           JOIN blackboard_artifact_types y ON y.artifact_type_id = b.artifact_type_id WHERE b.rowid = ?""",
        (rowid,),
    ).fetchone()
    return {"found_in": "artifact", **dict(r), "value_text": clip(r["value_text"], 300)}


def ioc_sweep(con: sqlite3.Connection, indicators: list[str], per_ioc: int) -> list[dict]:
    values = list(dict.fromkeys(v for v in map(normalise_ioc, indicators) if v))
    if not values:
        raise UserError("Give at least one indicator.")
    if too_short := [v for v in values if len(v) < 4]:
        raise UserError(f"Indicators must have at least 4 characters: {', '.join(too_short)}")
    hashes: dict[str, list[str]] = {}
    texts: list[str] = []
    results = {}
    for value in values:
        column = HASH_COLUMNS.get(len(value)) if re.fullmatch(r"[0-9a-f]+", value) else None
        results[value] = {"indicator": value, "kind": column or "text", "hits": 0, "examples": []}
        if column and _has_column(con, "tsk_files", column):
            hashes.setdefault(column, []).append(value)
        elif column:
            results[value]["note"] = f"this case has no {column} values"
        texts.append(value)  # hashes can also appear in artifacts, e.g. in a hash set hit

    def hit(value: str, example: Callable[[], dict]) -> None:
        results[value]["hits"] += 1
        if len(results[value]["examples"]) < per_ioc:
            results[value]["examples"].append(example())

    for column, wanted in hashes.items():
        for r in con.execute(f"SELECT * FROM tsk_files WHERE {column} IN ({_marks(wanted)})", wanted):
            hit(r[column], lambda r=r: {"found_in": "file hash", **file_brief(r)})

    patterns = {t: _boundary(t) for t in texts}
    for file_id, value in _scan(con.execute("SELECT obj_id, name FROM tsk_files WHERE type <> 7"), patterns):
        hit(value, lambda file_id=file_id: {"found_in": "file name", **file_brief(get_file_row(con, file_id))})
    values_query = "SELECT rowid, value_text FROM blackboard_attributes WHERE value_text IS NOT NULL"
    for rowid, value in _scan(con.execute(values_query), patterns):
        hit(value, lambda rowid=rowid: _attribute_example(con, rowid))
    return sorted(results.values(), key=lambda r: -r["hits"])


# --- case level -------------------------------------------------------------------------------


def case_summary(con: sqlite3.Connection) -> dict:
    sources = []
    for r in con.execute(
        """SELECT d.obj_id, d.device_id, d.time_zone, d.added_date_time, h.name host, i.size, i.md5, i.sha1, i.sha256,
                  coalesce(i.display_name, f.name) name
           FROM data_source_info d LEFT JOIN tsk_hosts h ON h.id = d.host_id
           LEFT JOIN tsk_image_info i ON i.obj_id = d.obj_id LEFT JOIN tsk_files f ON f.obj_id = d.obj_id"""
    ).fetchall():
        images = con.execute("SELECT name FROM tsk_image_names WHERE obj_id=? ORDER BY sequence", (r["obj_id"],))
        paths = [p[0] for p in images]
        sources.append(
            {
                "data_source_id": r["obj_id"],
                "name": r["name"] or (PureWindowsPath(paths[0]).name if paths else None),
                "host": r["host"],
                "size": r["size"],
                "time_zone": r["time_zone"],
                "added": iso_any_unit(r["added_date_time"]),
                "image_paths": paths[:5],
                "acquisition_hashes": {k: r[k] for k in ("md5", "sha1", "sha256") if r[k]},
                "files": con.execute(
                    "SELECT count(*) FROM tsk_files WHERE data_source_obj_id=?", (r["obj_id"],)
                ).fetchone()[0],
            }
        )
    scores = {
        SIGNIFICANCE.get(r[0], str(r[0])): r[1]
        for r in con.execute("SELECT significance, count(*) FROM tsk_aggregate_score GROUP BY 1")
    }
    jobs = con.execute(
        """SELECT j.start_date_time, j.end_date_time, s.type_name FROM ingest_jobs j
           JOIN ingest_job_status_types s ON s.type_id = j.status_id ORDER BY 1"""
    ).fetchall()
    return {
        "data_sources": sources,
        "artifact_types": artifact_types(con),
        "scores": scores,
        "ingest_jobs": [{"start": iso_any_unit(j[0]), "end": iso_any_unit(j[1]), "status": j[2]} for j in jobs],
    }


def tagged_items(con: sqlite3.Connection, tag: str | None, limit: int, offset: int) -> tuple[list[dict], dict]:
    rows = con.execute(
        """SELECT * FROM (
             SELECT n.display_name tag, t.comment, e.login_name examiner, 'file' kind, t.obj_id id
             FROM content_tags t JOIN tag_names n USING(tag_name_id) LEFT JOIN tsk_examiners e USING(examiner_id)
             UNION ALL
             SELECT n.display_name, t.comment, e.login_name, 'artifact', t.artifact_id
             FROM blackboard_artifact_tags t JOIN tag_names n USING(tag_name_id)
             LEFT JOIN tsk_examiners e USING(examiner_id))
           WHERE ?1 IS NULL OR lower(tag) = lower(?1) ORDER BY tag, kind, id LIMIT ?2 OFFSET ?3""",
        (tag, limit + 1, offset),
    ).fetchall()
    rows, paging = page(rows, limit, offset)
    items = []
    for r in rows:
        item = {"tag": r["tag"], "comment": r["comment"], "examiner": r["examiner"]}
        if r["kind"] == "artifact":
            item["artifact"] = next(iter(artifacts_by_id(con, [r["id"]])), None)
        else:
            row = con.execute("SELECT * FROM tsk_files WHERE obj_id=?", (r["id"],)).fetchone()
            item["file"] = file_brief(row) if row else {"object_id": r["id"]}
        items.append(item)
    return items, paging


def os_accounts(con: sqlite3.Connection) -> list[dict]:
    rows = con.execute(
        """SELECT a.os_account_obj_id id, a.login_name, a.full_name, a.addr, a.created_date, a.status,
                  r.realm_name, h.name host
           FROM tsk_os_accounts a LEFT JOIN tsk_os_account_realms r ON r.id = a.realm_id
           LEFT JOIN tsk_hosts h ON h.id = r.scope_host_id
           WHERE a.db_status = 0 ORDER BY a.login_name IS NULL, a.login_name"""
    ).fetchall()
    result = []
    for r in rows:
        extra = con.execute(
            """SELECT DISTINCT t.display_name k, x.* FROM tsk_os_account_attributes x
               JOIN blackboard_attribute_types t USING(attribute_type_id) WHERE x.os_account_obj_id=? LIMIT 40""",
            (r["id"],),
        ).fetchall()
        result.append(
            {
                "login": r["login_name"],
                "full_name": r["full_name"],
                "sid": r["addr"],
                "realm": r["realm_name"],
                "host": r["host"],
                "created": iso(r["created_date"]),
                "attributes": {x["k"]: clip(_attribute_value(x)) for x in extra},
            }
        )
    return result


def communication_accounts(con: sqlite3.Connection, limit: int) -> list[dict]:
    rows = con.execute(
        """SELECT t.display_name type, a.account_unique_identifier id,
                  (SELECT count(*) FROM account_relationships r
                   WHERE r.account1_id = a.account_id OR r.account2_id = a.account_id) n
           FROM accounts a JOIN account_types t USING(account_type_id) ORDER BY n DESC, id LIMIT ?""",
        (limit,),
    )
    return [{"type": r["type"], "account": r["id"], "relationships": r["n"]} for r in rows]


def reports(con: sqlite3.Connection) -> list[dict]:
    rows = con.execute("SELECT path, crtime, src_module_name, report_name FROM reports ORDER BY crtime")
    return [{"name": r[3], "module": r[2], "created": iso(r[1]), "path": r[0]} for r in rows]
