"""Reading the bytes of a file in a case, straight from the evidence image.

Autopsy does not store file content in its database. It is found, in order:
  1. on disk, for local files and files extracted by ingest modules (sometimes XOR-encoded);
  2. in byte ranges of the image, for carved files and unallocated space;
  3. in a file system of the image, read here through The Sleuth Kit (pytsk3).
Images are always opened for reading only.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path, PureWindowsPath

from .cases import Case
from .config import UserError

XOR_HEADER = b"TSK_CONTAINER_XOR1_xxxxxxxxxxxxx"
XOR_TABLE = bytes(i ^ 0xCA for i in range(256))
TYPE_DERIVED = 2  # stored inside the case folder
TYPE_SLACK = 7
NTFS_DATA = 128
CHUNK = 4 * 1024 * 1024

Reader = Callable[[int, int], bytes]

_tsk_lock = threading.Lock()  # The Sleuth Kit handles are not safe to share between threads


def _open_image(paths: list[Path]):
    try:
        import pytsk3
    except ImportError as exc:  # pragma: no cover
        raise UserError("pytsk3 is not installed, so file content cannot be read from disk images.") from exc

    first = paths[0]
    with first.open("rb") as fh:
        magic = fh.read(8)
    if magic.startswith((b"EVF\x09\x0d\x0a\xff\x00", b"EVF2\x0d\x0a\x81")):
        try:
            import pyewf
        except ImportError as exc:
            raise UserError("Reading E01 images needs: pip install autopsy-open-mcp[ewf]") from exc

        handle = pyewf.handle()
        handle.open([str(p) for p in paths] if len(paths) > 1 else pyewf.glob(str(first)))

        class EwfImage(pytsk3.Img_Info):
            def __init__(self) -> None:
                super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

            def close(self) -> None:
                handle.close()

            def read(self, offset, size):
                handle.seek(offset)
                return handle.read(size)

            def get_size(self):
                return handle.get_media_size()

        return EwfImage()
    if magic.startswith((b"KDMV", b"conectix", b"vhdxfile", b"# Disk D")):
        raise UserError("This image format (sparse VMDK / VHD / VHDX) is not supported for content; use raw or E01.")
    if len(paths) > 1:
        return pytsk3.Img_Info([str(p) for p in paths])
    return pytsk3.Img_Info(str(first))


def _image_paths(con: sqlite3.Connection, source_id: int, evidence_dirs: list[Path]) -> list[Path]:
    names = [
        r[0] for r in con.execute("SELECT name FROM tsk_image_names WHERE obj_id=? ORDER BY sequence", (source_id,))
    ]
    if not names:
        raise UserError("This data source has no disk image.")
    result = []
    for name in names:
        if name.startswith(("\\\\.\\", "/dev/")):
            # The same drive letter may belong to another disk today: reading it could return the wrong evidence.
            raise UserError(f"This data source is a live device ({name}), not an image, so its content is not read.")
        # The case may come from another computer: also look for the image by name in the evidence folders.
        options = [Path(name)] + [d / PureWindowsPath(name).name for d in evidence_dirs]
        found = next((p for p in options if p.is_file()), None)
        if found is None:
            raise UserError(f"Evidence image not found: {name}. Reconnect it, or set AUTOPSY_MCP_EVIDENCE_DIRS.")
        result.append(found)
    return result


@contextmanager
def open_file(case: Case, con: sqlite3.Connection, row: sqlite3.Row, evidence_dirs: list[Path]) -> Iterator[Reader]:
    """Yield a read(offset, length) function for one row of tsk_files."""
    if row["dir_type"] == 3 or row["meta_type"] == 2:
        raise UserError("This is a directory. Use list_directory.")

    # The has_path and has_layout columns are not reliable (carved files have has_path=1 but only a layout).
    stored = con.execute("SELECT path, encoding_type FROM tsk_files_path WHERE obj_id=?", (row["obj_id"],)).fetchone()
    if stored:
        relative = stored["path"].replace("\\", "/")
        path = Path(relative)
        if row["type"] == TYPE_DERIVED:
            path = (case.directory / relative.lstrip("/")).resolve()
            if not path.is_relative_to(case.directory):
                raise UserError("The stored path points outside the case folder; refusing to read it.")
        if not path.is_file():
            raise UserError(f"The stored file is missing on disk: {path}")
        with path.open("rb") as fh:
            encoded = stored["encoding_type"] == 1
            skip = len(XOR_HEADER) if encoded else 0
            if encoded and fh.read(skip) != XOR_HEADER:
                raise UserError("Unknown encoding of the extracted file.")

            def read_disk(offset: int, length: int) -> bytes:
                fh.seek(skip + offset)
                data = fh.read(length)
                return data.translate(XOR_TABLE) if encoded else data

            yield read_disk
        return

    paths = _image_paths(con, row["data_source_obj_id"], evidence_dirs)
    layout = con.execute(
        "SELECT byte_start, byte_len FROM tsk_file_layout WHERE obj_id=? ORDER BY sequence", (row["obj_id"],)
    ).fetchall()
    ranges = [(r[0], r[1]) for r in layout]
    if ranges:
        with _tsk_lock:
            image = _open_image(paths)

            def read_layout(offset: int, length: int) -> bytes:
                out, position = [], 0
                for start, size in ranges:
                    if length > 0 and offset < position + size:
                        inside = offset - position
                        part = image.read(start + inside, min(length, size - inside))
                        if not part:
                            break
                        out.append(part)
                        offset += len(part)
                        length -= len(part)
                    position += size
                return b"".join(out)

            yield read_layout
        return

    if row["type"] == TYPE_SLACK:
        raise UserError("Reading slack space is not supported. Open this item in Autopsy.")
    fs_row = con.execute("SELECT img_offset FROM tsk_fs_info WHERE obj_id=?", (row["fs_obj_id"],)).fetchone()
    if fs_row is None or row["meta_addr"] is None:
        raise UserError("This item has no readable content.")

    import pytsk3

    with _tsk_lock:
        try:
            entry = pytsk3.FS_Info(_open_image(paths), offset=fs_row["img_offset"]).open_meta(inode=row["meta_addr"])
        except OSError as exc:
            raise UserError(
                "The file system could not be read from the image (encrypted volumes and APFS pools are not "
                f"supported): {str(exc)[:200]}"
            ) from exc
        size = row["size"] or 0

        def read_fs(offset: int, length: int) -> bytes:
            length = min(length, size - offset)
            if length <= 0:
                return b""
            try:
                if row["attr_type"] == NTFS_DATA:  # selects the right NTFS alternate data stream
                    return entry.read_random(offset, length, pytsk3.TSK_FS_ATTR_TYPE_NTFS_DATA, row["attr_id"])
                return entry.read_random(offset, length)
            except OSError as exc:
                raise UserError(f"The content could not be read (it may be overwritten): {str(exc)[:200]}") from exc

        yield read_fs


def hash_content(read: Reader, size: int) -> tuple[int, dict[str, str]]:
    digests = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    offset = 0
    while offset < size:
        block = read(offset, min(CHUNK, size - offset))
        if not block:
            break
        for digest in digests.values():
            digest.update(block)
        offset += len(block)
    return offset, {name: d.hexdigest() for name, d in digests.items()}


def as_text(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if len(data) > 3 and data[1:40:2].count(0) > len(data[1:40:2]) * 0.8:
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8-sig", "replace")


def as_hex(data: bytes, base: int) -> str:
    lines = []
    for i in range(0, len(data), 16):
        part = data[i : i + 16]
        printable = "".join(chr(b) if 32 <= b < 127 else "." for b in part)
        lines.append(f"{base + i:08x}  {part.hex(' '):<47}  {printable}")
    return "\n".join(lines)


def as_strings(data: bytes, minimum: int = 5) -> str:
    ascii_hits = ((m.start(), m[0].decode("ascii")) for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minimum, data))
    wide_hits = (
        (m.start(), m[0].decode("utf-16-le")) for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % minimum, data)
    )
    return "\n".join(text for _, text in sorted([*ascii_hits, *wide_hits]))
