"""Builds a minimal single-segment E01 (EnCase) image, with zlib-compressed chunks like real ones."""

from __future__ import annotations

import struct
import zlib

CHUNK = 64 * 512


def _checked(data: bytes) -> bytes:
    return data + struct.pack("<I", zlib.adler32(data))


def build_e01(raw: bytes) -> bytes:
    chunks = [raw[i : i + CHUNK] for i in range(0, len(raw), CHUNK)]
    out = bytearray(b"EVF\x09\x0d\x0a\xff\x00" + struct.pack("<BHH", 1, 1, 0))

    def section(kind: bytes, payload: bytes, *, last: bool = False) -> int:
        """Append a section and return the offset of its payload."""
        start, size = len(out), 76 + len(payload)
        following = start if last else start + size
        out.extend(_checked(struct.pack("<16sQQ40x", kind, following, 0 if last else size)) + payload)
        return start + 76

    header = "1\nmain\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\n\t\t\t\t\t\t\t2026 3 14 15 9 0\t2026 3 14 15 9 0\t0\n\n"
    section(b"header", zlib.compress(header.encode()))
    volume = struct.pack(
        "<B3xIIIQ12xB3x4x4x4xB3xI4x16s", 1, len(chunks), 64, 512, len(raw) // 512, 1, 1, 64, b"\1" * 16
    )
    section(b"volume", _checked(volume.ljust(1048, b"\0")))

    packed = [zlib.compress(chunk) for chunk in chunks]
    base = section(b"sectors", b"".join(packed))
    offsets, position = [], 0
    for chunk in packed:
        offsets.append(position | 0x80000000)  # the high bit marks a compressed chunk
        position += len(chunk)
    table = _checked(struct.pack("<I4xQ4x", len(offsets), base)) + _checked(struct.pack(f"<{len(offsets)}I", *offsets))
    section(b"table", table)
    section(b"table2", table)
    section(b"done", b"", last=True)
    return bytes(out)
