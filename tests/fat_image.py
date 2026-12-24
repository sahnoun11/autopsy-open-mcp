"""Builds a tiny FAT12 disk image in memory, so tests need no real evidence."""

from __future__ import annotations

import struct

SECTOR = 512
RESERVED, FATS, FAT_SECTORS, ROOT_ENTRIES, SECTORS = 1, 2, 9, 224, 2880
ROOT_START = RESERVED + FATS * FAT_SECTORS
DATA_START = ROOT_START + ROOT_ENTRIES * 32 // SECTOR
DATE = ((2026 - 1980) << 9) | (3 << 5) | 14  # 2026-03-14
TIME = (15 << 11) | (9 << 5)  # 15:09:00


def build(files: dict[str, bytes], deleted: tuple[str, ...] = ()) -> tuple[bytes, dict[str, int]]:
    """Return the image and the byte offset of each file's content."""
    image = bytearray(SECTORS * SECTOR)
    boot = struct.pack(
        "<3s8sHBHBHHBHHHIIBBBI11s8s",
        b"\xeb\x3c\x90", b"MSDOS5.0", SECTOR, 1, RESERVED, FATS, ROOT_ENTRIES, SECTORS, 0xF0, FAT_SECTORS, 18, 2, 0, 0,
        0, 0, 0x29, 0x20260314, b"TESTIMAGE  ", b"FAT12   ",
    )  # fmt: skip
    image[: len(boot)] = boot
    image[510:512] = b"\x55\xaa"

    fat = [0xFF0, 0xFFF] + [0] * (FAT_SECTORS * SECTOR * 2 // 3 - 2)
    cluster, offsets = 2, {}
    for index, (name, data) in enumerate(files.items()):
        base, _, extension = name.upper().partition(".")
        entry_name = base.ljust(8).encode() + extension.ljust(3).encode()
        if name in deleted:
            entry_name = b"\xe5" + entry_name[1:]
        count = max(1, -(-len(data) // SECTOR))
        entry = struct.pack(
            "<11sBBBHHHHHHHI", entry_name, 0x20, 0, 0, TIME, DATE, DATE, 0, TIME, DATE, cluster, len(data)
        )
        at = ROOT_START * SECTOR + index * 32
        image[at : at + 32] = entry
        start = (DATA_START + cluster - 2) * SECTOR
        image[start : start + len(data)] = data
        offsets[name] = start
        if name not in deleted:
            for c in range(cluster, cluster + count):
                fat[c] = c + 1 if c < cluster + count - 1 else 0xFFF
        cluster += count

    packed = bytearray()
    for a, b in zip(fat[::2], fat[1::2], strict=False):
        packed += bytes((a & 0xFF, (a >> 8) | ((b & 0xF) << 4), b >> 4))
    packed = packed[: FAT_SECTORS * SECTOR].ljust(FAT_SECTORS * SECTOR, b"\0")
    for copy in range(FATS):
        at = (RESERVED + copy * FAT_SECTORS) * SECTOR
        image[at : at + len(packed)] = packed
    return bytes(image), offsets
