#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Pure-Python Nested GPT Partition Layout Planner, Builder & Verifier.

Supports both 4096-byte (UFS 4Kn) and 512-byte (eMMC) logical sector disks.
Builds a UEFI-compliant Protective MBR + Primary GPT + Backup GPT strictly
within a bounded userdata virtual disk — NEVER touches outer device GPT or NV!
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
import uuid
import zlib

GPT_SIGNATURE = b"EFI PART"
GPT_REVISION_1_0 = 0x00010000
GPT_HEADER_SIZE = 92
GPT_ENTRY_SIZE = 128
GPT_ENTRY_COUNT = 128

# Standard UEFI / Windows GPT Partition Type GUIDs
GUID_ESP = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
GUID_MSR = uuid.UUID("E3C9E316-0B5C-4DB8-817D-F92DF00215AE")
GUID_BASIC_DATA = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")
GUID_WINRE = uuid.UUID("DE94BBA4-06D1-4D40-A16A-BFD50179D6AC")


class GptError(ValueError):
    """Raised when a disk geometry or GPT structure fails validation."""


@dataclass
class GptPartitionSpec:
    name: str
    type_guid: uuid.UUID
    unique_guid: uuid.UUID
    first_lba: int
    last_lba: int
    attributes: int = 0

    @property
    def sectors(self) -> int:
        return self.last_lba - self.first_lba + 1

    def to_dict(self, sector_bytes: int) -> dict:
        return {
            "name": self.name,
            "type_guid": str(self.type_guid).upper(),
            "unique_guid": str(self.unique_guid).upper(),
            "first_lba": self.first_lba,
            "last_lba": self.last_lba,
            "sectors": self.sectors,
            "bytes": self.sectors * sector_bytes,
            "mib": round((self.sectors * sector_bytes) / (1024 ** 2), 2),
        }


@dataclass
class NestedGptPlan:
    disk_bytes: int
    sector_bytes: int
    total_lbas: int
    disk_guid: uuid.UUID
    first_usable_lba: int
    last_usable_lba: int
    partitions: list[GptPartitionSpec]

    def to_dict(self) -> dict:
        return {
            "disk_bytes": self.disk_bytes,
            "sector_bytes": self.sector_bytes,
            "total_lbas": self.total_lbas,
            "disk_guid": str(self.disk_guid).upper(),
            "first_usable_lba": self.first_usable_lba,
            "last_usable_lba": self.last_usable_lba,
            "partitions": [p.to_dict(self.sector_bytes) for p in self.partitions],
        }


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def _deterministic_uuid(seed: str) -> uuid.UUID:
    ns = uuid.UUID("9A5C2000-5A4E-4943-8002-52454E4E5350")
    return uuid.uuid5(ns, seed)


def plan_nested_windows_gpt(
    disk_bytes: int,
    sector_bytes: int = 4096,
    esp_mib: int = 512,
    msr_mib: int = 16,
    data_gib: int = 0,
    alignment_bytes: int = 1024 * 1024,
    disk_guid: uuid.UUID | None = None,
) -> NestedGptPlan:
    """Plan a 1 MiB-aligned UEFI Nested GPT layout (ESP + MSR + Windows [+ optional Data])."""
    if sector_bytes not in (512, 4096):
        raise GptError(f"Unsupported sector_bytes={sector_bytes}; must be 512 or 4096")
    if disk_bytes <= 0 or (disk_bytes % sector_bytes) != 0:
        raise GptError(f"disk_bytes ({disk_bytes}) must be a positive multiple of sector_bytes ({sector_bytes})")
    if alignment_bytes < sector_bytes or (alignment_bytes % sector_bytes) != 0:
        raise GptError("alignment_bytes must be a multiple of sector_bytes")

    total_lbas = disk_bytes // sector_bytes
    entry_array_bytes = GPT_ENTRY_COUNT * GPT_ENTRY_SIZE  # 16,384 B
    entry_sectors = (entry_array_bytes + sector_bytes - 1) // sector_bytes
    first_usable_lba = 2 + entry_sectors
    last_usable_lba = total_lbas - 2 - entry_sectors
    align_lba = alignment_bytes // sector_bytes

    if last_usable_lba <= first_usable_lba + 4 * align_lba:
        raise GptError(f"Disk too small ({disk_bytes} B) for Nested Windows GPT")

    def align_up(lba: int) -> int:
        return ((lba + align_lba - 1) // align_lba) * align_lba

    def align_down(lba: int) -> int:
        return (lba // align_lba) * align_lba

    cursor = align_up(first_usable_lba)
    usable_end_excl = align_down(last_usable_lba + 1)

    esp_lbas = (esp_mib * 1024 * 1024) // sector_bytes
    msr_lbas = (msr_mib * 1024 * 1024) // sector_bytes
    data_lbas = (data_gib * 1024 * 1024 * 1024) // sector_bytes if data_gib > 0 else 0

    if esp_mib < 100:
        raise GptError(f"ESP size ({esp_mib} MiB) too small for Windows UEFI boot (min 100 MiB)")

    parts: list[GptPartitionSpec] = []

    # 1. EFI System Partition (FAT32)
    esp_start = cursor
    esp_end = esp_start + esp_lbas - 1
    parts.append(GptPartitionSpec("SAN_ESP", GUID_ESP, _deterministic_uuid("SAN_ESP"), esp_start, esp_end))
    cursor = align_up(esp_end + 1)

    # 2. Microsoft Reserved Partition (MSR)
    if msr_lbas > 0:
        msr_start = cursor
        msr_end = msr_start + msr_lbas - 1
        parts.append(GptPartitionSpec("MSR", GUID_MSR, _deterministic_uuid("SAN_MSR"), msr_start, msr_end))
        cursor = align_up(msr_end + 1)

    # 3. Windows NTFS (+ optional Data NTFS split)
    remaining = usable_end_excl - cursor
    if data_lbas > 0:
        win_lbas = align_down(remaining - data_lbas)
        min_win = (8 * 1024 ** 3) // sector_bytes
        if win_lbas < min_win:
            raise GptError(
                f"Not enough space for Windows + {data_gib} GiB Data partition "
                f"(Windows would only get {win_lbas * sector_bytes / (1024**3):.2f} GiB, need >= 8 GiB)"
            )
        win_start = cursor
        win_end = win_start + win_lbas - 1
        parts.append(GptPartitionSpec("SAN_Windows", GUID_BASIC_DATA, _deterministic_uuid("SAN_WIN"), win_start, win_end))
        cursor = align_up(win_end + 1)

        data_start = cursor
        data_end = usable_end_excl - 1
        parts.append(GptPartitionSpec("SAN_Data", GUID_BASIC_DATA, _deterministic_uuid("SAN_DATA"), data_start, data_end))
    else:
        win_lbas = usable_end_excl - cursor
        if win_lbas <= align_lba:
            raise GptError("Not enough space remaining for Windows NTFS partition")
        win_start = cursor
        win_end = usable_end_excl - 1
        parts.append(GptPartitionSpec("SAN_Windows", GUID_BASIC_DATA, _deterministic_uuid("SAN_WIN"), win_start, win_end))

    # Bounds sanity check
    for p in parts:
        if p.first_lba < first_usable_lba or p.last_lba > last_usable_lba or p.first_lba > p.last_lba:
            raise GptError(f"Partition '{p.name}' out of usable LBA range")

    return NestedGptPlan(
        disk_bytes=disk_bytes,
        sector_bytes=sector_bytes,
        total_lbas=total_lbas,
        disk_guid=disk_guid or _deterministic_uuid(f"SAN_DISK:{disk_bytes}:{sector_bytes}"),
        first_usable_lba=first_usable_lba,
        last_usable_lba=last_usable_lba,
        partitions=parts,
    )


def build_protective_mbr(total_lbas: int, sector_bytes: int) -> bytes:
    """Build LBA 0 Protective MBR (partition type 0xEE covering disk)."""
    buf = bytearray(sector_bytes)
    size_lba = min(total_lbas - 1, 0xFFFFFFFF)
    # Entry 0 at byte 446: boot=0, start_chs=00 02 00, type=0xEE, end_chs=FF FF FF, start_lba=1, size_lba
    struct.pack_into(
        "<BBBBBBBBII",
        buf,
        446,
        0x00, 0x00, 0x02, 0x00,
        0xEE, 0xFF, 0xFF, 0xFF,
        1, size_lba,
    )
    buf[510] = 0x55
    buf[511] = 0xAA
    return bytes(buf)


def build_partition_entries(partitions: list[GptPartitionSpec]) -> bytes:
    if len(partitions) > GPT_ENTRY_COUNT:
        raise GptError(f"Too many partitions ({len(partitions)} > {GPT_ENTRY_COUNT})")
    arr = bytearray(GPT_ENTRY_COUNT * GPT_ENTRY_SIZE)
    for idx, p in enumerate(partitions):
        off = idx * GPT_ENTRY_SIZE
        arr[off : off + 16] = p.type_guid.bytes_le
        arr[off + 16 : off + 32] = p.unique_guid.bytes_le
        struct.pack_into("<QQQ", arr, off + 32, p.first_lba, p.last_lba, p.attributes)
        name_utf16 = p.name[:35].encode("utf-16-le")
        arr[off + 56 : off + 56 + len(name_utf16)] = name_utf16
    return bytes(arr)


def build_gpt_header(
    plan: NestedGptPlan,
    entries_crc32: int,
    *,
    is_backup: bool,
) -> bytes:
    sb = plan.sector_bytes
    entry_sectors = (GPT_ENTRY_COUNT * GPT_ENTRY_SIZE + sb - 1) // sb
    if not is_backup:
        my_lba = 1
        alt_lba = plan.total_lbas - 1
        entries_lba = 2
    else:
        my_lba = plan.total_lbas - 1
        alt_lba = 1
        entries_lba = plan.total_lbas - 1 - entry_sectors

    hdr = bytearray(sb)
    struct.pack_into(
        "<8sIIIIQQQQ16sQIII",
        hdr,
        0,
        GPT_SIGNATURE,
        GPT_REVISION_1_0,
        GPT_HEADER_SIZE,
        0,  # CRC32 placeholder
        0,
        my_lba,
        alt_lba,
        plan.first_usable_lba,
        plan.last_usable_lba,
        plan.disk_guid.bytes_le,
        entries_lba,
        GPT_ENTRY_COUNT,
        GPT_ENTRY_SIZE,
        entries_crc32,
    )
    crc = _crc32(bytes(hdr[:GPT_HEADER_SIZE]))
    struct.pack_into("<I", hdr, 16, crc)
    return bytes(hdr)


def build_gpt_blocks(plan: NestedGptPlan) -> tuple[bytes, bytes]:
    """
    Return `(head_bytes, tail_bytes)`:
      - `head_bytes`: LBA 0 (PMBR) + LBA 1 (Primary GPT Header) + Primary Partition Entries
      - `tail_bytes`: Backup Partition Entries + Last LBA (Backup GPT Header)
    """
    pmbr = build_protective_mbr(plan.total_lbas, plan.sector_bytes)
    entries = build_partition_entries(plan.partitions)
    ent_crc = _crc32(entries)
    pri_hdr = build_gpt_header(plan, ent_crc, is_backup=False)
    bak_hdr = build_gpt_header(plan, ent_crc, is_backup=True)
    return pmbr + pri_hdr + entries, entries + bak_hdr


def verify_gpt_image(raw_head: bytes, raw_tail: bytes, total_lbas: int, sector_bytes: int) -> dict:
    """Verify PMBR, Primary GPT Header + CRC32, Backup GPT Header + CRC32, and matching entry tables."""
    if len(raw_head) < 2 * sector_bytes + GPT_ENTRY_COUNT * GPT_ENTRY_SIZE:
        raise GptError("raw_head truncated")
    if len(raw_tail) < sector_bytes + GPT_ENTRY_COUNT * GPT_ENTRY_SIZE:
        raise GptError("raw_tail truncated")

    # 1. Protective MBR check
    if raw_head[510:512] != b"\x55\xAA" or raw_head[446 + 4] != 0xEE:
        raise GptError("Invalid Protective MBR at LBA 0")

    entry_bytes = GPT_ENTRY_COUNT * GPT_ENTRY_SIZE

    def _parse_hdr(sec: bytes, expected_lba: int) -> tuple[int, int, bytes]:
        if sec[:8] != GPT_SIGNATURE:
            raise GptError(f"Missing EFI PART signature at LBA {expected_lba}")
        hdr_size = struct.unpack_from("<I", sec, 12)[0]
        stored_crc = struct.unpack_from("<I", sec, 16)[0]
        check = bytearray(sec[:hdr_size])
        struct.pack_into("<I", check, 16, 0)
        calc_crc = _crc32(bytes(check))
        if calc_crc != stored_crc:
            raise GptError(f"GPT header CRC32 mismatch at LBA {expected_lba}")
        my_lba, alt_lba = struct.unpack_from("<QQ", sec, 24)
        if my_lba != expected_lba:
            raise GptError(f"GPT MyLBA={my_lba} != expected {expected_lba}")
        disk_guid = sec[56:72]
        ent_crc = struct.unpack_from("<I", sec, 88)[0]
        return alt_lba, ent_crc, disk_guid

    pri_hdr = raw_head[sector_bytes : 2 * sector_bytes]
    pri_entries = raw_head[2 * sector_bytes : 2 * sector_bytes + entry_bytes]
    bak_entries = raw_tail[:entry_bytes]
    bak_hdr = raw_tail[entry_bytes : entry_bytes + sector_bytes]

    pri_alt, pri_ent_crc, pri_guid = _parse_hdr(pri_hdr, 1)
    bak_alt, bak_ent_crc, bak_guid = _parse_hdr(bak_hdr, total_lbas - 1)

    if pri_alt != total_lbas - 1 or bak_alt != 1:
        raise GptError("Primary/Backup GPT AlternateLBA cross-link mismatch")
    if pri_guid != bak_guid:
        raise GptError("Primary/Backup DiskGUID mismatch")
    if _crc32(pri_entries) != pri_ent_crc or _crc32(bak_entries) != bak_ent_crc:
        raise GptError("GPT partition array CRC32 mismatch")
    if pri_entries != bak_entries:
        raise GptError("Primary and Backup GPT partition arrays differ")

    active_names: list[str] = []
    for i in range(GPT_ENTRY_COUNT):
        ent = pri_entries[i * GPT_ENTRY_SIZE : (i + 1) * GPT_ENTRY_SIZE]
        if ent[:16] == b"\x00" * 16:
            continue
        raw_name = ent[56:128].decode("utf-16-le", errors="ignore").rstrip("\x00")
        active_names.append(raw_name)

    return {
        "valid": True,
        "sector_bytes": sector_bytes,
        "total_lbas": total_lbas,
        "disk_guid": str(uuid.UUID(bytes_le=pri_guid)).upper(),
        "partitions": active_names,
    }
