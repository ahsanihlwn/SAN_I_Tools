#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Pure-Python Fixed VHDX v1 Generator ([MS-VHDX] Compliant).

Why this exists:
  - Windows `New-VHD` requires the optional Hyper-V PowerShell feature, which
    most end-user Windows Home/Pro PCs do NOT have installed.
  - Windows built-in `vhdmp.sys` (`Mount-DiskImage` / `diskpart attach vdisk`)
    DOES work on EVERY Windows 10/11 PC and natively supports 4096-byte (4Kn)
    logical sectors needed to match UFS storage!
  - Because this generator writes a Fixed VHDX with a linear contiguous payload
    starting at `VHDX_PAYLOAD_OFFSET = 4 MiB`, `sparse_img.py` can convert the
    populated VHDX straight into an Android Sparse `.simg` without an extra
    full-disk raw copy!
"""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import struct
import uuid

VHDX_PAYLOAD_OFFSET = 4 * 1024 * 1024  # 4 MiB
VHDX_LOG_OFFSET = 1 * 1024 * 1024      # 1 MiB
VHDX_META_OFFSET = 2 * 1024 * 1024     # 2 MiB
VHDX_BAT_OFFSET = 3 * 1024 * 1024      # 3 MiB
VHDX_REGION_LEN = 1 * 1024 * 1024      # 1 MiB

# [MS-VHDX] Region & Metadata GUIDs
GUID_BAT_REGION = uuid.UUID("2DC27766-F623-4200-9D64-115E9BFD4A08")
GUID_META_REGION = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E")

GUID_META_FILE_PARAMS = uuid.UUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
GUID_META_VDISK_SIZE = uuid.UUID("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
GUID_META_PAGE83 = uuid.UUID("BECA12AB-B2E6-4523-93EF-C309E000C746")
GUID_META_LOGICAL_SEC = uuid.UUID("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")
GUID_META_PHYSICAL_SEC = uuid.UUID("CDA348C7-445D-4471-9CC9-E9885251C556")


def _build_crc32c_table() -> list[int]:
    poly = 0x82F63B78  # Castagnoli reversed
    tbl: list[int] = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ poly if (c & 1) else (c >> 1)
        tbl.append(c)
    return tbl


_CRC32C_TABLE = _build_crc32c_table()


def crc32c(data: bytes) -> int:
    c = 0xFFFFFFFF
    tbl = _CRC32C_TABLE
    for b in data:
        c = tbl[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def _make_vhdx_header(seq: int, file_guid: uuid.UUID, data_guid: uuid.UUID) -> bytes:
    hdr = bytearray(4096)
    hdr[0:4] = b"head"
    struct.pack_into("<Q", hdr, 8, seq)
    hdr[16:32] = file_guid.bytes_le
    hdr[32:48] = data_guid.bytes_le
    # LogGuid at 48..64 stays zero (clean, no log replay)
    struct.pack_into("<HHIQ", hdr, 64, 0, 1, VHDX_REGION_LEN, VHDX_LOG_OFFSET)
    struct.pack_into("<I", hdr, 4, crc32c(bytes(hdr)))
    return bytes(hdr)


def _make_region_table() -> bytes:
    tbl = bytearray(65536)
    tbl[0:4] = b"regi"
    struct.pack_into("<II", tbl, 8, 2, 0)  # 2 entries: BAT + Metadata

    # Entry 0: BAT
    tbl[16:32] = GUID_BAT_REGION.bytes_le
    struct.pack_into("<QII", tbl, 32, VHDX_BAT_OFFSET, VHDX_REGION_LEN, 1)

    # Entry 1: Metadata
    tbl[48:64] = GUID_META_REGION.bytes_le
    struct.pack_into("<QII", tbl, 64, VHDX_META_OFFSET, VHDX_REGION_LEN, 1)

    struct.pack_into("<I", tbl, 4, crc32c(bytes(tbl)))
    return bytes(tbl)


def _make_metadata_region(
    virtual_size: int,
    block_size: int,
    logical_sector_size: int,
    physical_sector_size: int,
    disk_guid: uuid.UUID,
    *,
    leave_blocks_allocated: bool = True,
) -> bytes:
    meta = bytearray(VHDX_REGION_LEN)
    meta[0:8] = b"metadata"
    file_param_flags = 1 if leave_blocks_allocated else 0
    items: list[tuple[uuid.UUID, int, bytes]] = [
        # (ItemId, Flags, Payload) — Flags: IsUser=1, IsVirtualDisk=2, IsRequired=4
        (GUID_META_FILE_PARAMS, 4, struct.pack("<II", block_size, file_param_flags)),
        (GUID_META_VDISK_SIZE, 6, struct.pack("<Q", virtual_size)),
        (GUID_META_PAGE83, 6, disk_guid.bytes_le),
        (GUID_META_LOGICAL_SEC, 6, struct.pack("<I", logical_sector_size)),
        (GUID_META_PHYSICAL_SEC, 6, struct.pack("<I", physical_sector_size)),
    ]
    struct.pack_into("<HH", meta, 8, 0, len(items))

    data_off = 65536  # Metadata items start at 64 KiB inside Metadata Region
    for idx, (gid, flags, payload) in enumerate(items):
        ent_off = 32 + idx * 32
        meta[ent_off : ent_off + 16] = gid.bytes_le
        struct.pack_into("<IIII", meta, ent_off + 16, data_off, len(payload), flags, 0)
        meta[data_off : data_off + len(payload)] = payload
        data_off += (len(payload) + 7) & ~7
    return bytes(meta)


def _make_linear_bat(virtual_size: int, block_size: int, logical_sector_size: int) -> bytes:
    num_blocks = virtual_size // block_size
    chunk_ratio = ((1 << 23) * logical_sector_size) // block_size
    total_bat_entries = num_blocks + (num_blocks // chunk_ratio)
    if total_bat_entries * 8 > VHDX_REGION_LEN:
        raise ValueError(
            f"Virtual disk ({virtual_size} B) exceeds 1 MiB BAT capacity at block_size={block_size}"
        )
    bat = bytearray(VHDX_REGION_LEN)
    for i in range(num_blocks):
        bat_idx = i + (i // chunk_ratio)
        file_off = VHDX_PAYLOAD_OFFSET + i * block_size
        # State = 6 (PAYLOAD_BLOCK_FULLY_PRESENT), FileOffsetMB in bits [63:20]
        entry = (file_off & ~0xFFFFF) | 6
        struct.pack_into("<Q", bat, bat_idx * 8, entry)
    return bytes(bat)


def create_fixed_vhdx(
    output_path: Path,
    virtual_size_bytes: int,
    logical_sector_size: int = 4096,
    physical_sector_size: int = 4096,
    creator: str = "RennsProject SAN_I_Tools",
) -> dict:
    """
    Create a valid Fixed VHDX v1 disk file with contiguous payload at `0x400000`.
    Supports both 4096-byte (UFS 4Kn) and 512-byte (eMMC) logical sectors.
    """
    if logical_sector_size not in (512, 4096):
        raise ValueError("logical_sector_size must be 512 or 4096")
    if physical_sector_size not in (512, 4096) or physical_sector_size < logical_sector_size:
        raise ValueError("physical_sector_size must be 512 or 4096 and >= logical_sector_size")

    block_size = 32 * 1024 * 1024 if virtual_size_bytes > 200 * 1024 ** 3 else 2 * 1024 * 1024
    if virtual_size_bytes <= 0 or (virtual_size_bytes % block_size) != 0:
        raise ValueError(f"virtual_size_bytes must be a positive multiple of {block_size} bytes")

    file_guid = uuid.uuid4()
    data_guid = uuid.uuid4()
    disk_guid = uuid.uuid4()

    # Build 4 MiB VHDX prefix
    ident = bytearray(65536)
    ident[0:8] = b"vhdxfile"
    enc_creator = creator[:255].encode("utf-16-le")
    ident[8 : 8 + len(enc_creator)] = enc_creator

    h1 = _make_vhdx_header(1, file_guid, data_guid) + b"\x00" * (65536 - 4096)
    h2 = _make_vhdx_header(2, file_guid, data_guid) + b"\x00" * (65536 - 4096)
    rt = _make_region_table()
    # Pad from 0x50000 to 0x100000 (header region end) + 1 MiB empty log region
    pad_to_meta = b"\x00" * (VHDX_META_OFFSET - 5 * 65536)
    meta = _make_metadata_region(virtual_size_bytes, block_size, logical_sector_size, physical_sector_size, disk_guid)
    bat = _make_linear_bat(virtual_size_bytes, block_size, logical_sector_size)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("wb") as fh:
        fh.write(ident)
        fh.write(h1)
        fh.write(h2)
        fh.write(rt)
        fh.write(rt)
        fh.write(pad_to_meta)
        fh.write(meta)
        fh.write(bat)
        assert fh.tell() == VHDX_PAYLOAD_OFFSET
        # Extend file to full fixed size (sparse on NTFS host filesystem until written!)
        fh.seek(VHDX_PAYLOAD_OFFSET + virtual_size_bytes - 1)
        fh.write(b"\x00")

    return {
        "vhdx_path": str(output_path),
        "virtual_size_bytes": virtual_size_bytes,
        "logical_sector_size": logical_sector_size,
        "physical_sector_size": physical_sector_size,
        "block_size": block_size,
        "payload_offset": VHDX_PAYLOAD_OFFSET,
        "disk_guid": str(disk_guid).upper(),
    }


def _create_dynamic_vhdx_win32(
    output_path: Path,
    virtual_size_bytes: int,
    block_size: int,
    logical_sector_size: int,
    physical_sector_size: int,
) -> bool:
    """Create a 100% Microsoft-native Dynamic VHDX via built-in virtdisk.dll (no Hyper-V required)."""
    if os.name != "nt":
        return False
    from ctypes import wintypes

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _VIRTUAL_STORAGE_TYPE(ctypes.Structure):
        _fields_ = [("DeviceId", wintypes.ULONG), ("VendorId", _GUID)]

    class _CREATE_V2(ctypes.Structure):
        _fields_ = [
            ("UniqueId", _GUID),
            ("MaximumSize", ctypes.c_ulonglong),
            ("BlockSizeInBytes", wintypes.ULONG),
            ("SectorSizeInBytes", wintypes.ULONG),
            ("PhysicalSectorSizeInBytes", wintypes.ULONG),
            ("ParentPath", wintypes.LPCWSTR),
            ("SourcePath", wintypes.LPCWSTR),
            ("OpenFlags", wintypes.ULONG),
            ("ParentVirtualStorageType", _VIRTUAL_STORAGE_TYPE),
            ("SourceVirtualStorageType", _VIRTUAL_STORAGE_TYPE),
            ("ResiliencyGuid", _GUID),
        ]

    class _CREATE_PARAMS(ctypes.Structure):
        _fields_ = [("Version", wintypes.ULONG), ("Version2", _CREATE_V2)]

    try:
        virtdisk = ctypes.WinDLL("virtdisk.dll")
    except OSError:
        return False

    virtdisk.CreateVirtualDisk.argtypes = [
        ctypes.POINTER(_VIRTUAL_STORAGE_TYPE),
        wintypes.LPCWSTR,
        wintypes.ULONG,
        wintypes.LPVOID,
        wintypes.ULONG,
        wintypes.ULONG,
        ctypes.POINTER(_CREATE_PARAMS),
        wintypes.LPVOID,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    virtdisk.CreateVirtualDisk.restype = wintypes.DWORD

    ms_vendor = _GUID(
        0xEC984AEC,
        0xA0F9,
        0x47E9,
        (ctypes.c_ubyte * 8)(0x90, 0x1F, 0x71, 0x41, 0x5A, 0x66, 0x34, 0x5B),
    )
    vst = _VIRTUAL_STORAGE_TYPE(3, ms_vendor)  # VIRTUAL_STORAGE_TYPE_DEVICE_VHDX = 3

    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        output_path.unlink()

    import time

    last_rc = 0
    for attempt in range(4):
        uid = uuid.uuid4()
        params = _CREATE_PARAMS()
        params.Version = 2
        params.Version2.UniqueId = _GUID(
            uid.fields[0],
            uid.fields[1],
            uid.fields[2],
            (ctypes.c_ubyte * 8)(*uid.bytes[8:16]),
        )
        params.Version2.MaximumSize = virtual_size_bytes
        params.Version2.BlockSizeInBytes = block_size
        params.Version2.SectorSizeInBytes = logical_sector_size
        params.Version2.PhysicalSectorSizeInBytes = physical_sector_size

        handle = wintypes.HANDLE()
        rc = virtdisk.CreateVirtualDisk(
            ctypes.byref(vst),
            str(output_path),
            0,  # VIRTUAL_DISK_ACCESS_NONE (valid with CREATE_VIRTUAL_DISK_VERSION_2)
            None,
            0,  # CREATE_VIRTUAL_DISK_FLAG_NONE = Dynamic
            0,
            ctypes.byref(params),
            None,
            ctypes.byref(handle),
        )
        if rc == 0:
            ctypes.windll.kernel32.CloseHandle(handle)
            return True
        last_rc = rc
        if output_path.exists():
            try:
                output_path.unlink()
            except OSError:
                pass
        # Retry transient vhdmp cold-start / ERROR_NOT_FOUND (0x490)
        if rc == 0x490 and attempt < 3:
            time.sleep(0.5)
            continue
        break
    raise OSError(f"virtdisk.dll CreateVirtualDisk failed with Win32 error 0x{last_rc:08x}")


def create_dynamic_vhdx(
    output_path: Path,
    virtual_size_bytes: int,
    logical_sector_size: int = 4096,
    physical_sector_size: int = 4096,
    creator: str = "RennsProject SAN_I_Tools",
) -> dict:
    """
    Create a valid Dynamic VHDX v1 disk file (4 MiB initial size on disk!).
    On Windows, uses built-in virtdisk.dll CreateVirtualDisk (zero Hyper-V needed)
    for 100% native vhdmp.sys compatibility; falls back to pure Python on Linux/macOS.
    """
    if logical_sector_size not in (512, 4096):
        raise ValueError("logical_sector_size must be 512 or 4096")
    if physical_sector_size not in (512, 4096) or physical_sector_size < logical_sector_size:
        raise ValueError("physical_sector_size must be 512 or 4096 and >= logical_sector_size")

    block_size = 32 * 1024 * 1024 if virtual_size_bytes > 200 * 1024 ** 3 else 2 * 1024 * 1024
    if virtual_size_bytes <= 0 or (virtual_size_bytes % block_size) != 0:
        raise ValueError(f"virtual_size_bytes must be a positive multiple of {block_size} bytes")

    if _create_dynamic_vhdx_win32(
        output_path, virtual_size_bytes, block_size, logical_sector_size, physical_sector_size
    ):
        info = inspect_vhdx(output_path)
        return {
            "vhdx_path": str(output_path),
            "virtual_size_bytes": info["virtual_size_bytes"],
            "logical_sector_size": info["logical_sector_size"],
            "physical_sector_size": info["physical_sector_size"],
            "block_size": info["block_size"],
            "is_dynamic": True,
            "payload_offset": info["payload_offset"],
            "backend": "win32_virtdisk",
        }

    num_blocks = virtual_size_bytes // block_size
    chunk_ratio = ((1 << 23) * logical_sector_size) // block_size
    total_bat_entries = num_blocks + (num_blocks // chunk_ratio)
    if total_bat_entries * 8 > VHDX_REGION_LEN:
        raise ValueError(
            f"Virtual disk ({virtual_size_bytes} B) exceeds 1 MiB BAT capacity at block_size={block_size}"
        )

    file_guid = uuid.uuid4()
    data_guid = uuid.uuid4()
    disk_guid = uuid.uuid4()

    ident = bytearray(65536)
    ident[0:8] = b"vhdxfile"
    enc_creator = creator[:255].encode("utf-16-le")
    ident[8 : 8 + len(enc_creator)] = enc_creator

    h1 = _make_vhdx_header(1, file_guid, data_guid) + b"\x00" * (65536 - 4096)
    h2 = _make_vhdx_header(2, file_guid, data_guid) + b"\x00" * (65536 - 4096)
    rt = _make_region_table()
    pad_to_meta = b"\x00" * (VHDX_META_OFFSET - 5 * 65536)
    meta = _make_metadata_region(
        virtual_size_bytes,
        block_size,
        logical_sector_size,
        physical_sector_size,
        disk_guid,
        leave_blocks_allocated=False,
    )
    empty_bat = b"\x00" * VHDX_REGION_LEN

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("wb") as fh:
        fh.write(ident)
        fh.write(h1)
        fh.write(h2)
        fh.write(rt)
        fh.write(rt)
        fh.write(pad_to_meta)
        fh.write(meta)
        fh.write(empty_bat)
        assert fh.tell() == VHDX_PAYLOAD_OFFSET

    return {
        "vhdx_path": str(output_path),
        "virtual_size_bytes": virtual_size_bytes,
        "logical_sector_size": logical_sector_size,
        "physical_sector_size": physical_sector_size,
        "block_size": block_size,
        "is_dynamic": True,
        "payload_offset": VHDX_PAYLOAD_OFFSET,
        "disk_guid": str(disk_guid).upper(),
    }


def inspect_vhdx(path: Path) -> dict:
    """Validate VHDX headers (CRC-32C + clean log), Region Table, Metadata, and BAT geometry."""
    with path.open("rb") as fh:
        ident = fh.read(65536)
        if ident[:8] != b"vhdxfile":
            raise ValueError(f"{path} is not a VHDX file")

        valid_headers: list[tuple[int, bytes]] = []
        for off in (0x10000, 0x20000):
            fh.seek(off)
            h = fh.read(4096)
            if len(h) != 4096 or h[:4] != b"head":
                continue
            stored = struct.unpack_from("<I", h, 4)[0]
            chk = bytearray(h)
            struct.pack_into("<I", chk, 4, 0)
            if crc32c(bytes(chk)) == stored:
                seq = struct.unpack_from("<Q", h, 8)[0]
                valid_headers.append((seq, h))

        if not valid_headers:
            raise ValueError("No valid VHDX header (CRC-32C mismatch in both header1 and header2)")
        valid_headers.sort(key=lambda item: item[0], reverse=True)
        active_seq, active_hdr = valid_headers[0]
        log_guid = uuid.UUID(bytes_le=active_hdr[48:64])
        log_clean = log_guid.int == 0

        fh.seek(0x30000)
        rt = fh.read(65536)
        if rt[:4] != b"regi":
            raise ValueError("Invalid region table signature")
        rt_stored = struct.unpack_from("<I", rt, 4)[0]
        rt_chk = bytearray(rt)
        struct.pack_into("<I", rt_chk, 4, 0)
        if crc32c(bytes(rt_chk)) != rt_stored:
            raise ValueError("CRC-32C mismatch in region table")

        entry_count = struct.unpack_from("<I", rt, 8)[0]
        bat_offset = bat_length = meta_offset = meta_length = 0
        for i in range(entry_count):
            eoff = 16 + i * 32
            gid = uuid.UUID(bytes_le=rt[eoff : eoff + 16])
            foff, flen = struct.unpack_from("<QI", rt, eoff + 16)
            if gid == GUID_BAT_REGION:
                bat_offset, bat_length = foff, flen
            elif gid == GUID_META_REGION:
                meta_offset, meta_length = foff, flen
        if not bat_offset or not meta_offset:
            raise ValueError("VHDX region table missing BAT or Metadata region")

        fh.seek(meta_offset)
        meta = fh.read(min(meta_length, 262144))
        if meta[:8] != b"metadata":
            raise ValueError("Invalid metadata signature")
        count = struct.unpack_from("<H", meta, 10)[0]
        parsed: dict[str, int] = {}
        for i in range(count):
            off = 32 + i * 32
            gid = uuid.UUID(bytes_le=meta[off : off + 16])
            item_off, item_len = struct.unpack_from("<II", meta, off + 16)
            val = meta[item_off : item_off + item_len]
            if gid == GUID_META_VDISK_SIZE:
                parsed["virtual_size_bytes"] = struct.unpack("<Q", val)[0]
            elif gid == GUID_META_LOGICAL_SEC:
                parsed["logical_sector_size"] = struct.unpack("<I", val)[0]
            elif gid == GUID_META_PHYSICAL_SEC:
                parsed["physical_sector_size"] = struct.unpack("<I", val)[0]
            elif gid == GUID_META_FILE_PARAMS:
                parsed["block_size"], parsed["flags"] = struct.unpack("<II", val)

    block_size = parsed["block_size"]
    logical_sec = parsed["logical_sector_size"]
    virtual_size = parsed["virtual_size_bytes"]
    chunk_ratio = ((1 << 23) * logical_sec) // block_size
    return {
        "valid": True,
        "active_sequence": active_seq,
        "log_clean": log_clean,
        "is_dynamic": (parsed["flags"] & 1) == 0,
        "payload_offset": VHDX_PAYLOAD_OFFSET,
        "bat_offset": bat_offset,
        "bat_length": bat_length,
        "meta_offset": meta_offset,
        "meta_length": meta_length,
        "chunk_ratio": chunk_ratio,
        "num_blocks": virtual_size // block_size,
        **parsed,
    }


def inspect_fixed_vhdx(path: Path) -> dict:
    """Backwards-compatible alias for inspect_vhdx()."""
    return inspect_vhdx(path)
