#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
r"""
SAN_I_Tools — Pure-Python Streaming Virtual Installer Flashdisk Builder
(Nested 4Kn/512B GPT + FAT32 SAN_ESP + exFAT SAN_INSTALLER -> Android Sparse .simg).

Why this exists:
  - Instead of unpacking a 7.6 GiB Windows 11 ARM64 `install.wim` into ~20 GiB on
    the PC and then copying another ~18 GiB sparse image (~38 GiB PC disk space),
    `deploy-installer` builds a compact ~8.2 GiB Virtual Installer Flashdisk
    directly inside `userdata`:
      * Partition 1: `SAN_ESP` (1024 MiB FAT32, UEFI bootable) containing
        `\EFI\Boot\bootaa64.efi`, `\EFI\Microsoft\Boot\BCD` (testsigning=on),
        `\boot\boot.sdi`, and driver-injected `\sources\boot.wim`.
      * Partition 2: `SAN_INSTALLER` (exFAT, >4 GiB file support) streaming
        `\sources\install.wim` directly from the read-only ISO + `\$WinPEDriver$`
        + `\SAN_I\` Test Mode handoff assets.
      * Remaining ~218 GiB of `userdata` stays unallocated so official Windows 11
        Setup on the tablet installs directly onto internal UFS!
  - Streams straight into ONE single Android Sparse `.simg` file with ZERO
    intermediate full-disk raw or 28 GiB VHDX copy!
"""
from __future__ import annotations

from dataclasses import dataclass, field
import math
from pathlib import Path
import struct
from typing import Callable, Iterable
import uuid

from core.gpt_builder import (
    GUID_BASIC_DATA,
    GUID_ESP,
    GptPartitionSpec,
    NestedGptPlan,
    build_gpt_blocks,
    verify_gpt_image,
)
from core.sparse_img import (
    CHUNK_HEADER_SIZE,
    CHUNK_TYPE_DONT_CARE,
    CHUNK_TYPE_FILL,
    CHUNK_TYPE_RAW,
    SPARSE_HEADER_MAGIC,
    SPARSE_HEADER_SIZE,
    SPARSE_MAJOR,
    SPARSE_MINOR,
    verify_sparse_image,
)

GPT_TYPE_ESP = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
GPT_TYPE_BASIC_DATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"


@dataclass
class SourceFileSpec:
    """A single file to embed inside a FAT32 or exFAT volume."""

    rel_path: str  # Forward-slash relative path, e.g. "sources/install.wim"
    src_path: Path | None = None
    data: bytes | None = None

    def size(self) -> int:
        if self.data is not None:
            return len(self.data)
        assert self.src_path is not None
        return self.src_path.stat().st_size


@dataclass
class _DirNode:
    name: str
    subdirs: dict[str, "_DirNode"] = field(default_factory=dict)
    files: list[tuple[str, SourceFileSpec]] = field(default_factory=list)
    first_cluster: int = 0
    cluster_count: int = 0
    raw_dir_bytes: bytes = b""


def _build_tree(files: Iterable[SourceFileSpec]) -> _DirNode:
    root = _DirNode("")
    for spec in files:
        parts = [p for p in spec.rel_path.replace("\\", "/").strip("/").split("/") if p]
        if not parts:
            continue
        cur = root
        for d in parts[:-1]:
            key = d.upper()
            if key not in cur.subdirs:
                cur.subdirs[key] = _DirNode(d)
            cur = cur.subdirs[key]
        cur.files.append((parts[-1], spec))
    return root


# ==============================================================================
# Streaming Android Sparse (.simg) Writer (Zero Intermediate Raw/VHDX Copy!)
# ==============================================================================


class StreamingSparseWriter:
    """Writes a sequential virtual disk image straight into Android Sparse (.simg)."""

    def __init__(
        self,
        output_path: Path,
        total_bytes: int,
        block_size: int = 4096,
        max_raw_chunk_blocks: int = 16384,  # 64 MiB per RAW chunk
    ) -> None:
        if (total_bytes % block_size) != 0:
            raise ValueError(f"total_bytes ({total_bytes}) must be multiple of block_size ({block_size})")
        self.output_path = output_path
        self.total_bytes = total_bytes
        self.block_size = block_size
        self.total_blocks = total_bytes // block_size
        self.max_raw_chunk_blocks = max_raw_chunk_blocks

        self._fh = None
        self._pos = 0
        self._total_chunks = 0
        self._raw_blocks = 0
        self._skip_blocks = 0
        self._pending_kind: int | None = None
        self._pending_blocks = 0
        self._raw_hdr_pos = 0

    def __enter__(self) -> "StreamingSparseWriter":
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.output_path.open("wb")
        self._fh.write(b"\x00" * SPARSE_HEADER_SIZE)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._fh is None:
            return
        try:
            if exc_type is None:
                if self._pos < self.total_bytes:
                    self.write_zeros(self.total_bytes - self._pos)
                elif self._pos > self.total_bytes:
                    raise RuntimeError(f"Sparse stream overflowed ({self._pos} > {self.total_bytes})")
                self._flush()
                self._fh.seek(0)
                self._fh.write(
                    struct.pack(
                        "<IHHHHIIII",
                        SPARSE_HEADER_MAGIC,
                        SPARSE_MAJOR,
                        SPARSE_MINOR,
                        SPARSE_HEADER_SIZE,
                        CHUNK_HEADER_SIZE,
                        self.block_size,
                        self.total_blocks,
                        self._total_chunks,
                        0,
                    )
                )
        finally:
            self._fh.close()
            self._fh = None

    @property
    def position(self) -> int:
        return self._pos

    def _flush(self) -> None:
        assert self._fh is not None
        if self._pending_kind is None or self._pending_blocks == 0:
            return
        if self._pending_kind == CHUNK_TYPE_DONT_CARE:
            self._fh.write(struct.pack("<HHII", CHUNK_TYPE_DONT_CARE, 0, self._pending_blocks, CHUNK_HEADER_SIZE))
            self._skip_blocks += self._pending_blocks
        elif self._pending_kind == CHUNK_TYPE_FILL:
            self._fh.write(struct.pack("<HHIII", CHUNK_TYPE_FILL, 0, self._pending_blocks, CHUNK_HEADER_SIZE + 4, 0))
            self._skip_blocks += self._pending_blocks
        elif self._pending_kind == CHUNK_TYPE_RAW:
            cur_end = self._fh.tell()
            total_sz = CHUNK_HEADER_SIZE + self._pending_blocks * self.block_size
            self._fh.seek(self._raw_hdr_pos)
            self._fh.write(struct.pack("<HHII", CHUNK_TYPE_RAW, 0, self._pending_blocks, total_sz))
            self._fh.seek(cur_end)
            self._raw_blocks += self._pending_blocks
        self._total_chunks += 1
        self._pending_kind = None
        self._pending_blocks = 0

    def _ensure_raw_chunk(self, incoming_blocks: int) -> None:
        assert self._fh is not None
        if self._pending_kind != CHUNK_TYPE_RAW or (self._pending_blocks + incoming_blocks) > self.max_raw_chunk_blocks:
            self._flush()
            self._pending_kind = CHUNK_TYPE_RAW
            self._pending_blocks = 0
            self._raw_hdr_pos = self._fh.tell()
            self._fh.write(b"\x00" * CHUNK_HEADER_SIZE)

    def write_zeros(self, nbytes: int) -> None:
        if nbytes == 0:
            return
        if (nbytes % self.block_size) != 0:
            raise ValueError(f"write_zeros nbytes ({nbytes}) must be block-aligned ({self.block_size})")
        blocks = nbytes // self.block_size
        # Always emit CHUNK_TYPE_FILL(0) so fastboot explicitly zeroes FAT/exFAT/GPT metadata!
        while blocks > 0:
            take = min(blocks, self.max_raw_chunk_blocks)
            if self._pending_kind != CHUNK_TYPE_FILL or (self._pending_blocks + take) > self.max_raw_chunk_blocks:
                self._flush()
                self._pending_kind = CHUNK_TYPE_FILL
                self._pending_blocks = 0
            self._pending_blocks += take
            blocks -= take
        self._pos += nbytes

    def skip_to(self, target_byte_offset: int) -> None:
        """Advance across unallocated disk space using CHUNK_TYPE_DONT_CARE (never for FS metadata)."""
        if target_byte_offset < self._pos:
            raise ValueError(f"Cannot skip backwards in sparse stream ({target_byte_offset} < {self._pos})")
        nbytes = target_byte_offset - self._pos
        if nbytes == 0:
            return
        if (nbytes % self.block_size) != 0:
            raise ValueError(f"skip_to nbytes ({nbytes}) must be block-aligned ({self.block_size})")
        blocks = nbytes // self.block_size
        while blocks > 0:
            take = min(blocks, 0x7FFFFFFF)
            if self._pending_kind != CHUNK_TYPE_DONT_CARE or (self._pending_blocks + take) > 0x7FFFFFFF:
                self._flush()
                self._pending_kind = CHUNK_TYPE_DONT_CARE
                self._pending_blocks = 0
            self._pending_blocks += take
            blocks -= take
        self._pos += nbytes

    def seek_to(self, target_byte_offset: int) -> None:
        if target_byte_offset < self._pos:
            raise ValueError(f"Cannot seek backwards in sparse stream ({target_byte_offset} < {self._pos})")
        if target_byte_offset > self._pos:
            self.write_zeros(target_byte_offset - self._pos)

    def write_bytes(self, data: bytes) -> None:
        assert self._fh is not None
        if not data:
            return
        rem = len(data) % self.block_size
        if rem:
            data = data + b"\x00" * (self.block_size - rem)
        off = 0
        total = len(data)
        max_bytes = self.max_raw_chunk_blocks * self.block_size
        while off < total:
            piece = data[off : off + max_bytes]
            blks = len(piece) // self.block_size
            self._ensure_raw_chunk(blks)
            self._fh.write(piece)
            self._pending_blocks += blks
            self._pos += len(piece)
            off += len(piece)

    def write_file_stream(
        self,
        src_path: Path,
        padded_bytes: int,
        progress_cb: Callable[[int], None] | None = None,
    ) -> None:
        """Stream a large file directly from disk into sparse RAW chunks (zero full copy in RAM/disk)."""
        assert self._fh is not None
        if (padded_bytes % self.block_size) != 0:
            raise ValueError("padded_bytes must be block-aligned")
        file_sz = src_path.stat().st_size
        if file_sz > padded_bytes:
            raise ValueError(f"{src_path} ({file_sz}) exceeds allocated padded_bytes ({padded_bytes})")
        buf_size = 4 * 1024 * 1024  # 4 MiB streaming buffer
        written = 0
        with src_path.open("rb") as src:
            while written < file_sz:
                chunk = src.read(min(buf_size, file_sz - written))
                if not chunk:
                    raise EOFError(f"Unexpected EOF reading {src_path}")
                written += len(chunk)
                rem = len(chunk) % self.block_size
                if rem:
                    # Only happens on final chunk of file
                    chunk = chunk + b"\x00" * (self.block_size - rem)
                blks = len(chunk) // self.block_size
                self._ensure_raw_chunk(blks)
                self._fh.write(chunk)
                self._pending_blocks += blks
                self._pos += len(chunk)
                if progress_cb is not None:
                    progress_cb(len(chunk))
        actual_written = ((file_sz + self.block_size - 1) // self.block_size) * self.block_size
        if padded_bytes > actual_written:
            self.write_zeros(padded_bytes - actual_written)

    def summary(self) -> dict:
        out_sz = self.output_path.stat().st_size
        return {
            "output_path": str(self.output_path),
            "logical_bytes": self.total_bytes,
            "sparse_bytes": out_sz,
            "compression_ratio": round(out_sz / self.total_bytes, 4),
            "block_size": self.block_size,
            "total_blocks": self.total_blocks,
            "total_chunks": self._total_chunks,
            "raw_blocks": self._raw_blocks,
            "dont_care_blocks": self._skip_blocks,
        }


# ==============================================================================
# FAT32 Volume Builder (4Kn / 512B, 4 KiB clusters -> valid >= 65,525 clusters)
# ==============================================================================


def _fat_short_name_checksum(short11: bytes) -> int:
    s = 0
    for b in short11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def _make_fat_short_name(name: str, used: set[bytes]) -> tuple[bytes, bool]:
    """Generate an 8.3 uppercase FAT short name and flag whether LFN entries are needed."""
    valid_83 = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$%'-_@~`!(){}^#&")
    needs_lfn = False
    if name.startswith(".") or " " in name or name != name.upper():
        needs_lfn = True
    parts = name.rsplit(".", 1)
    if len(parts) == 2 and parts[0]:
        base, ext = parts[0], parts[1]
    else:
        base, ext = name, ""
    if len(base) > 8 or len(ext) > 3 or "." in base:
        needs_lfn = True

    clean_base = "".join(c for c in base.upper() if c in valid_83) or "FILE"
    clean_ext = "".join(c for c in ext.upper() if c in valid_83)[:3]
    if clean_base != base or clean_ext != ext:
        needs_lfn = True

    if not needs_lfn:
        cand = (clean_base.ljust(8) + clean_ext.ljust(3)).encode("ascii")
        if cand not in used:
            used.add(cand)
            return cand, False

    # Needs numeric tail ~1, ~2, ...
    for n in range(1, 99999):
        tail = f"~{n}"
        b8 = (clean_base[: 8 - len(tail)] + tail).ljust(8)
        cand = (b8 + clean_ext.ljust(3)).encode("ascii")
        if cand not in used:
            used.add(cand)
            return cand, True
    raise RuntimeError(f"Failed to allocate 8.3 short name for {name}")


def _make_vfat_lfn_entries(name: str, short11: bytes) -> bytes:
    chk = _fat_short_name_checksum(short11)
    u16 = [ord(ch) for ch in name]
    u16.append(0x0000)
    while (len(u16) % 13) != 0:
        u16.append(0xFFFF)
    chunks = [u16[i : i + 13] for i in range(0, len(u16), 13)]
    out = bytearray()
    for idx in range(len(chunks) - 1, -1, -1):
        ord_byte = (idx + 1) | (0x40 if idx == len(chunks) - 1 else 0)
        c = chunks[idx]
        ent = bytearray(32)
        ent[0] = ord_byte
        ent[1:11] = struct.pack("<5H", *c[0:5])
        ent[11] = 0x0F
        ent[12] = 0
        ent[13] = chk
        ent[14:26] = struct.pack("<6H", *c[5:11])
        ent[26:28] = b"\x00\x00"
        ent[28:32] = struct.pack("<2H", *c[11:13])
        out.extend(ent)
    return bytes(out)


def _fat_dir_entry(short11: bytes, attr: int, first_cluster: int, file_size: int) -> bytes:
    ent = bytearray(32)
    ent[0:11] = short11
    ent[11] = attr
    # Fixed deterministic timestamp: 2026-01-01 00:00:00
    date_val = ((2026 - 1980) << 9) | (1 << 5) | 1
    struct.pack_into("<HHHH", ent, 14, 0, date_val, date_val, (first_cluster >> 16) & 0xFFFF)
    struct.pack_into("<HHHI", ent, 22, 0, date_val, first_cluster & 0xFFFF, file_size)
    return bytes(ent)


class Fat32VolumeBuilder:
    """Streams a spec-compliant FAT32 filesystem (4Kn or 512B) into StreamingSparseWriter."""

    def __init__(
        self,
        *,
        part_first_lba: int,
        part_sectors: int,
        sector_bytes: int,
        volume_label: str = "SAN_ESP",
        files: Iterable[SourceFileSpec],
    ) -> None:
        self.part_first_lba = part_first_lba
        self.part_sectors = part_sectors
        self.sector_bytes = sector_bytes
        self.volume_label = volume_label.upper()[:11].ljust(11).encode("ascii")

        # 4 KiB clusters guarantee >= 65,525 clusters for >= 260 MiB ESP (valid FAT32!)
        self.cluster_bytes = 4096
        self.sec_per_clus = self.cluster_bytes // sector_bytes
        assert self.sec_per_clus >= 1
        self.reserved_sectors = 32
        self.num_fats = 2

        # Compute exact FAT32 size
        tmp_data_sec = part_sectors - self.reserved_sectors
        tmp_clusters = tmp_data_sec // self.sec_per_clus
        self.fat_sectors = math.ceil(((tmp_clusters + 2) * 4) / sector_bytes)
        self.data_start_sector = self.reserved_sectors + self.num_fats * self.fat_sectors
        self.total_clusters = (part_sectors - self.data_start_sector) // self.sec_per_clus
        if self.total_clusters < 65525:
            raise ValueError(f"FAT32 volume too small ({self.total_clusters} < 65525 clusters)")

        self.root = _build_tree(files)
        self.next_cluster = 2
        self.fat_links: dict[int, int] = {}
        self.payload_plan: list[tuple[int, bytes | SourceFileSpec, int]] = []  # (cluster, src, padded_bytes)
        self._layout()

    def _alloc_clusters(self, nbytes: int) -> tuple[int, int]:
        if nbytes == 0:
            return 0, 0
        count = math.ceil(nbytes / self.cluster_bytes)
        start = self.next_cluster
        if start + count > self.total_clusters + 2:
            raise ValueError(
                f"FAT32 SAN_ESP overflow: needed cluster {start + count}, capacity {self.total_clusters + 2}"
            )
        for c in range(start, start + count - 1):
            self.fat_links[c] = c + 1
        self.fat_links[start + count - 1] = 0x0FFFFFFF
        self.next_cluster += count
        return start, count

    def _estimate_dir_bytes(self, node: _DirNode, is_root: bool) -> int:
        # Volume label (root) or "." + ".." (subdir) + every child's LFN + 8.3 + terminator
        entries = 1 if is_root else 2
        for sub in node.subdirs.values():
            entries += math.ceil((len(sub.name) + 1) / 13) + 1
        for fname, _ in node.files:
            entries += math.ceil((len(fname) + 1) / 13) + 1
        return max(self.cluster_bytes, math.ceil((entries + 1) * 32 / self.cluster_bytes) * self.cluster_bytes)

    def _layout(self) -> None:
        # Breadth-first allocate all directory clusters first (so Root = Cluster 2!)
        all_nodes: list[tuple[_DirNode, _DirNode | None]] = []
        queue: list[tuple[_DirNode, _DirNode | None]] = [(self.root, None)]
        while queue:
            node, parent = queue.pop(0)
            all_nodes.append((node, parent))
            est = self._estimate_dir_bytes(node, is_root=(parent is None))
            node.first_cluster, node.cluster_count = self._alloc_clusters(est)
            for sub in sorted(node.subdirs.values(), key=lambda s: s.name.upper()):
                queue.append((sub, node))

        # Allocate file clusters & serialize directory tables
        file_clusters: dict[int, tuple[int, int]] = {}
        for node, parent in all_nodes:
            buf = bytearray()
            used83: set[bytes] = set()
            if parent is None:
                buf.extend(_fat_dir_entry(self.volume_label, 0x08, 0, 0))
            else:
                buf.extend(_fat_dir_entry(b".          ", 0x10, node.first_cluster, 0))
                p_clus = 0 if parent is self.root else parent.first_cluster
                buf.extend(_fat_dir_entry(b"..         ", 0x10, p_clus, 0))

            for sub in sorted(node.subdirs.values(), key=lambda s: s.name.upper()):
                s11, need_lfn = _make_fat_short_name(sub.name, used83)
                if need_lfn:
                    buf.extend(_make_vfat_lfn_entries(sub.name, s11))
                buf.extend(_fat_dir_entry(s11, 0x10, sub.first_cluster, 0))

            for fname, spec in sorted(node.files, key=lambda item: item[0].upper()):
                sz = spec.size()
                fc, cnt = self._alloc_clusters(sz)
                if cnt > 0:
                    self.payload_plan.append((fc, spec, cnt * self.cluster_bytes))
                s11, need_lfn = _make_fat_short_name(fname, used83)
                if need_lfn:
                    buf.extend(_make_vfat_lfn_entries(fname, s11))
                buf.extend(_fat_dir_entry(s11, 0x20, fc, sz))

            alloc_bytes = node.cluster_count * self.cluster_bytes
            if len(buf) > alloc_bytes:
                raise RuntimeError("FAT32 directory exceeded pre-estimated cluster count")
            buf.extend(b"\x00" * (alloc_bytes - len(buf)))
            node.raw_dir_bytes = bytes(buf)
            self.payload_plan.append((node.first_cluster, node.raw_dir_bytes, alloc_bytes))

        self.payload_plan.sort(key=lambda item: item[0])

    def _build_boot_sector(self) -> bytes:
        bs = bytearray(self.sector_bytes)
        bs[0:3] = b"\xEB\x58\x90"
        bs[3:11] = b"MSWIN4.1"
        struct.pack_into(
            "<HBHBHHBHHHII",
            bs,
            11,
            self.sector_bytes,
            self.sec_per_clus,
            self.reserved_sectors,
            self.num_fats,
            0,
            0,
            0xF8,
            0,
            63,
            255,
            self.part_first_lba & 0xFFFFFFFF,
            self.part_sectors,
        )
        struct.pack_into(
            "<IHHIHH",
            bs,
            36,
            self.fat_sectors,
            0,
            0,
            2,  # Root cluster
            1,  # FSInfo sector
            6,  # Backup boot sector
        )
        bs[64] = 0x80
        bs[66] = 0x29
        struct.pack_into("<I", bs, 67, 0x53414E31)  # "SAN1"
        bs[71:82] = self.volume_label
        bs[82:90] = b"FAT32   "
        bs[510:512] = b"\x55\xAA"
        return bytes(bs)

    def _build_fsinfo_sector(self) -> bytes:
        fsi = bytearray(self.sector_bytes)
        struct.pack_into("<I", fsi, 0, 0x41615252)
        struct.pack_into("<I", fsi, 484, 0x61417272)
        free_cnt = max(0, self.total_clusters - (self.next_cluster - 2))
        struct.pack_into("<II", fsi, 488, free_cnt, self.next_cluster)
        struct.pack_into("<I", fsi, 508, 0xAA550000)
        return bytes(fsi)

    def _build_fat_bytes(self) -> bytes:
        fat = bytearray(self.fat_sectors * self.sector_bytes)
        struct.pack_into("<II", fat, 0, 0x0FFFFFF8, 0x0FFFFFFF)
        for c, nxt in self.fat_links.items():
            struct.pack_into("<I", fat, c * 4, nxt)
        return bytes(fat)

    def stream_to(
        self,
        writer: StreamingSparseWriter,
        progress_cb: Callable[[int], None] | None = None,
    ) -> None:
        base_off = self.part_first_lba * self.sector_bytes
        writer.seek_to(base_off)

        boot = self._build_boot_sector()
        fsi = self._build_fsinfo_sector()
        # Reserved area: 0=Boot, 1=FSInfo, 2..5=Zero, 6=BackupBoot, 7=BackupFSInfo, 8..31=Zero
        writer.write_bytes(boot)
        writer.write_bytes(fsi)
        writer.write_zeros(4 * self.sector_bytes)
        writer.write_bytes(boot)
        writer.write_bytes(fsi)
        writer.write_zeros((self.reserved_sectors - 8) * self.sector_bytes)

        fat = self._build_fat_bytes()
        for _ in range(self.num_fats):
            writer.write_bytes(fat)

        data_base = base_off + self.data_start_sector * self.sector_bytes
        for clus, src, padded_bytes in self.payload_plan:
            target_off = data_base + (clus - 2) * self.cluster_bytes
            writer.seek_to(target_off)
            if isinstance(src, bytes):
                writer.write_bytes(src)
            else:
                if src.data is not None:
                    raw = src.data + b"\x00" * (padded_bytes - len(src.data))
                    writer.write_bytes(raw)
                else:
                    assert src.src_path is not None
                    writer.write_file_stream(src.src_path, padded_bytes, progress_cb=progress_cb)

        part_end = base_off + self.part_sectors * self.sector_bytes
        writer.seek_to(part_end)


# ==============================================================================
# exFAT Volume Builder ([MS-EXFAT], 4Kn / 512B, 128 KiB clusters, >4 GiB files!)
# ==============================================================================


def _exfat_boot_checksum(sectors_0_to_10: bytes) -> int:
    checksum = 0
    for idx, b in enumerate(sectors_0_to_10):
        if idx in (106, 107, 112):
            continue
        checksum = (((checksum & 1) << 31) | (checksum >> 1)) + b
        checksum &= 0xFFFFFFFF
    return checksum


def _exfat_table_checksum(data: bytes) -> int:
    checksum = 0
    for b in data:
        checksum = (((checksum & 1) << 31) | (checksum >> 1)) + b
        checksum &= 0xFFFFFFFF
    return checksum


def _exfat_entry_set_checksum(entry_set: bytes) -> int:
    checksum = 0
    for idx, b in enumerate(entry_set):
        if idx in (2, 3):
            continue
        checksum = (((checksum & 1) << 15) | (checksum >> 1)) + b
        checksum &= 0xFFFF
    return checksum


def _exfat_name_hash(name: str) -> int:
    up = "".join(chr(ord(c) - 32) if "a" <= c <= "z" else c for c in name)
    raw = up.encode("utf-16-le")
    h = 0
    for b in raw:
        h = (((h & 1) << 15) | (h >> 1)) + b
        h &= 0xFFFF
    return h


def _build_exfat_upcase_table() -> tuple[bytes, int]:
    """Build standard full 65536-entry (128 KiB) exFAT Up-Case Table (fits in 1 cluster)."""
    tbl = bytearray(65536 * 2)
    for cp in range(65536):
        up = (cp - 32) if (0x61 <= cp <= 0x7A) else cp
        struct.pack_into("<H", tbl, cp * 2, up)
    raw = bytes(tbl)
    return raw, _exfat_table_checksum(raw)


def _exfat_file_entry_set(
    name: str,
    *,
    is_dir: bool,
    first_cluster: int,
    data_len: int,
) -> bytes:
    u16 = name.encode("utf-16-le")
    name_chars = len(name)
    name_entries_cnt = math.ceil(name_chars / 15)
    sec_count = 1 + name_entries_cnt  # Stream Extension + N File Name entries

    buf = bytearray((1 + sec_count) * 32)

    # 1. File Directory Entry (0x85)
    buf[0] = 0x85
    buf[1] = sec_count
    attr = 0x0010 if is_dir else 0x0020
    struct.pack_into("<H", buf, 4, attr)
    # Deterministic DOS timestamp: 2026-01-01 00:00:00
    ts = (((2026 - 1980) << 9) | (1 << 5) | 1) << 16
    struct.pack_into("<III", buf, 8, ts, ts, ts)

    # 2. Stream Extension Entry (0xC0)
    # GeneralSecondaryFlags: Bit 0 = AllocationPossible (1), Bit 1 = NoFatChain (1 when contiguous & non-empty!)
    sec_flags = 0x03 if first_cluster >= 2 else 0x01
    buf[32] = 0xC0
    buf[33] = sec_flags
    buf[35] = name_chars
    struct.pack_into("<H", buf, 36, _exfat_name_hash(name))
    struct.pack_into("<Q", buf, 40, data_len)  # ValidDataLength
    struct.pack_into("<I", buf, 52, first_cluster)
    struct.pack_into("<Q", buf, 56, data_len)  # DataLength

    # 3. File Name Entries (0xC1)
    for i in range(name_entries_cnt):
        off = (2 + i) * 32
        buf[off] = 0xC1
        buf[off + 1] = 0
        piece = u16[i * 30 : (i + 1) * 30]
        buf[off + 2 : off + 2 + len(piece)] = piece

    chk = _exfat_entry_set_checksum(bytes(buf))
    struct.pack_into("<H", buf, 2, chk)
    return bytes(buf)


class ExFatVolumeBuilder:
    """Streams a spec-compliant [MS-EXFAT] filesystem (>4 GiB files, 4Kn or 512B) into StreamingSparseWriter."""

    def __init__(
        self,
        *,
        part_first_lba: int,
        part_sectors: int,
        sector_bytes: int,
        volume_label: str = "SAN_INSTALLER",
        files: Iterable[SourceFileSpec],
    ) -> None:
        self.part_first_lba = part_first_lba
        self.part_sectors = part_sectors
        self.sector_bytes = sector_bytes
        self.volume_label = volume_label[:11]

        self.sector_shift = 12 if sector_bytes == 4096 else 9
        self.cluster_bytes = 128 * 1024  # 128 KiB clusters (optimal for 7+ GiB install.wim!)
        self.sec_per_clus = self.cluster_bytes // sector_bytes
        self.sec_per_clus_shift = int(math.log2(self.sec_per_clus))

        self.fat_offset = 24  # Immediately after Main (0..11) + Backup (12..23) Boot Regions
        est_clusters = (part_sectors - self.fat_offset) // self.sec_per_clus
        self.fat_length = math.ceil(((est_clusters + 2) * 4) / sector_bytes)
        # Align ClusterHeapOffset to cluster boundary
        raw_heap_off = self.fat_offset + self.fat_length
        self.cluster_heap_offset = math.ceil(raw_heap_off / self.sec_per_clus) * self.sec_per_clus
        self.cluster_count = (part_sectors - self.cluster_heap_offset) // self.sec_per_clus
        if self.cluster_count < 16:
            raise ValueError("exFAT volume too small")

        self.root = _build_tree(files)
        self.next_cluster = 2
        self.fat_links: dict[int, int] = {}
        self.payload_plan: list[tuple[int, bytes | SourceFileSpec, int]] = []

        # Allocate Cluster 2.. = Allocation Bitmap
        self.bitmap_bytes_len = math.ceil(self.cluster_count / 8)
        self.bitmap_first_cluster, self.bitmap_cluster_cnt = self._alloc_clusters(self.bitmap_bytes_len)

        # Allocate Up-Case Table (128 KiB = 1 cluster)
        self.upcase_bytes, self.upcase_checksum = _build_exfat_upcase_table()
        self.upcase_first_cluster, self.upcase_cluster_cnt = self._alloc_clusters(len(self.upcase_bytes))
        self.payload_plan.append(
            (self.upcase_first_cluster, self.upcase_bytes, self.upcase_cluster_cnt * self.cluster_bytes)
        )

        self._layout()

    def _alloc_clusters(self, nbytes: int) -> tuple[int, int]:
        if nbytes == 0:
            return 0, 0
        count = math.ceil(nbytes / self.cluster_bytes)
        start = self.next_cluster
        if start + count > self.cluster_count + 2:
            raise ValueError(
                f"exFAT SAN_INSTALLER overflow: needed cluster {start + count}, capacity {self.cluster_count + 2}"
            )
        for c in range(start, start + count - 1):
            self.fat_links[c] = c + 1
        self.fat_links[start + count - 1] = 0xFFFFFFFF
        self.next_cluster += count
        return start, count

    def _estimate_dir_bytes(self, node: _DirNode, is_root: bool) -> int:
        entries = 3 if is_root else 0  # VolumeLabel + Bitmap + UpCase
        for sub in node.subdirs.values():
            entries += 2 + math.ceil(len(sub.name) / 15)
        for fname, _ in node.files:
            entries += 2 + math.ceil(len(fname) / 15)
        return max(self.cluster_bytes, math.ceil((entries + 1) * 32 / self.cluster_bytes) * self.cluster_bytes)

    def _layout(self) -> None:
        all_nodes: list[tuple[_DirNode, _DirNode | None]] = []
        queue: list[tuple[_DirNode, _DirNode | None]] = [(self.root, None)]
        while queue:
            node, parent = queue.pop(0)
            all_nodes.append((node, parent))
            est = self._estimate_dir_bytes(node, is_root=(parent is None))
            node.first_cluster, node.cluster_count = self._alloc_clusters(est)
            for sub in sorted(node.subdirs.values(), key=lambda s: s.name.upper()):
                queue.append((sub, node))

        for node, parent in all_nodes:
            buf = bytearray()
            if parent is None:
                # 1. Volume Label (0x83)
                vl = bytearray(32)
                vl[0] = 0x83
                vl[1] = len(self.volume_label)
                enc = self.volume_label.encode("utf-16-le")
                vl[2 : 2 + len(enc)] = enc
                buf.extend(vl)

                # 2. Allocation Bitmap (0x81)
                bm = bytearray(32)
                bm[0] = 0x81
                struct.pack_into("<IQ", bm, 20, self.bitmap_first_cluster, self.bitmap_bytes_len)
                buf.extend(bm)

                # 3. Up-Case Table (0x82)
                uc = bytearray(32)
                uc[0] = 0x82
                struct.pack_into("<I", uc, 4, self.upcase_checksum)
                struct.pack_into("<IQ", uc, 20, self.upcase_first_cluster, len(self.upcase_bytes))
                buf.extend(uc)

            for sub in sorted(node.subdirs.values(), key=lambda s: s.name.upper()):
                buf.extend(
                    _exfat_file_entry_set(
                        sub.name,
                        is_dir=True,
                        first_cluster=sub.first_cluster,
                        data_len=sub.cluster_count * self.cluster_bytes,
                    )
                )

            for fname, spec in sorted(node.files, key=lambda item: item[0].upper()):
                sz = spec.size()
                fc, cnt = self._alloc_clusters(sz)
                if cnt > 0:
                    self.payload_plan.append((fc, spec, cnt * self.cluster_bytes))
                buf.extend(
                    _exfat_file_entry_set(
                        fname,
                        is_dir=False,
                        first_cluster=fc,
                        data_len=sz,
                    )
                )

            alloc_bytes = node.cluster_count * self.cluster_bytes
            if len(buf) > alloc_bytes:
                raise RuntimeError("exFAT directory exceeded pre-estimated cluster count")
            buf.extend(b"\x00" * (alloc_bytes - len(buf)))
            node.raw_dir_bytes = bytes(buf)
            self.payload_plan.append((node.first_cluster, node.raw_dir_bytes, alloc_bytes))

        # Now build final Allocation Bitmap marking clusters 2 .. next_cluster-1 as allocated
        used_clusters = self.next_cluster - 2
        bm_alloc_bytes = self.bitmap_cluster_cnt * self.cluster_bytes
        bm_raw = bytearray(bm_alloc_bytes)
        full_bytes = used_clusters // 8
        rem_bits = used_clusters % 8
        if full_bytes:
            bm_raw[0:full_bytes] = b"\xFF" * full_bytes
        if rem_bits:
            bm_raw[full_bytes] = (1 << rem_bits) - 1
        self.payload_plan.append((self.bitmap_first_cluster, bytes(bm_raw), bm_alloc_bytes))

        self.payload_plan.sort(key=lambda item: item[0])

    def _build_boot_region(self) -> bytes:
        # 11 sectors (0..10) + 1 checksum sector (11)
        reg = bytearray(11 * self.sector_bytes)

        # Sector 0: Main Boot Sector ([MS-EXFAT] Section 3.1)
        reg[0:3] = b"\xEB\x76\x90"
        reg[3:11] = b"EXFAT   "
        struct.pack_into("<Q", reg, 64, self.part_first_lba)
        struct.pack_into("<Q", reg, 72, self.part_sectors)
        struct.pack_into("<I", reg, 80, self.fat_offset)
        struct.pack_into("<I", reg, 84, self.fat_length)
        struct.pack_into("<I", reg, 88, self.cluster_heap_offset)
        struct.pack_into("<I", reg, 92, self.cluster_count)
        struct.pack_into("<I", reg, 96, self.root.first_cluster)
        struct.pack_into("<I", reg, 100, 0x53414E32)
        struct.pack_into("<H", reg, 104, 0x0100)
        struct.pack_into("<H", reg, 106, 0x0000)  # VolumeFlags
        reg[108] = self.sector_shift
        reg[109] = self.sec_per_clus_shift
        reg[110] = 1     # NumberOfFats
        reg[111] = 0x80  # DriveSelect
        reg[112] = 0xFF  # PercentInUse (not computed)
        reg[510:512] = b"\x55\xAA"

        # Sectors 1..8: Extended Boot Sectors (signature 0x000055AA in last 4 bytes of each sector)
        for s in range(1, 9):
            end = (s + 1) * self.sector_bytes
            reg[end - 4 : end] = b"\x00\x00\x55\xAA"

        # Sector 11: Boot Checksum repeated across entire sector
        chk = _exfat_boot_checksum(bytes(reg))
        chk_sec = struct.pack("<I", chk) * (self.sector_bytes // 4)
        return bytes(reg) + chk_sec

    def _build_fat_bytes(self) -> bytes:
        fat = bytearray(self.fat_length * self.sector_bytes)
        struct.pack_into("<II", fat, 0, 0xFFFFFFF8, 0xFFFFFFFF)
        for c, nxt in self.fat_links.items():
            struct.pack_into("<I", fat, c * 4, nxt)
        return bytes(fat)

    def stream_to(
        self,
        writer: StreamingSparseWriter,
        progress_cb: Callable[[int], None] | None = None,
    ) -> None:
        base_off = self.part_first_lba * self.sector_bytes
        writer.seek_to(base_off)

        boot_reg = self._build_boot_region()
        # Main Boot Region (0..11) + Backup Boot Region (12..23)
        writer.write_bytes(boot_reg)
        writer.write_bytes(boot_reg)

        writer.seek_to(base_off + self.fat_offset * self.sector_bytes)
        writer.write_bytes(self._build_fat_bytes())

        heap_base = base_off + self.cluster_heap_offset * self.sector_bytes
        for clus, src, padded_bytes in self.payload_plan:
            target_off = heap_base + (clus - 2) * self.cluster_bytes
            writer.seek_to(target_off)
            if isinstance(src, bytes):
                writer.write_bytes(src)
            else:
                if src.data is not None:
                    raw = src.data + b"\x00" * (padded_bytes - len(src.data))
                    writer.write_bytes(raw)
                else:
                    assert src.src_path is not None
                    writer.write_file_stream(src.src_path, padded_bytes, progress_cb=progress_cb)

        part_end = base_off + self.part_sectors * self.sector_bytes
        writer.seek_to(part_end)


# ==============================================================================
# High-Level Virtual Installer Flashdisk (.simg) Assembler
# ==============================================================================


def build_installer_sparse_image(
    *,
    output_simg: Path,
    esp_files: list[SourceFileSpec],
    installer_files: list[SourceFileSpec],
    sector_bytes: int = 4096,
    esp_mib: int = 1024,
    extra_headroom_mib: int = 256,
    target_disk_bytes: int | None = None,
) -> dict:
    """
    Build a Nested GPT (4Kn or 512B) Virtual Installer Flashdisk containing:
      - Partition 1: SAN_ESP (FAT32, UEFI bootable WinPE + patched boot.wim)
      - Partition 2: SAN_INSTALLER (exFAT, streamed install.wim + $WinPEDriver$ + SAN_I/)
      - Remaining space up to `target_disk_bytes` (when supplied): Unallocated Space with
        Backup GPT placed at the exact physical end of `userdata`!
    directly into ONE Android Sparse (.simg) file with zero intermediate full copy!
    """
    if sector_bytes not in (512, 4096):
        raise ValueError("sector_bytes must be 512 or 4096")

    esp_data_bytes = sum(f.size() for f in esp_files)
    if esp_mib * 1024 * 1024 < esp_data_bytes + 64 * 1024 * 1024:
        esp_mib = math.ceil((esp_data_bytes + 96 * 1024 * 1024) / (1024 * 1024))
    if esp_mib < 300:
        esp_mib = 300  # Minimum for 4Kn FAT32 (>= 65,525 clusters)

    inst_data_bytes = sum(f.size() for f in installer_files)
    # Account for 128 KiB cluster rounding + metadata + headroom
    inst_rounded_bytes = sum(max(131072, math.ceil(f.size() / 131072) * 131072) for f in installer_files)
    inst_mib = math.ceil((inst_rounded_bytes + extra_headroom_mib * 1024 * 1024) / (1024 * 1024))
    inst_mib = max(inst_mib, 64)

    mib_sectors = (1024 * 1024) // sector_bytes
    esp_first = mib_sectors  # 1 MiB aligned
    esp_sectors = esp_mib * mib_sectors
    esp_last = esp_first + esp_sectors - 1

    inst_first = esp_last + 1
    inst_sectors = inst_mib * mib_sectors
    inst_last = inst_first + inst_sectors - 1

    # Leave at least 1 MiB trailer for Backup GPT, or expand GPT to full target userdata size
    min_total_lbas = inst_last + 1 + mib_sectors
    if target_disk_bytes is not None and target_disk_bytes > min_total_lbas * sector_bytes:
        aligned_target = (target_disk_bytes // sector_bytes) * sector_bytes
        total_lbas = aligned_target // sector_bytes
    else:
        total_lbas = min_total_lbas
    disk_bytes = total_lbas * sector_bytes
    gpt_table_sectors = 16384 // sector_bytes
    first_usable = 2 + gpt_table_sectors
    last_usable = total_lbas - 2 - gpt_table_sectors

    plan = NestedGptPlan(
        disk_bytes=disk_bytes,
        sector_bytes=sector_bytes,
        total_lbas=total_lbas,
        disk_guid=uuid.uuid5(uuid.NAMESPACE_DNS, f"san-i-installer-disk-{sector_bytes}"),
        first_usable_lba=first_usable,
        last_usable_lba=last_usable,
        partitions=[
            GptPartitionSpec(
                name="SAN_ESP",
                type_guid=GUID_ESP,
                unique_guid=uuid.uuid5(uuid.NAMESPACE_DNS, "san-i-installer-esp"),
                first_lba=esp_first,
                last_lba=esp_last,
            ),
            GptPartitionSpec(
                name="SAN_INSTALLER",
                type_guid=GUID_BASIC_DATA,
                unique_guid=uuid.uuid5(uuid.NAMESPACE_DNS, "san-i-installer-exfat"),
                first_lba=inst_first,
                last_lba=inst_last,
            ),
        ],
    )
    head_gpt, tail_gpt = build_gpt_blocks(plan)
    gpt_check = verify_gpt_image(head_gpt, tail_gpt, total_lbas, sector_bytes)

    fat32 = Fat32VolumeBuilder(
        part_first_lba=esp_first,
        part_sectors=esp_sectors,
        sector_bytes=sector_bytes,
        volume_label="SAN_ESP",
        files=esp_files,
    )
    exfat = ExFatVolumeBuilder(
        part_first_lba=inst_first,
        part_sectors=inst_sectors,
        sector_bytes=sector_bytes,
        volume_label="SAN_INSTALLER",
        files=installer_files,
    )

    total_payload = esp_data_bytes + inst_data_bytes
    streamed = 0
    next_report = 1024 * 1024 * 1024  # Every 1 GiB

    def _on_progress(nbytes: int) -> None:
        nonlocal streamed, next_report
        streamed += nbytes
        if streamed >= next_report:
            print(
                f"      ... streamed {streamed / (1024**3):.2f} / {total_payload / (1024**3):.2f} GiB -> {output_simg.name}",
                flush=True,
            )
            next_report += 1024 * 1024 * 1024

    sparse_blk = max(4096, sector_bytes)
    with StreamingSparseWriter(output_simg, total_bytes=disk_bytes, block_size=sparse_blk) as writer:
        # 1. Primary Nested GPT + PMBR at LBA 0
        writer.write_bytes(head_gpt)
        # 2. Partition 1: FAT32 SAN_ESP
        fat32.stream_to(writer, progress_cb=_on_progress)
        # 3. Partition 2: exFAT SAN_INSTALLER
        exfat.stream_to(writer, progress_cb=_on_progress)
        # 4. Wipe 1 MiB past Partition 2 so unallocated space starts cleanly, then skip to Backup GPT
        tail_offset = disk_bytes - len(tail_gpt)
        wipe_end = min(tail_offset, writer.position + 1024 * 1024)
        if wipe_end > writer.position:
            writer.seek_to(wipe_end)
        if tail_offset > writer.position:
            writer.skip_to(tail_offset)
        writer.write_bytes(tail_gpt)
        sparse_rep = writer.summary()

    sparse_ver = verify_sparse_image(output_simg)
    return {
        "gpt": plan.to_dict(),
        "gpt_verified": gpt_check,
        "esp_mib": esp_mib,
        "installer_mib": inst_mib,
        "esp_file_count": len(esp_files),
        "installer_file_count": len(installer_files),
        "sparse_report": sparse_rep,
        "sparse_verified": sparse_ver,
    }
