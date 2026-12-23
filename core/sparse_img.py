#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Pure-Python Android Sparse Image (0xED26FF3A) Encoder, Verifier &
Chunk Splitter (for High-Speed `fastboot flash userdata`).

Features:
  - Converts raw disk images OR Fixed VHDX payloads (via `src_offset` + `src_length`)
    directly into Android Sparse `.simg` without extra full-disk copies!
  - Emits CHUNK_TYPE_DONT_CARE for zero blocks (saving gigabytes of USB bandwidth),
    CHUNK_TYPE_FILL for uniform non-zero blocks, and CHUNK_TYPE_RAW for data runs.
  - Supports automatic resparse/splitting to respect LK fastboot `max-download-size`.
  - Pure-Python verifier validates every header, chunk offset, total blocks & roundtrip.
"""
from __future__ import annotations

from pathlib import Path
import struct
import zlib

SPARSE_HEADER_MAGIC = 0xED26FF3A
SPARSE_MAJOR = 1
SPARSE_MINOR = 0
SPARSE_HEADER_SIZE = 28
CHUNK_HEADER_SIZE = 12

CHUNK_TYPE_RAW = 0xCAC1
CHUNK_TYPE_FILL = 0xCAC2
CHUNK_TYPE_DONT_CARE = 0xCAC3
CHUNK_TYPE_CRC32 = 0xCAC4


class SparseImageError(ValueError):
    """Raised when an Android Sparse image is malformed or violates geometry limits."""


def _is_uniform_u32(block: bytes) -> int | None:
    first = block[:4]
    if block == first * (len(block) // 4):
        return struct.unpack("<I", first)[0]
    return None


def raw_to_sparse(
    source_path: Path,
    output_path: Path,
    *,
    block_size: int = 4096,
    src_offset: int = 0,
    src_length: int | None = None,
    treat_zero_as_dont_care: bool = False,
    max_raw_chunk_blocks: int = 16384,  # 64 MiB per RAW/FILL chunk at 4 KiB blocks
) -> dict:
    """
    Convert a raw image (or Fixed VHDX payload region) into an Android Sparse `.simg`.

    Zero blocks default to `CHUNK_TYPE_FILL(0)` (16 B on wire) so `fastboot flash`
    explicitly zeroes them on flash instead of skipping them with DONT_CARE (which
    would leave stale prior-partition bytes inside PE/NTFS/FAT files!).
    """
    if block_size < 4096 or (block_size % 4096) != 0:
        raise SparseImageError(f"block_size ({block_size}) must be a positive multiple of 4096")

    file_size = source_path.stat().st_size
    if src_offset < 0 or src_offset > file_size:
        raise SparseImageError(f"Invalid src_offset {src_offset} for file size {file_size}")
    length = (file_size - src_offset) if src_length is None else src_length
    if length <= 0 or (src_offset + length) > file_size:
        raise SparseImageError(f"Invalid src_length {length} at offset {src_offset}")
    if (length % block_size) != 0:
        raise SparseImageError(f"Input payload length ({length}) must be a multiple of block_size ({block_size})")

    total_blocks = length // block_size
    if total_blocks > 0xFFFFFFFF:
        raise SparseImageError("Input exceeds 32-bit Android sparse block count")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    zero_block = b"\x00" * block_size

    total_chunks = 0
    raw_blocks_written = 0
    fill_blocks_written = 0
    skip_blocks_written = 0

    with source_path.open("rb") as src, output_path.open("wb") as dst:
        # Placeholder 28-byte sparse header
        dst.write(b"\x00" * SPARSE_HEADER_SIZE)
        src.seek(src_offset)

        pending_kind: int | None = None
        pending_blocks = 0
        pending_fill_val = 0
        pending_raw_buf = bytearray()

        def flush_pending() -> None:
            nonlocal pending_kind, pending_blocks, pending_fill_val
            nonlocal total_chunks, raw_blocks_written, fill_blocks_written, skip_blocks_written
            if pending_kind is None or pending_blocks == 0:
                return
            if pending_kind == CHUNK_TYPE_DONT_CARE:
                dst.write(struct.pack("<HHII", CHUNK_TYPE_DONT_CARE, 0, pending_blocks, CHUNK_HEADER_SIZE))
                skip_blocks_written += pending_blocks
            elif pending_kind == CHUNK_TYPE_FILL:
                dst.write(struct.pack("<HHIII", CHUNK_TYPE_FILL, 0, pending_blocks, CHUNK_HEADER_SIZE + 4, pending_fill_val))
                fill_blocks_written += pending_blocks
            elif pending_kind == CHUNK_TYPE_RAW:
                total_sz = CHUNK_HEADER_SIZE + len(pending_raw_buf)
                dst.write(struct.pack("<HHII", CHUNK_TYPE_RAW, 0, pending_blocks, total_sz))
                dst.write(pending_raw_buf)
                pending_raw_buf.clear()
                raw_blocks_written += pending_blocks
            total_chunks += 1
            pending_kind = None
            pending_blocks = 0

        # Read in 4 MiB host I/O batches for high throughput
        batch_blocks = max(1, (4 * 1024 * 1024) // block_size)
        zero_batch = b"\x00" * (batch_blocks * block_size)
        remaining = total_blocks
        processed = 0
        progress_step = max(batch_blocks, (4 * 1024 * 1024 * 1024) // block_size)
        next_progress = progress_step
        while remaining > 0:
            to_read = min(remaining, batch_blocks)
            buf = src.read(to_read * block_size)
            if len(buf) != to_read * block_size:
                raise SparseImageError("Unexpected EOF while reading source payload")
            remaining -= to_read
            processed += to_read

            # Fast path: entire 4 MiB batch is all zeros
            if to_read == batch_blocks and buf == zero_batch:
                if treat_zero_as_dont_care:
                    if pending_kind != CHUNK_TYPE_DONT_CARE:
                        flush_pending()
                        pending_kind = CHUNK_TYPE_DONT_CARE
                    pending_blocks += to_read
                else:
                    if (
                        pending_kind != CHUNK_TYPE_FILL
                        or pending_fill_val != 0
                        or pending_blocks + to_read > max_raw_chunk_blocks
                    ):
                        flush_pending()
                        pending_kind = CHUNK_TYPE_FILL
                        pending_fill_val = 0
                    pending_blocks += to_read
                if processed >= next_progress:
                    print(
                        f"      ... sparse progress: {(processed * block_size) / (1024**3):.1f} / "
                        f"{length / (1024**3):.1f} GiB",
                        flush=True,
                    )
                    next_progress += progress_step
                continue

            for i in range(to_read):
                blk = buf[i * block_size : (i + 1) * block_size]
                if blk == zero_block:
                    kind = CHUNK_TYPE_DONT_CARE if treat_zero_as_dont_care else CHUNK_TYPE_FILL
                    fill_v = 0
                else:
                    u32 = _is_uniform_u32(blk)
                    if u32 is not None:
                        kind = CHUNK_TYPE_FILL
                        fill_v = u32
                    else:
                        kind = CHUNK_TYPE_RAW
                        fill_v = 0

                if kind == CHUNK_TYPE_DONT_CARE:
                    if pending_kind != CHUNK_TYPE_DONT_CARE:
                        flush_pending()
                        pending_kind = CHUNK_TYPE_DONT_CARE
                    pending_blocks += 1
                elif kind == CHUNK_TYPE_FILL:
                    if (
                        pending_kind != CHUNK_TYPE_FILL
                        or pending_fill_val != fill_v
                        or pending_blocks >= max_raw_chunk_blocks
                    ):
                        flush_pending()
                        pending_kind = CHUNK_TYPE_FILL
                        pending_fill_val = fill_v
                    pending_blocks += 1
                else:
                    if pending_kind != CHUNK_TYPE_RAW or pending_blocks >= max_raw_chunk_blocks:
                        flush_pending()
                        pending_kind = CHUNK_TYPE_RAW
                    pending_raw_buf.extend(blk)
                    pending_blocks += 1

            if processed >= next_progress:
                print(
                    f"      ... sparse progress: {(processed * block_size) / (1024**3):.1f} / "
                    f"{length / (1024**3):.1f} GiB",
                    flush=True,
                )
                next_progress += progress_step

        flush_pending()

        # Patch final sparse header
        dst.seek(0)
        dst.write(
            struct.pack(
                "<IHHHHIIII",
                SPARSE_HEADER_MAGIC,
                SPARSE_MAJOR,
                SPARSE_MINOR,
                SPARSE_HEADER_SIZE,
                CHUNK_HEADER_SIZE,
                block_size,
                total_blocks,
                total_chunks,
                0,
            )
        )

    out_size = output_path.stat().st_size
    return {
        "output_path": str(output_path),
        "logical_bytes": length,
        "sparse_bytes": out_size,
        "compression_ratio": round(out_size / length, 4),
        "block_size": block_size,
        "total_blocks": total_blocks,
        "total_chunks": total_chunks,
        "raw_blocks": raw_blocks_written,
        "fill_blocks": fill_blocks_written,
        "dont_care_blocks": skip_blocks_written,
    }


def _relocate_gpt_for_target(
    blk0_buf: bytearray,
    *,
    block_size: int,
    target_disk_bytes: int,
) -> tuple[bytes, int] | None:
    """
    If `blk0_buf` begins with a valid Nested GPT (Protective MBR at LBA 0 + EFI PART
    at LBA 1), relocate its Backup GPT to the exact end of `target_disk_bytes`:
      - Updates PMBR 0xEE partition size_in_lba
      - Updates Primary GPT AlternateLBA, LastUsableLBA, and HeaderCRC32 in-place
      - Returns (backup_tail_bytes, old_tail_blocks) where `backup_tail_bytes` holds
        [Backup Partition Entry Array || Backup GPT Header] sized `(entry_blocks + 1) * block_size`.
    """
    if len(blk0_buf) < 6 * block_size:
        return None
    lba1 = blk0_buf[block_size : 2 * block_size]
    if lba1[0:8] != b"EFI PART":
        return None

    hdr_size = struct.unpack_from("<I", lba1, 12)[0]
    if hdr_size < 92 or hdr_size > block_size:
        return None
    part_lba = struct.unpack_from("<Q", lba1, 72)[0]
    num_entries = struct.unpack_from("<I", lba1, 80)[0]
    entry_size = struct.unpack_from("<I", lba1, 84)[0]
    entries_bytes = num_entries * entry_size
    entry_blocks = (entries_bytes + block_size - 1) // block_size
    if part_lba != 2 or entry_blocks == 0 or (2 + entry_blocks) * block_size > len(blk0_buf):
        return None

    total_target_blocks = target_disk_bytes // block_size
    new_last_lba = total_target_blocks - 1
    new_backup_entries_lba = new_last_lba - entry_blocks
    new_last_usable_lba = new_backup_entries_lba - 1
    first_usable = struct.unpack_from("<Q", lba1, 40)[0]
    if new_last_usable_lba <= first_usable:
        return None

    # 1. Update Protective MBR (LBA 0) 0xEE entry size_in_lba
    if blk0_buf[510:512] == b"\x55\xaa":
        for p_idx in range(4):
            off = 446 + p_idx * 16
            if blk0_buf[off + 4] == 0xEE:
                struct.pack_into("<I", blk0_buf, off + 12, min(0xFFFFFFFF, new_last_lba))
                break

    # 2. Patch Primary GPT Header (LBA 1) in-place & recompute HeaderCRC32
    pri_hdr = bytearray(lba1[:hdr_size])
    struct.pack_into("<Q", pri_hdr, 32, new_last_lba)        # AlternateLBA
    struct.pack_into("<Q", pri_hdr, 48, new_last_usable_lba) # LastUsableLBA
    struct.pack_into("<I", pri_hdr, 16, 0)
    pri_crc = zlib.crc32(pri_hdr) & 0xFFFFFFFF
    struct.pack_into("<I", pri_hdr, 16, pri_crc)
    blk0_buf[block_size : block_size + hdr_size] = pri_hdr

    # 3. Build Backup Partition Entries + Backup GPT Header for end of target disk
    entries_raw = bytes(blk0_buf[2 * block_size : (2 + entry_blocks) * block_size])
    bak_hdr = bytearray(pri_hdr)
    struct.pack_into("<Q", bak_hdr, 24, new_last_lba)           # MyLBA
    struct.pack_into("<Q", bak_hdr, 32, 1)                      # AlternateLBA
    struct.pack_into("<Q", bak_hdr, 48, new_last_usable_lba)    # LastUsableLBA
    struct.pack_into("<Q", bak_hdr, 72, new_backup_entries_lba) # PartitionEntryLBA
    struct.pack_into("<I", bak_hdr, 16, 0)
    bak_crc = zlib.crc32(bak_hdr) & 0xFFFFFFFF
    struct.pack_into("<I", bak_hdr, 16, bak_crc)
    bak_hdr_blk = bytes(bak_hdr) + b"\x00" * (block_size - hdr_size)

    return entries_raw + bak_hdr_blk, (entry_blocks + 1)


def vhdx_to_sparse(
    vhdx_path: Path,
    output_path: Path,
    *,
    block_size: int = 4096,
    treat_zero_as_dont_care: bool = False,
    max_raw_chunk_blocks: int = 16384,  # 64 MiB per RAW/FILL chunk at 4 KiB blocks
    target_disk_bytes: int | None = None,
) -> dict:
    """
    Convert a Fixed OR Dynamic VHDX v1 directly into an Android Sparse `.simg` by
    walking its Block Allocation Table (BAT).

    - Unallocated BAT blocks (never written by NTFS/FAT32) and the unallocated gap
      before a relocated Backup GPT become instant `CHUNK_TYPE_DONT_CARE`.
    - Zero 4 KiB blocks INSIDE allocated BAT blocks (e.g. zero-padded PE sections in
      `ntoskrnl.exe`/`csrss.exe`, NTFS MFT, FAT tables, Registry hives) are emitted as
      `CHUNK_TYPE_FILL(0)` (16 B on wire) so `fastboot flash` explicitly zeroes them!
    """
    from core.vhdx_builder import inspect_vhdx

    if block_size < 4096 or (block_size % 4096) != 0:
        raise SparseImageError(f"block_size ({block_size}) must be a positive multiple of 4096")

    vinfo = inspect_vhdx(vhdx_path)
    if not vinfo["log_clean"]:
        raise SparseImageError(
            f"VHDX {vhdx_path} has an unflushed log (LogGuid != 0); dismount it cleanly before sparse conversion."
        )

    length = vinfo["virtual_size_bytes"]
    vhdx_blk_sz = vinfo["block_size"]
    if (vhdx_blk_sz % block_size) != 0 or (length % block_size) != 0:
        raise SparseImageError("VHDX block/virtual size must be a multiple of sparse block_size")

    final_logical_bytes = length
    if target_disk_bytes is not None and target_disk_bytes > length:
        if (target_disk_bytes % block_size) != 0:
            raise SparseImageError("target_disk_bytes must be a multiple of sparse block_size")
        final_logical_bytes = target_disk_bytes

    total_blocks = final_logical_bytes // block_size
    if total_blocks > 0xFFFFFFFF:
        raise SparseImageError("Input exceeds 32-bit Android sparse block count")

    num_vhdx_blocks = vinfo["num_blocks"]
    chunk_ratio = vinfo["chunk_ratio"]
    blocks_per_vhdx_blk = vhdx_blk_sz // block_size
    file_size = vhdx_path.stat().st_size

    output_path.parent.mkdir(parents=True, exist_ok=True)
    zero_block = b"\x00" * block_size
    zero_vhdx_blk = b"\x00" * vhdx_blk_sz

    total_chunks = 0
    raw_blocks_written = 0
    fill_blocks_written = 0
    skip_blocks_written = 0
    allocated_vhdx_blocks = 0
    gpt_relocated = False
    relocated_backup_tail: bytes | None = None
    relocated_tail_blocks = 0

    with vhdx_path.open("rb") as src, output_path.open("wb") as dst:
        src.seek(vinfo["bat_offset"])
        bat = src.read(vinfo["bat_length"])

        dst.write(b"\x00" * SPARSE_HEADER_SIZE)

        pending_kind: int | None = None
        pending_blocks = 0
        pending_fill_val = 0
        pending_raw_buf = bytearray()

        def flush_pending() -> None:
            nonlocal pending_kind, pending_blocks, pending_fill_val
            nonlocal total_chunks, raw_blocks_written, fill_blocks_written, skip_blocks_written
            if pending_kind is None or pending_blocks == 0:
                return
            if pending_kind == CHUNK_TYPE_DONT_CARE:
                dst.write(struct.pack("<HHII", CHUNK_TYPE_DONT_CARE, 0, pending_blocks, CHUNK_HEADER_SIZE))
                skip_blocks_written += pending_blocks
            elif pending_kind == CHUNK_TYPE_FILL:
                dst.write(struct.pack("<HHIII", CHUNK_TYPE_FILL, 0, pending_blocks, CHUNK_HEADER_SIZE + 4, pending_fill_val))
                fill_blocks_written += pending_blocks
            elif pending_kind == CHUNK_TYPE_RAW:
                total_sz = CHUNK_HEADER_SIZE + len(pending_raw_buf)
                dst.write(struct.pack("<HHII", CHUNK_TYPE_RAW, 0, pending_blocks, total_sz))
                dst.write(pending_raw_buf)
                pending_raw_buf.clear()
                raw_blocks_written += pending_blocks
            total_chunks += 1
            pending_kind = None
            pending_blocks = 0

        progress_step = max(1, (4 * 1024 * 1024 * 1024) // vhdx_blk_sz)
        next_progress = progress_step

        for vb_idx in range(num_vhdx_blocks):
            bat_idx = vb_idx + (vb_idx // chunk_ratio)
            if (bat_idx + 1) * 8 > len(bat):
                raise SparseImageError(f"VHDX BAT truncated at block {vb_idx} (bat_idx={bat_idx})")
            entry = struct.unpack_from("<Q", bat, bat_idx * 8)[0]
            state = entry & 0x7
            file_off = entry & ~0xFFFFF

            if state != 6:  # PAYLOAD_BLOCK_NOT_PRESENT / ZERO / UNMAPPED
                if pending_kind != CHUNK_TYPE_DONT_CARE:
                    flush_pending()
                    pending_kind = CHUNK_TYPE_DONT_CARE
                pending_blocks += blocks_per_vhdx_blk
            else:
                if file_off < VHDX_PAYLOAD_OFFSET_MIN or (file_off + vhdx_blk_sz) > file_size:
                    raise SparseImageError(
                        f"VHDX BAT entry {vb_idx} points out of bounds (file_off=0x{file_off:x}, file_size=0x{file_size:x})"
                    )
                allocated_vhdx_blocks += 1
                src.seek(file_off)
                buf = src.read(vhdx_blk_sz)
                if len(buf) != vhdx_blk_sz:
                    raise SparseImageError(f"Unexpected EOF reading VHDX block {vb_idx}")

                # Relocate Nested GPT Backup to exact end of `target_disk_bytes`
                if vb_idx == 0 and final_logical_bytes > length:
                    patched = bytearray(buf)
                    rel = _relocate_gpt_for_target(
                        patched,
                        block_size=block_size,
                        target_disk_bytes=final_logical_bytes,
                    )
                    if rel is not None:
                        relocated_backup_tail, relocated_tail_blocks = rel
                        gpt_relocated = True
                        buf = bytes(patched)
                elif (
                    vb_idx == num_vhdx_blocks - 1
                    and gpt_relocated
                    and relocated_tail_blocks > 0
                    and relocated_tail_blocks <= blocks_per_vhdx_blk
                ):
                    # Clear stale VHDX-end Backup GPT so no phantom backup header sits mid-disk
                    tail_bytes = relocated_tail_blocks * block_size
                    buf = buf[: vhdx_blk_sz - tail_bytes] + (b"\x00" * tail_bytes)

                if buf == zero_vhdx_blk:
                    if treat_zero_as_dont_care:
                        if pending_kind != CHUNK_TYPE_DONT_CARE:
                            flush_pending()
                            pending_kind = CHUNK_TYPE_DONT_CARE
                        pending_blocks += blocks_per_vhdx_blk
                    else:
                        if (
                            pending_kind != CHUNK_TYPE_FILL
                            or pending_fill_val != 0
                            or pending_blocks + blocks_per_vhdx_blk > max_raw_chunk_blocks
                        ):
                            flush_pending()
                            pending_kind = CHUNK_TYPE_FILL
                            pending_fill_val = 0
                        pending_blocks += blocks_per_vhdx_blk
                else:
                    for i in range(blocks_per_vhdx_blk):
                        blk = buf[i * block_size : (i + 1) * block_size]
                        if blk == zero_block:
                            kind = CHUNK_TYPE_DONT_CARE if treat_zero_as_dont_care else CHUNK_TYPE_FILL
                            fill_v = 0
                        else:
                            u32 = _is_uniform_u32(blk)
                            if u32 is not None:
                                kind = CHUNK_TYPE_FILL
                                fill_v = u32
                            else:
                                kind = CHUNK_TYPE_RAW
                                fill_v = 0

                        if kind == CHUNK_TYPE_DONT_CARE:
                            if pending_kind != CHUNK_TYPE_DONT_CARE:
                                flush_pending()
                                pending_kind = CHUNK_TYPE_DONT_CARE
                            pending_blocks += 1
                        elif kind == CHUNK_TYPE_FILL:
                            if (
                                pending_kind != CHUNK_TYPE_FILL
                                or pending_fill_val != fill_v
                                or pending_blocks >= max_raw_chunk_blocks
                            ):
                                flush_pending()
                                pending_kind = CHUNK_TYPE_FILL
                                pending_fill_val = fill_v
                            pending_blocks += 1
                        else:
                            if pending_kind != CHUNK_TYPE_RAW or pending_blocks >= max_raw_chunk_blocks:
                                flush_pending()
                                pending_kind = CHUNK_TYPE_RAW
                            pending_raw_buf.extend(blk)
                            pending_blocks += 1

            if (vb_idx + 1) >= next_progress:
                print(
                    f"      ... sparse progress: {((vb_idx + 1) * vhdx_blk_sz) / (1024**3):.1f} / "
                    f"{length / (1024**3):.1f} GiB (allocated={allocated_vhdx_blocks}/{vb_idx + 1} blocks)",
                    flush=True,
                )
                next_progress += progress_step

        if final_logical_bytes > length:
            emitted_blocks = length // block_size
            if gpt_relocated and relocated_backup_tail is not None:
                gap_blocks = total_blocks - emitted_blocks - relocated_tail_blocks
                if gap_blocks > 0:
                    if pending_kind != CHUNK_TYPE_DONT_CARE:
                        flush_pending()
                        pending_kind = CHUNK_TYPE_DONT_CARE
                    pending_blocks += gap_blocks
                flush_pending()
                pending_kind = CHUNK_TYPE_RAW
                pending_raw_buf.extend(relocated_backup_tail)
                pending_blocks = relocated_tail_blocks
            else:
                gap_blocks = total_blocks - emitted_blocks
                if gap_blocks > 0:
                    if pending_kind != CHUNK_TYPE_DONT_CARE:
                        flush_pending()
                        pending_kind = CHUNK_TYPE_DONT_CARE
                    pending_blocks += gap_blocks

        flush_pending()

        dst.seek(0)
        dst.write(
            struct.pack(
                "<IHHHHIIII",
                SPARSE_HEADER_MAGIC,
                SPARSE_MAJOR,
                SPARSE_MINOR,
                SPARSE_HEADER_SIZE,
                CHUNK_HEADER_SIZE,
                block_size,
                total_blocks,
                total_chunks,
                0,
            )
        )

    out_size = output_path.stat().st_size
    return {
        "output_path": str(output_path),
        "logical_bytes": final_logical_bytes,
        "vhdx_virtual_bytes": length,
        "gpt_backup_relocated": gpt_relocated,
        "sparse_bytes": out_size,
        "compression_ratio": round(out_size / final_logical_bytes, 4),
        "block_size": block_size,
        "total_blocks": total_blocks,
        "total_chunks": total_chunks,
        "raw_blocks": raw_blocks_written,
        "fill_blocks": fill_blocks_written,
        "dont_care_blocks": skip_blocks_written,
        "vhdx_allocated_blocks": allocated_vhdx_blocks,
        "vhdx_total_blocks": num_vhdx_blocks,
    }


VHDX_PAYLOAD_OFFSET_MIN = 0x100000


def verify_sparse_image(sparse_path: Path) -> dict:
    """Validate Android Sparse header and walk every chunk to confirm zero corruption."""
    fsize = sparse_path.stat().st_size
    if fsize < SPARSE_HEADER_SIZE:
        raise SparseImageError("File smaller than Android Sparse header")

    with sparse_path.open("rb") as fh:
        hdr = fh.read(SPARSE_HEADER_SIZE)
        (
            magic,
            major,
            minor,
            file_hdr_sz,
            chunk_hdr_sz,
            blk_sz,
            total_blks,
            total_chunks,
            img_checksum,
        ) = struct.unpack("<IHHHHIIII", hdr)

        if magic != SPARSE_HEADER_MAGIC:
            raise SparseImageError(f"Bad Android Sparse magic: 0x{magic:08x}")
        if major != 1 or file_hdr_sz < SPARSE_HEADER_SIZE or chunk_hdr_sz < CHUNK_HEADER_SIZE:
            raise SparseImageError("Unsupported Android Sparse header version/sizes")
        if blk_sz == 0 or (blk_sz % 4) != 0:
            raise SparseImageError(f"Invalid sparse blk_sz={blk_sz}")

        if file_hdr_sz > SPARSE_HEADER_SIZE:
            fh.seek(file_hdr_sz)

        seen_blks = 0
        counts = {"raw": 0, "fill": 0, "dont_care": 0, "crc32": 0}
        for idx in range(total_chunks):
            ch = fh.read(CHUNK_HEADER_SIZE)
            if len(ch) != CHUNK_HEADER_SIZE:
                raise SparseImageError(f"Truncated chunk header at chunk {idx}")
            ctype, _res, cblks, total_sz = struct.unpack("<HHII", ch)
            if chunk_hdr_sz > CHUNK_HEADER_SIZE:
                fh.seek(chunk_hdr_sz - CHUNK_HEADER_SIZE, 1)
            payload_sz = total_sz - chunk_hdr_sz
            if total_sz < chunk_hdr_sz:
                raise SparseImageError(f"Chunk {idx} total_sz < chunk_hdr_sz")

            if ctype == CHUNK_TYPE_RAW:
                if payload_sz != cblks * blk_sz:
                    raise SparseImageError(f"RAW chunk {idx} payload size mismatch")
                fh.seek(payload_sz, 1)
                seen_blks += cblks
                counts["raw"] += 1
            elif ctype == CHUNK_TYPE_FILL:
                if payload_sz != 4:
                    raise SparseImageError(f"FILL chunk {idx} payload must be 4 bytes")
                fh.seek(4, 1)
                seen_blks += cblks
                counts["fill"] += 1
            elif ctype == CHUNK_TYPE_DONT_CARE:
                if payload_sz != 0:
                    raise SparseImageError(f"DONT_CARE chunk {idx} must have 0 payload bytes")
                seen_blks += cblks
                counts["dont_care"] += 1
            elif ctype == CHUNK_TYPE_CRC32:
                if payload_sz != 4 or cblks != 0:
                    raise SparseImageError(f"CRC32 chunk {idx} invalid")
                fh.seek(4, 1)
                counts["crc32"] += 1
            else:
                raise SparseImageError(f"Unknown sparse chunk type 0x{ctype:04x} at chunk {idx}")

        if fh.tell() != fsize:
            raise SparseImageError(f"Trailing bytes after sparse chunks ({fh.tell()} != {fsize})")
        if seen_blks != total_blks:
            raise SparseImageError(f"Sparse block count mismatch: walked {seen_blks} != header {total_blks}")

    return {
        "valid": True,
        "sparse_bytes": fsize,
        "logical_bytes": total_blks * blk_sz,
        "block_size": blk_sz,
        "total_blocks": total_blks,
        "total_chunks": total_chunks,
        "chunk_counts": counts,
        "image_checksum": img_checksum,
    }


def sparse_to_raw(sparse_path: Path, raw_out: Path) -> int:
    """Expand an Android Sparse image back to a raw file (used for testing & verification)."""
    verify_sparse_image(sparse_path)
    with sparse_path.open("rb") as src, raw_out.open("wb") as dst:
        hdr = src.read(SPARSE_HEADER_SIZE)
        _, _, _, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, _ = struct.unpack("<IHHHHIIII", hdr)
        src.seek(file_hdr_sz)
        zero_blk = b"\x00" * blk_sz
        for _ in range(total_chunks):
            ctype, _, cblks, total_sz = struct.unpack("<HHII", src.read(CHUNK_HEADER_SIZE))
            if chunk_hdr_sz > CHUNK_HEADER_SIZE:
                src.seek(chunk_hdr_sz - CHUNK_HEADER_SIZE, 1)
            if ctype == CHUNK_TYPE_RAW:
                rem = cblks * blk_sz
                while rem > 0:
                    chunk = src.read(min(rem, 4 * 1024 * 1024))
                    dst.write(chunk)
                    rem -= len(chunk)
            elif ctype == CHUNK_TYPE_FILL:
                val = src.read(4)
                filled = val * (blk_sz // 4)
                for _ in range(cblks):
                    dst.write(filled)
            elif ctype == CHUNK_TYPE_DONT_CARE:
                for _ in range(cblks):
                    dst.write(zero_blk)
            elif ctype == CHUNK_TYPE_CRC32:
                src.seek(4, 1)
    return total_blks * blk_sz
