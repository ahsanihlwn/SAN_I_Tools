#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Pre-Deployment Backup & Partition Safety Guard.

Enforces hard safety invariants across ALL boards:
  1. Strictly blocks flashing/erasing protected identity, NV, super, recovery,
     vendor_boot, preloader, and lk partitions.
  2. Only permits `boot_a`/`boot_b` for verified `ANDROID!` UEFI boot images,
     and `userdata` for verified Android Sparse nested-GPT Windows deployments.
  3. Validates target Virtual Disks (UMS) so host OS/system drives can NEVER
     be targeted by mistake.
  4. Records a reproducible pre-deployment backup checklist & manifest JSON.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

from core.board_bridge import SanToolsError

ALLOWED_BOOT_PARTITIONS = {"boot_a", "boot_b", "boot"}
ALLOWED_DATA_PARTITIONS = {"userdata"}


def normalize_partition_name(name: str) -> str:
    return name.strip().lower()


def assert_partition_writable(
    partition: str,
    purpose: str,  # "boot_uefi" | "userdata_windows"
    protected_list: list[str] | tuple[str, ...],
) -> str:
    p = normalize_partition_name(partition)
    protected = {normalize_partition_name(x) for x in protected_list}
    if p in protected:
        raise SanToolsError(
            f"SAFETY BLOCK: partition '{partition}' is in the protected list "
            "(identity/NV/super/vendor_boot/bootloader). Refusing write!"
        )
    if purpose == "boot_uefi":
        if p not in ALLOWED_BOOT_PARTITIONS:
            raise SanToolsError(
                f"SAFETY BLOCK: UEFI boot image may ONLY target {sorted(ALLOWED_BOOT_PARTITIONS)}, got '{partition}'"
            )
    elif purpose == "userdata_windows":
        if p not in ALLOWED_DATA_PARTITIONS:
            raise SanToolsError(
                f"SAFETY BLOCK: Nested GPT Windows deployment may ONLY target 'userdata', got '{partition}'"
            )
    else:
        raise SanToolsError(f"Unknown safety guard purpose: {purpose}")
    return p


def validate_android_boot_image(image_path: Path, max_mib: int = 64) -> dict[str, Any]:
    if not image_path.is_file():
        raise SanToolsError(f"UEFI boot image not found: {image_path}")
    size = image_path.stat().st_size
    if size < 4096 or size > max_mib * 1024 * 1024:
        raise SanToolsError(f"UEFI boot image size ({size} B) outside safe range (4 KiB..{max_mib} MiB)")
    raw_head = image_path.read_bytes()[:64]
    if raw_head[:8] != b"ANDROID!":
        raise SanToolsError(f"{image_path.name} missing ANDROID! header magic; refusing boot flash")
    sha = hashlib.sha256(image_path.read_bytes()).hexdigest()
    return {
        "file": str(image_path),
        "bytes": size,
        "sha256": sha,
        "magic_ok": True,
    }


def validate_virtual_disk_candidate(disk_meta: dict[str, Any]) -> None:
    """
    Safety check on a Windows physical disk metadata dict before allowing format:
      - Must NOT be a system/boot/host OS disk (`is_system`, `is_boot`, `is_offline`)
      - Must have BusType == USB (or explicitly flagged virtual UMS)
      - Size must be plausible for a mobile/tablet userdata partition (16 GiB .. 2 TiB)
    """
    if disk_meta.get("is_system") or disk_meta.get("is_boot"):
        raise SanToolsError(
            f"SAFETY BLOCK: Disk {disk_meta.get('number')} is marked System/Boot! Refusing to touch host OS disk."
        )
    bus = str(disk_meta.get("bus_type", "")).upper()
    if bus not in ("USB", "FILE BACKED VIRTUAL"):
        raise SanToolsError(
            f"SAFETY BLOCK: Disk {disk_meta.get('number')} has BusType='{bus}' (expected USB UMS virtual disk). "
            "Refusing to touch internal NVMe/SATA host drives!"
        )
    size_bytes = int(disk_meta.get("size_bytes", 0))
    if size_bytes < 16 * 1024 ** 3 or size_bytes > 2 * 1024 ** 4:
        raise SanToolsError(
            f"SAFETY BLOCK: Disk {disk_meta.get('number')} size ({size_bytes / (1024**3):.2f} GiB) "
            "outside safe mobile userdata range (16 GiB .. 2 TiB)."
        )


def create_backup_checklist_manifest(
    out_dir: Path,
    *,
    device_id: str,
    codename: str,
    transport: str,
    stock_boot_backup: Path | None = None,
    nv_backup_manifest: Path | None = None,
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    record: dict[str, Any] = {
        "schema_version": 1,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "codename": codename,
        "transport": transport,
        "outer_gpt_touched": False,
        "protected_partitions_touched": False,
        "stock_boot_backup": None,
        "nv_backup_manifest": None,
        "rollback_instructions": [
            "1. Reboot device into LK/ABL fastboot.",
            "2. Restore stock Android boot: fastboot flash boot_a <stock_boot.img>",
            "3. Wipe userdata back to Android: fastboot -w",
            "4. Never flash vendor_boot, super, or NV partitions during rollback.",
        ],
    }
    if stock_boot_backup and stock_boot_backup.is_file():
        record["stock_boot_backup"] = {
            "path": str(stock_boot_backup.resolve()),
            "bytes": stock_boot_backup.stat().st_size,
            "sha256": hashlib.sha256(stock_boot_backup.read_bytes()).hexdigest(),
        }
    if nv_backup_manifest and nv_backup_manifest.is_file():
        record["nv_backup_manifest"] = {
            "path": str(nv_backup_manifest.resolve()),
            "sha256": hashlib.sha256(nv_backup_manifest.read_bytes()).hexdigest(),
        }
    out_file = out_dir / "backup_safety_manifest.json"
    out_file.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return out_file
