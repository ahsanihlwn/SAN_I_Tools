#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Transport 1: High-Speed Virtual Flashdisk / USB Mass Storage (UMS).

Works with ANY device exposing its `userdata` partition as a bounded USB Mass
Storage drive (via SAN I UEFI UMS mode OR Android Recovery `configfs` UMS via
`scripts/Setup-RecoveryUms.sh`).

Flow:
  1. Enumerates connected USB disks and strictly filters out all host OS/internal
     drives (System/Boot/NVMe/SATA).
  2. Builds Nested GPT plan (ESP FAT32 + MSR + Windows NTFS [+ optional Data NTFS])
     inside the exposed userdata virtual disk — ZERO outer GPT touch!
  3. Audits FINAL_DRIVER signatures and auto-exports public .cer files.
  4. Executes `scripts/Invoke-SanWindowsDeploy.ps1 -Mode VirtualDisk` (unless
     `--dry-run` is set, which writes only the verified deploy plan JSON).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
from typing import Any

from core.backup_guard import create_backup_checklist_manifest, validate_virtual_disk_candidate
from core.board_bridge import ResolvedBoardBundle, SanToolsError, TOOLS_ROOT
from core.deploy_plan import build_deploy_plan, save_deploy_plan

DEPLOY_PS1 = TOOLS_ROOT / "scripts" / "Invoke-SanWindowsDeploy.ps1"


def list_usb_virtual_disks() -> list[dict[str, Any]]:
    """Return all currently connected non-system USB disks on Windows (read-only)."""
    if os.name != "nt":
        return []
    ps = (
        "Get-Disk | Where-Object { $_.BusType -eq 'USB' -and -not $_.IsSystem -and -not $_.IsBoot } | "
        "Select-Object @{n='number';e={$_.Number}}, @{n='friendly_name';e={$_.FriendlyName}}, "
        "@{n='size_bytes';e={[int64]$_.Size}}, @{n='logical_sector_bytes';e={[int]$_.LogicalSectorSize}}, "
        "@{n='bus_type';e={[string]$_.BusType}}, @{n='partition_style';e={[string]$_.PartitionStyle}}, "
        "@{n='is_system';e={[bool]$_.IsSystem}}, @{n='is_boot';e={[bool]$_.IsBoot}} | ConvertTo-Json -Depth 3"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    parsed = json.loads(proc.stdout)
    return parsed if isinstance(parsed, list) else [parsed]


def run_virtual_disk_deploy(
    bundle: ResolvedBoardBundle,
    *,
    windows_iso: Path,
    disk_number: int | None,
    work_dir: Path,
    image_index: int = 1,
    esp_mib: int | None = None,
    msr_mib: int | None = None,
    data_gib: int | None = None,
    allow_unsigned: bool = False,
    disable_testmode: bool = False,
    dry_run: bool = False,
    assumed_disk_gib: int = 128,
) -> dict[str, Any]:
    work_dir.mkdir(parents=True, exist_ok=True)
    cert_dir = work_dir / "exported_certs"

    disk_meta: dict[str, Any] | None = None
    if disk_number is not None and not dry_run:
        candidates = list_usb_virtual_disks()
        matches = [d for d in candidates if int(d["number"]) == disk_number]
        if not matches:
            raise SanToolsError(
                f"USB Virtual Disk #{disk_number} not found among safe non-system USB disks. "
                "Run `san_tools.py list-disks` first."
            )
        disk_meta = matches[0]
        validate_virtual_disk_candidate(disk_meta)
        disk_bytes = int(disk_meta["size_bytes"])
    else:
        disk_bytes = assumed_disk_gib * (1024 ** 3)

    plan = build_deploy_plan(
        bundle,
        transport="virtual_disk",
        disk_bytes=disk_bytes,
        windows_iso=windows_iso,
        image_index=image_index,
        esp_mib=esp_mib,
        msr_mib=msr_mib,
        data_gib=data_gib,
        force_testsigning=(not disable_testmode),
        allow_unsigned=allow_unsigned,
        auto_extend_c=False,
        export_cert_dir=cert_dir,
    )
    plan_path = save_deploy_plan(plan, work_dir / "deploy_plan_virtual_disk.json")
    backup_manifest = create_backup_checklist_manifest(
        work_dir,
        device_id=bundle.device_id,
        codename=bundle.codename,
        transport="virtual_disk",
    )

    if dry_run:
        return {
            "status": "DRY_RUN_READY",
            "plan_path": str(plan_path),
            "backup_manifest": str(backup_manifest),
            "exported_certs": [c.get("cer_path") for c in plan["test_mode"]["certificates"] if c.get("cer_path")],
            "plan": plan,
        }

    if os.name != "nt":
        raise SanToolsError("Live Windows DISM/bcdboot Virtual Disk deploy must be run on a Windows host.")
    if not windows_iso.is_file():
        raise SanToolsError(f"Windows ISO not found: {windows_iso}")
    if disk_number is None:
        raise SanToolsError("Explicit --disk <number> is required for live Virtual Disk deployment.")

    tm = plan["test_mode"]
    part_cfg = bundle.defaults.get("partitioning", {})
    cmd = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(DEPLOY_PS1),
        "-Mode",
        "VirtualDisk",
        "-WindowsIso",
        str(windows_iso.resolve()),
        "-DriverPlanJson",
        str(plan_path.resolve()),
        "-TargetDiskNumber",
        str(disk_number),
        "-ImageIndex",
        str(image_index),
        "-EspSizeMiB",
        str(int(part_cfg.get("esp_mib", 512)) if esp_mib is None else esp_mib),
        "-MsrSizeMiB",
        str(int(part_cfg.get("msr_mib", 16)) if msr_mib is None else msr_mib),
        "-DataSizeGiB",
        str(int(part_cfg.get("data_partition_gib", 0)) if data_gib is None else data_gib),
        "-BoardLabel",
        f"{bundle.bios_vendor} - {bundle.device_name}",
        "-CertExportDir",
        str(cert_dir.resolve()),
    ]
    if tm["enable_testsigning"]:
        cmd.append("-EnableTestMode")
    if tm["allow_unsigned_nointegritychecks"]:
        cmd.append("-AllowUnsigned")
    if tm["disable_target_hvci"]:
        cmd.append("-DisableTargetHvci")
    if tm["disable_target_recovery_loop"]:
        cmd.append("-DisableRecoveryBoot")

    subprocess.run(cmd, check=True)
    return {
        "status": "DEPLOYED_VIRTUAL_DISK",
        "disk_number": disk_number,
        "plan_path": str(plan_path),
        "backup_manifest": str(backup_manifest),
    }
