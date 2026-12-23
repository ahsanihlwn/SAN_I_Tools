#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Transport 2: High-Speed Fastboot Sparse Deploy (`fastboot flash userdata`).

Works directly from an UNFORMATTED Android device (just unlocked bootloader +
standard LK/ABL fastboot) with ZERO custom UEFI UFS-write driver required!

Pipeline:
  1. Creates a 4Kn (4096B for UFS) or 512B (eMMC) Fixed VHDX offline on PC
     via `core/vhdx_builder.py` (NO Hyper-V `New-VHD` dependency!).
  2. Mounts VHDX locally -> formats Nested GPT (ESP FAT32 + MSR + Windows NTFS)
     -> DISM /Apply-Image -> injects ALL FINAL_DRIVER packages -> configures
     Target-Only Test Mode (target BCD testsigning=on, offline Root/TrustedPublisher
     certs, HVCI=0) -> installs `SetupComplete.cmd` with First-Boot `C:` Auto-Extend!
  3. Dismounts VHDX and converts its contiguous payload directly from offset
     `0x400000` into an Android Sparse Image (`.simg`) skipping all zero blocks!
  4. (When `--flash` is explicitly requested) Runs guarded `fastboot flash userdata`
     at full USB High-Speed DMA (~30-35 MB/s) + optional guarded `fastboot flash boot_a`!
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any

from core.backup_guard import (
    assert_partition_writable,
    create_backup_checklist_manifest,
    validate_android_boot_image,
)
from core.board_bridge import ResolvedBoardBundle, SanToolsError, TOOLS_ROOT
from core.deploy_plan import build_deploy_plan, save_deploy_plan
from core.sparse_img import verify_sparse_image, vhdx_to_sparse
from core.vhdx_builder import create_dynamic_vhdx, inspect_vhdx

DEPLOY_PS1 = TOOLS_ROOT / "scripts" / "Invoke-SanWindowsDeploy.ps1"


def _find_fastboot() -> str:
    fb = shutil.which("fastboot")
    if not fb:
        raise SanToolsError("`fastboot` binary not found in PATH.")
    return fb


def probe_fastboot_userdata_geometry(fastboot_exe: str) -> dict[str, Any]:
    """Read-only query of `partition-size:userdata` and `max-download-size` from connected LK fastboot."""
    def _getvar(var: str) -> str:
        proc = subprocess.run([fastboot_exe, "getvar", var], capture_output=True, text=True, check=False)
        combined = proc.stdout + "\n" + proc.stderr
        m = re.search(rf"{re.escape(var)}\s*:\s*(\S+)", combined, re.I)
        return m.group(1) if m else ""

    raw_ud = _getvar("partition-size:userdata")
    raw_dl = _getvar("max-download-size")
    raw_slot = _getvar("current-slot")
    raw_prod = _getvar("product")

    def _parse_hex_or_int(val: str) -> int:
        if not val:
            return 0
        v = val.strip().lower()
        return int(v, 16) if v.startswith("0x") else int(v, 16 if any(c in v for c in "abcdef") else 10)

    return {
        "product": raw_prod,
        "current_slot": raw_slot,
        "userdata_bytes": _parse_hex_or_int(raw_ud),
        "max_download_bytes": _parse_hex_or_int(raw_dl),
    }


def run_fastboot_sparse_deploy(
    bundle: ResolvedBoardBundle,
    *,
    windows_iso: Path,
    work_dir: Path,
    vhdx_gib: int | None = None,
    image_index: int = 1,
    esp_mib: int | None = None,
    msr_mib: int | None = None,
    allow_unsigned: bool = False,
    disable_testmode: bool = False,
    boot_image: Path | None = None,
    boot_slot: str = "boot_a",
    do_flash: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    work_dir.mkdir(parents=True, exist_ok=True)
    cert_dir = work_dir / "exported_certs"
    part_cfg = bundle.defaults.get("partitioning", {})
    sp_cfg = bundle.defaults.get("fastboot_sparse", {})

    size_gib = int(part_cfg.get("fastboot_vhdx_gib", 16)) if vhdx_gib is None else vhdx_gib
    if size_gib < 10 or size_gib > 64:
        raise SanToolsError(f"vhdx_gib ({size_gib}) must be between 10 and 64 GiB for Fastboot Sparse staging")
    disk_bytes = size_gib * (1024 ** 3)
    auto_extend = bool(sp_cfg.get("auto_extend_first_boot", True))
    sparse_blk = int(sp_cfg.get("sparse_block_bytes", 4096))

    plan = build_deploy_plan(
        bundle,
        transport="fastboot_sparse",
        disk_bytes=disk_bytes,
        windows_iso=windows_iso,
        image_index=image_index,
        esp_mib=esp_mib,
        msr_mib=msr_mib,
        data_gib=0,  # Keep C: last so SetupComplete.cmd can extend C: cleanly across full userdata!
        force_testsigning=(not disable_testmode),
        allow_unsigned=allow_unsigned,
        auto_extend_c=auto_extend,
        export_cert_dir=cert_dir,
    )
    plan_path = save_deploy_plan(plan, work_dir / "deploy_plan_fastboot_sparse.json")
    backup_manifest = create_backup_checklist_manifest(
        work_dir,
        device_id=bundle.device_id,
        codename=bundle.codename,
        transport="fastboot_sparse",
    )

    vhdx_path = work_dir / f"san_win11_{bundle.codename}_{size_gib}g_{bundle.sector_bytes}b_dyn.vhdx"
    simg_path = work_dir / f"san_win11_{bundle.codename}_userdata.simg"

    if dry_run:
        return {
            "status": "DRY_RUN_READY",
            "plan_path": str(plan_path),
            "backup_manifest": str(backup_manifest),
            "planned_vhdx": str(vhdx_path),
            "planned_sparse_img": str(simg_path),
            "exported_certs": [c.get("cer_path") for c in plan["test_mode"]["certificates"] if c.get("cer_path")],
            "plan": plan,
        }

    if os.name != "nt":
        raise SanToolsError("Building the offline Windows VHDX image requires a Windows host (DISM/bcdboot).")
    if not windows_iso.is_file():
        raise SanToolsError(f"Windows ISO not found: {windows_iso}")

    # 1. Create Dynamic VHDX matching exact target logical sector size (4096B for UFS, 512B for eMMC)
    #    Uses 4 MiB initial size so HDDs never stall zero-filling 28+ GiB during Initialize-Disk!
    if vhdx_path.exists():
        if os.name == "nt":
            subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    f"Dismount-DiskImage -ImagePath '{vhdx_path.resolve()}' -ErrorAction SilentlyContinue | Out-Null",
                ],
                capture_output=True,
                check=False,
            )
        vhdx_path.unlink()
    print(f"[FastbootSparse 1/4] Creating Dynamic VHDX ({size_gib} GiB, logical={bundle.sector_bytes} B) -> {vhdx_path}")
    create_dynamic_vhdx(
        vhdx_path,
        virtual_size_bytes=disk_bytes,
        logical_sector_size=bundle.sector_bytes,
        physical_sector_size=max(bundle.sector_bytes, 4096),
    )
    vinfo = inspect_vhdx(vhdx_path)
    if not vinfo["is_dynamic"]:
        raise SanToolsError(f"Dynamic VHDX verification failed for {vhdx_path}")

    # 2. Deploy Windows 11 ARM64 + FINAL_DRIVER + Test Mode + FirstBoot AutoExtend inside VHDX
    print("[FastbootSparse 2/4] Applying Windows 11 ARM64 + FINAL_DRIVER + Test Mode into offline VHDX...")
    tm = plan["test_mode"]
    cmd = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(DEPLOY_PS1),
        "-Mode",
        "OfflineVhdx",
        "-WindowsIso",
        str(windows_iso.resolve()),
        "-DriverPlanJson",
        str(plan_path.resolve()),
        "-VhdxPath",
        str(vhdx_path.resolve()),
        "-ImageIndex",
        str(image_index),
        "-EspSizeMiB",
        str(int(part_cfg.get("esp_mib", 512)) if esp_mib is None else esp_mib),
        "-MsrSizeMiB",
        str(int(part_cfg.get("msr_mib", 16)) if msr_mib is None else msr_mib),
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
    if auto_extend:
        cmd.append("-AutoExtendFirstBoot")
    subprocess.run(cmd, check=True)

    # Probe fastboot userdata geometry BEFORE sparse encoding so Nested GPT Backup
    # can be relocated to the exact physical end of `userdata` (+20 KiB wire cost!).
    fb = None
    geo: dict[str, Any] = {}
    target_ud_bytes: int | None = None
    if do_flash:
        fb = _find_fastboot()
        geo = probe_fastboot_userdata_geometry(fb)
        if geo["userdata_bytes"] > 0:
            if geo["userdata_bytes"] < disk_bytes:
                raise SanToolsError(
                    f"Device userdata ({geo['userdata_bytes'] / (1024**3):.2f} GiB) is smaller than "
                    f"staged sparse image ({disk_bytes / (1024**3):.2f} GiB)!"
                )
            if (geo["userdata_bytes"] % sparse_blk) == 0:
                target_ud_bytes = geo["userdata_bytes"]

    # 3. Convert Dynamic/Fixed VHDX via BAT directly into Android Sparse (.simg)
    print(f"[FastbootSparse 3/4] Encoding Android Sparse Image ({sparse_blk} B blocks, BAT zero-skip) -> {simg_path}")
    sparse_rep = vhdx_to_sparse(
        vhdx_path,
        simg_path,
        block_size=sparse_blk,
        target_disk_bytes=target_ud_bytes,
    )
    verify_sparse_image(simg_path)
    print(
        f"      Sparse OK: logical={sparse_rep['logical_bytes'] / (1024**3):.2f} GiB -> "
        f"wire={sparse_rep['sparse_bytes'] / (1024**3):.2f} GiB "
        f"(ratio={sparse_rep['compression_ratio']}, chunks={sparse_rep['total_chunks']}, "
        f"gpt_relocated={sparse_rep.get('gpt_backup_relocated', False)})"
    )

    result: dict[str, Any] = {
        "status": "SPARSE_IMAGE_BUILT",
        "plan_path": str(plan_path),
        "backup_manifest": str(backup_manifest),
        "vhdx_path": str(vhdx_path),
        "sparse_image": str(simg_path),
        "sparse_report": sparse_rep,
    }

    if not do_flash:
        return result

    # 4. Guarded High-Speed Fastboot Flash (userdata + optional boot_a)
    print("[FastbootSparse 4/4] Running guarded High-Speed fastboot flash...")
    protected = bundle.defaults.get("safety", {}).get("protected_partitions", [])
    assert_partition_writable("userdata", "userdata_windows", protected)
    assert fb is not None

    subprocess.run([fb, "flash", "userdata", str(simg_path)], check=True)
    flashed_boot = None
    if boot_image is not None:
        slot = assert_partition_writable(boot_slot, "boot_uefi", protected)
        validate_android_boot_image(boot_image)
        subprocess.run([fb, "flash", slot, str(boot_image)], check=True)
        flashed_boot = {"slot": slot, "image": str(boot_image)}

    result["status"] = "FLASHED_FASTBOOT_SPARSE"
    result["fastboot_geometry"] = geo
    result["flashed_boot"] = flashed_boot
    return result
