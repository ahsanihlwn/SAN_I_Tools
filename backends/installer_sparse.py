#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Transport 3: Compact Virtual Installer Flashdisk (~8.2 GiB .simg).

Instead of unpacking Windows 11 (~20 GiB) + sparse copy (~18 GiB) = ~38 GiB on PC,
this transport builds a compact ~8.2 GiB Virtual Installer Flashdisk directly inside
`userdata` via `fastboot flash userdata`:
  - Partition 1: `SAN_ESP` (1024 MiB FAT32) -> UEFI bootaa64.efi + patched BCD
                 (testsigning=on) + driver-injected `boot.wim` (with automatic
                 post-Setup driver/cert/Test Mode handoff wrapper!)
  - Partition 2: `SAN_INSTALLER` (~8 GiB exFAT) -> streamed compressed `install.wim`
                 straight from read-only ISO + `$WinPEDriver$` + `SAN_I/` certs!
  - Remaining ~218 GiB of `userdata` stays unallocated so official Windows 11 Setup
    installs locally on the tablet's fast UFS!

Peak PC disk space: ONLY ~9 GiB (ZERO 28 GiB VHDX, ZERO second full copy!).
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
from typing import Any

from backends.fastboot_sparse import probe_fastboot_userdata_geometry
from core.backup_guard import (
    assert_partition_writable,
    create_backup_checklist_manifest,
    validate_android_boot_image,
)
from core.board_bridge import ResolvedBoardBundle, SanToolsError, TOOLS_ROOT
from core.deploy_plan import build_deploy_plan, save_deploy_plan
from core.installer_img import SourceFileSpec, build_installer_sparse_image

PATCH_BOOTWIM_PS1 = TOOLS_ROOT / "scripts" / "Invoke-SanBootWimPatch.ps1"


def _find_fastboot() -> str:
    fb = shutil.which("fastboot")
    if not fb:
        raise SanToolsError("`fastboot` binary not found in PATH.")
    return fb


def _mount_iso_readonly(iso_path: Path) -> str:
    ps = (
        f"$m = Mount-DiskImage -ImagePath '{iso_path.resolve()}' -Access ReadOnly -PassThru; "
        "for ($i=0; $i -lt 20; $i++) { "
        "  $v = $m | Get-Volume | Where-Object { $_.DriveLetter } | Select-Object -First 1; "
        "  if ($v) { Write-Output ($v.DriveLetter + ':'); exit 0 }; "
        "  Start-Sleep -Milliseconds 250 "
        "}; exit 1"
    )
    proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, check=False)
    drive = proc.stdout.strip().splitlines()[-1].strip() if proc.stdout.strip() else ""
    if proc.returncode != 0 or not drive.endswith(":"):
        raise SanToolsError(f"Failed to mount Windows ISO read-only: {iso_path} ({proc.stderr.strip()})")
    return drive


def _dismount_iso(iso_path: Path) -> None:
    ps = f"Dismount-DiskImage -ImagePath '{iso_path.resolve()}' -ErrorAction SilentlyContinue | Out-Null"
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, check=False)


def _collect_driver_specs(bundle: ResolvedBoardBundle) -> list[SourceFileSpec]:
    specs: list[SourceFileSpec] = []
    for drv in bundle.drivers:
        excl = {d.lower() for d in drv.exclude_dirs}
        for fp in sorted(drv.source_dir.rglob("*")):
            if not fp.is_file():
                continue
            rel = fp.relative_to(drv.source_dir)
            if any(part.lower() in excl for part in rel.parts[:-1]):
                continue
            specs.append(
                SourceFileSpec(
                    rel_path=f"$WinPEDriver$/{drv.name}/{rel.as_posix()}",
                    src_path=fp,
                )
            )
    return specs


def _collect_esp_and_installer_specs(
    *,
    iso_root: Path,
    patched_boot_wim: Path,
    patched_bcd: Path,
    bundle: ResolvedBoardBundle,
    cert_dir: Path,
    offline_reg: Path,
    setup_complete_cmd: Path,
) -> tuple[list[SourceFileSpec], list[SourceFileSpec]]:
    esp_files: list[SourceFileSpec] = []
    inst_files: list[SourceFileSpec] = []

    # 1. Partition 1 (SAN_ESP FAT32): EFI bootloader + Fonts/Resources + boot.sdi + patched BCD + patched boot.wim
    efi_dir = iso_root / "efi"
    if efi_dir.is_dir():
        for fp in sorted(efi_dir.rglob("*")):
            if not fp.is_file():
                continue
            rel = fp.relative_to(iso_root).as_posix()
            if rel.lower() == "efi/microsoft/boot/bcd":
                esp_files.append(SourceFileSpec("EFI/Microsoft/Boot/BCD", src_path=patched_bcd))
            else:
                # Preserve exact UEFI casing for EFI/Boot/bootaa64.efi & Microsoft/Boot/*
                esp_files.append(SourceFileSpec(rel, src_path=fp))

    boot_sdi = iso_root / "boot" / "boot.sdi"
    if boot_sdi.is_file():
        esp_files.append(SourceFileSpec("boot/boot.sdi", src_path=boot_sdi))
    esp_files.append(SourceFileSpec("sources/boot.wim", src_path=patched_boot_wim))

    # 2. Partition 2 (SAN_INSTALLER exFAT): Streamed install.wim/esd + ISO setup support files + $WinPEDriver$ + SAN_I/
    for top in sorted(iso_root.iterdir()):
        low = top.name.lower()
        if low in ("efi",):
            continue
        if top.is_file():
            inst_files.append(SourceFileSpec(top.name, src_path=top))
        elif top.is_dir():
            for fp in sorted(top.rglob("*")):
                if not fp.is_file():
                    continue
                rel = fp.relative_to(iso_root).as_posix()
                if rel.lower() == "sources/boot.wim":
                    continue  # Already placed inside SAN_ESP FAT32 (avoid duplicating 608 MiB!)
                inst_files.append(SourceFileSpec(rel, src_path=fp))

    # Add all board ARM64 drivers under $WinPEDriver$/
    inst_files.extend(_collect_driver_specs(bundle))

    # Add SAN_I/ post-Setup Test Mode handoff assets (certs + offline .reg + SetupComplete.cmd)
    if offline_reg.is_file():
        inst_files.append(SourceFileSpec("SAN_I/san_offline_certs.reg", src_path=offline_reg))
    if setup_complete_cmd.is_file():
        inst_files.append(SourceFileSpec("SAN_I/SetupComplete.cmd", src_path=setup_complete_cmd))
    if cert_dir.is_dir():
        for cer in sorted(cert_dir.glob("*.cer")):
            inst_files.append(SourceFileSpec(f"SAN_I/Certs/{cer.name}", src_path=cer))

    return esp_files, inst_files


def run_installer_sparse_deploy(
    bundle: ResolvedBoardBundle,
    *,
    windows_iso: Path,
    work_dir: Path,
    esp_mib: int = 1024,
    allow_unsigned: bool = False,
    disable_testmode: bool = False,
    boot_image: Path | None = None,
    boot_slot: str = "boot_a",
    do_flash: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    work_dir.mkdir(parents=True, exist_ok=True)
    cert_dir = work_dir / "exported_certs"

    # Dry-run plan (uses nominal 10 GiB virtual installer disk)
    plan = build_deploy_plan(
        bundle,
        transport="installer_sparse",
        disk_bytes=10 * (1024 ** 3),
        windows_iso=windows_iso,
        image_index=1,
        esp_mib=esp_mib,
        msr_mib=0,
        data_gib=0,
        force_testsigning=(not disable_testmode),
        allow_unsigned=allow_unsigned,
        auto_extend_c=False,
        export_cert_dir=cert_dir,
    )
    plan_path = save_deploy_plan(plan, work_dir / "deploy_plan_installer_sparse.json")
    backup_manifest = create_backup_checklist_manifest(
        work_dir,
        device_id=bundle.device_id,
        codename=bundle.codename,
        transport="installer_sparse",
    )

    simg_path = work_dir / f"san_win11_{bundle.codename}_installer.simg"

    if dry_run:
        return {
            "status": "DRY_RUN_READY",
            "transport": "installer_sparse",
            "plan_path": str(plan_path),
            "backup_manifest": str(backup_manifest),
            "planned_sparse_img": str(simg_path),
            "exported_certs": [c.get("cer_path") for c in plan["test_mode"]["certificates"] if c.get("cer_path")],
            "plan": plan,
        }

    if os.name != "nt":
        raise SanToolsError("Patching boot.wim requires a Windows host (DISM / bcdedit).")
    if not windows_iso.is_file():
        raise SanToolsError(f"Windows ISO not found: {windows_iso}")

    tm = plan["test_mode"]
    iso_drive = _mount_iso_readonly(windows_iso)
    try:
        iso_root = Path(f"{iso_drive}\\")
        print(f"[VirtualInstaller 1/3] Patching boot.wim + WinPE BCD from {iso_root} ...")
        cmd = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(PATCH_BOOTWIM_PS1),
            "-IsoRoot",
            str(iso_root),
            "-DriverPlanJson",
            str(plan_path.resolve()),
            "-WorkDir",
            str(work_dir.resolve()),
            "-CertExportDir",
            str(cert_dir.resolve()),
            "-BoardLabel",
            f"{bundle.bios_vendor} - {bundle.device_name}",
        ]
        if tm["enable_testsigning"]:
            cmd.append("-EnableTestMode")
        if tm["allow_unsigned_nointegritychecks"]:
            cmd.append("-AllowUnsigned")
        if tm["disable_target_hvci"]:
            cmd.append("-DisableTargetHvci")
        subprocess.run(cmd, check=True)

        patched_wim = work_dir / "boot_patched.wim"
        patched_bcd = work_dir / "BCD_patched"
        offline_reg = work_dir / "san_offline_certs.reg"
        setup_complete = work_dir / "SetupComplete.cmd"

        esp_files, inst_files = _collect_esp_and_installer_specs(
            iso_root=iso_root,
            patched_boot_wim=patched_wim,
            patched_bcd=patched_bcd,
            bundle=bundle,
            cert_dir=cert_dir,
            offline_reg=offline_reg,
            setup_complete_cmd=setup_complete,
        )

        print(
            f"[VirtualInstaller 2/3] Streaming Virtual Installer Flashdisk -> {simg_path} "
            f"(ESP={len(esp_files)} files FAT32, Installer={len(inst_files)} files exFAT, sector={bundle.sector_bytes} B)..."
        )
        build_rep = build_installer_sparse_image(
            output_simg=simg_path,
            esp_files=esp_files,
            installer_files=inst_files,
            sector_bytes=bundle.sector_bytes,
            esp_mib=esp_mib,
        )
        sr = build_rep["sparse_report"]
        print(
            f"      Virtual Installer .simg OK: logical={sr['logical_bytes'] / (1024**3):.2f} GiB -> "
            f"wire={sr['sparse_bytes'] / (1024**3):.2f} GiB (chunks={sr['total_chunks']})"
        )

        # Free temp ~650 MiB boot_patched.wim immediately after streaming into .simg
        for tmp in (patched_wim, patched_bcd):
            if tmp.exists():
                tmp.unlink()
    finally:
        _dismount_iso(windows_iso)

    result: dict[str, Any] = {
        "status": "INSTALLER_SPARSE_BUILT",
        "plan_path": str(plan_path),
        "backup_manifest": str(backup_manifest),
        "sparse_image": str(simg_path),
        "installer_report": build_rep,
    }

    if not do_flash:
        return result

    print("[VirtualInstaller 3/3] Running guarded High-Speed fastboot flash userdata...")
    protected = bundle.defaults.get("safety", {}).get("protected_partitions", [])
    assert_partition_writable("userdata", "userdata_windows", protected)

    fb = _find_fastboot()
    geo = probe_fastboot_userdata_geometry(fb)
    logical_bytes = build_rep["sparse_report"]["logical_bytes"]
    if geo["userdata_bytes"] > 0 and geo["userdata_bytes"] < logical_bytes:
        raise SanToolsError(
            f"Device userdata ({geo['userdata_bytes'] / (1024**3):.2f} GiB) is smaller than "
            f"Virtual Installer image ({logical_bytes / (1024**3):.2f} GiB)!"
        )

    subprocess.run([fb, "flash", "userdata", str(simg_path)], check=True)
    flashed_boot = None
    if boot_image is not None:
        slot = assert_partition_writable(boot_slot, "boot_uefi", protected)
        validate_android_boot_image(boot_image)
        subprocess.run([fb, "flash", slot, str(boot_image)], check=True)
        flashed_boot = {"slot": slot, "image": str(boot_image)}

    result["status"] = "FLASHED_VIRTUAL_INSTALLER"
    result["fastboot_geometry"] = geo
    result["flashed_boot"] = flashed_boot
    return result
