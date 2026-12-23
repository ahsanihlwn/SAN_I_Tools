#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Common PC Windows 11 ARM64 Deployment Suite for RennsProject SAN I.

Connects your SAN_UEFI Device Tree and ARM64 Windows drivers into a clean
deployment workflow (Nested GPT partitioning, High-Speed USB Virtual Disk &
Fastboot Sparse imaging, Target-Only Test Mode, and Partition Safety Guard).

Commands:
  info                  Show resolved board context, BIOS Vendor, sector size & drivers
  audit-drivers         Audit driver Authenticode signatures & Test Mode requirements
  plan-gpt              Calculate & verify Nested GPT layout (ESP + MSR + Windows [+ Data])
  list-disks            List connected non-system USB Virtual Disks (UMS)
  deploy-virtual-disk   High-Speed Virtual Disk (UMS) deploy from unformatted userdata
  deploy-fastboot       High-Speed Fastboot Sparse (.simg) deploy (`fastboot flash userdata`)
  raw-to-sparse         Convert a raw disk image or Fixed VHDX payload to Android Sparse .simg
  verify-sparse         Verify integrity of an Android Sparse .simg file
  flash-uefi            Guarded fastboot flash of verified ANDROID! boot.img to boot_a/boot_b
  agent                 Delegate to SAN_UEFI USB Agent (devices, shell, send-iso)
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

TOOLS_ROOT = Path(__file__).resolve().parent
if str(TOOLS_ROOT) not in sys.path:
    sys.path.insert(0, str(TOOLS_ROOT))

from backends.fastboot_sparse import run_fastboot_sparse_deploy
from backends.installer_sparse import run_installer_sparse_deploy
from backends.usb_agent_bridge import invoke_san_agent
from backends.virtual_disk import list_usb_virtual_disks, run_virtual_disk_deploy
from core.backup_guard import assert_partition_writable, validate_android_boot_image
from core.board_bridge import SanToolsError, resolve_board_bundle
from core.gpt_builder import build_gpt_blocks, plan_nested_windows_gpt, verify_gpt_image
from core.sparse_img import raw_to_sparse, verify_sparse_image, vhdx_to_sparse
from core.testmode_policy import audit_driver_signatures, build_testmode_plan


def _bundle_from_args(args: argparse.Namespace):
    return resolve_board_bundle(
        san_uefi_dir=args.san_uefi,
        final_driver_dir=args.final_driver,
        board_cfg_path=args.board,
        device_override=args.device,
        sector_bytes_override=args.sector_bytes,
    )


def cmd_info(args: argparse.Namespace) -> int:
    b = _bundle_from_args(args)
    boot_cnt = sum(1 for d in b.drivers if d.stage == "boot_critical")
    full_cnt = sum(1 for d in b.drivers if d.stage == "full_os")
    print("=== RennsProject SAN_I_Tools — Active Deployment Context ===")
    print(f"SAN_UEFI Repo     : {b.san_uefi_dir}")
    print(f"Drivers Root      : {b.final_driver_root}")
    print(f"Board Config      : {b.board_cfg_path}")
    print(f"Device Tree       : device/{b.device_id}")
    print(f"Board Name        : {b.device_name} ({b.codename} / {b.soc})")
    print(f"Maintainer        : {b.maintainer}")
    print(f"BIOS Vendor       : {b.bios_vendor}")
    print(f"Storage Geometry  : {b.sector_bytes}-byte logical sectors ({'UFS 4Kn' if b.sector_bytes == 4096 else 'eMMC 512B'})")
    print(f"UEFI Boot Image   : {b.boot_image_candidate or f'(not yet built: {b.boot_image_name})'}")
    print(f"Driver Packages   : {len(b.drivers)} total ({boot_cnt} boot_critical + {full_cnt} full_os)")
    return 0


def cmd_audit_drivers(args: argparse.Namespace) -> int:
    b = _bundle_from_args(args)
    exp_dir = args.export_certs
    sig = audit_driver_signatures(b, export_cert_dir=exp_dir)
    tm = build_testmode_plan(b, sig, allow_unsigned=args.allow_unsigned)
    if args.json:
        print(json.dumps({"signature_audit": sig, "test_mode_plan": tm}, indent=2))
        return 0
    print(f"=== Driver Signature & Test Mode Audit ({b.device_id}) ===")
    print(f"Audited binaries  : {sig['audited_files']} (.cat + .sys)")
    print(f"WHQL Trusted      : {sig['whql_trusted_count']}")
    print(f"Test-Signed       : {sig['test_signed_count']}")
    print(f"UNSIGNED          : {sig['unsigned_count']}")
    print(f"Unique Certs      : {len(sig['certificates'])}")
    for c in sig["certificates"]:
        print(f"  - [{c['thumbprint']}] {c['subject']} (files={c['file_count']}, self_signed={c['self_signed']})")
        if c.get("cer_path"):
            print(f"    Exported public .cer: {c['cer_path']}")
    for u in sig["unsigned_files"]:
        print(f"  ! UNSIGNED: {u['driver']} ({u['stage']}) -> {u['file']}")
    print("\nTarget-Only Test Mode Plan (ZERO host PC modification):")
    print(f"  Target BCD testsigning       : {tm['enable_testsigning']}")
    print(f"  Target BCD nointegritychecks : {tm['allow_unsigned_nointegritychecks']}")
    print(f"  Offline Target HVCI=0        : {tm['disable_target_hvci']}")
    print(f"  Offline Root+TrustedPub .cer : {tm['inject_offline_certs']}")
    print(f"  UEFI Secure Boot             : {tm['uefi_secure_boot_requirement']}")
    for w in tm["warnings"]:
        print(f"  [NOTE] {w}")
    return 0


def cmd_plan_gpt(args: argparse.Namespace) -> int:
    b = _bundle_from_args(args)
    disk_bytes = args.disk_gib * (1024 ** 3)
    plan = plan_nested_windows_gpt(
        disk_bytes=disk_bytes,
        sector_bytes=b.sector_bytes,
        esp_mib=args.esp_mib,
        msr_mib=args.msr_mib,
        data_gib=args.data_gib,
    )
    head, tail = build_gpt_blocks(plan)
    check = verify_gpt_image(head, tail, plan.total_lbas, plan.sector_bytes)
    out = {"plan": plan.to_dict(), "verification": check}
    print(json.dumps(out, indent=2))
    return 0


def cmd_list_disks(_args: argparse.Namespace) -> int:
    disks = list_usb_virtual_disks()
    if not disks:
        print("No non-system USB Virtual Disks detected.")
        print("Hint: Put tablet into SAN I Virtual Disk / Recovery UMS mode (Setup-RecoveryUms.sh start).")
        return 0
    print(f"Safe USB Virtual Disk Candidates ({len(disks)}):")
    for d in disks:
        gib = d["size_bytes"] / (1024 ** 3)
        print(
            f"  Disk #{d['number']:<2} | {d['friendly_name']:<32} | {gib:7.2f} GiB | "
            f"Sector={d['logical_sector_bytes']}B | Style={d['partition_style']}"
        )
    return 0


def cmd_deploy_virtual_disk(args: argparse.Namespace) -> int:
    b = _bundle_from_args(args)
    work_dir = args.work_dir or (TOOLS_ROOT / "work" / b.codename / "virtual_disk")
    res = run_virtual_disk_deploy(
        b,
        windows_iso=args.iso,
        disk_number=args.disk,
        work_dir=work_dir,
        image_index=args.index,
        esp_mib=args.esp_mib,
        msr_mib=args.msr_mib,
        data_gib=args.data_gib,
        allow_unsigned=args.allow_unsigned,
        disable_testmode=args.no_testmode,
        dry_run=args.dry_run,
        assumed_disk_gib=args.assumed_disk_gib,
    )
    print(json.dumps({k: v for k, v in res.items() if k != "plan"}, indent=2))
    return 0


def cmd_deploy_fastboot(args: argparse.Namespace) -> int:
    b = _bundle_from_args(args)
    work_dir = args.work_dir or (TOOLS_ROOT / "work" / b.codename / "fastboot_sparse")
    boot_img = args.boot_img or b.boot_image_candidate
    res = run_fastboot_sparse_deploy(
        b,
        windows_iso=args.iso,
        work_dir=work_dir,
        vhdx_gib=args.vhdx_gib,
        image_index=args.index,
        esp_mib=args.esp_mib,
        msr_mib=args.msr_mib,
        allow_unsigned=args.allow_unsigned,
        disable_testmode=args.no_testmode,
        boot_image=boot_img if args.flash_boot else None,
        boot_slot=args.slot,
        do_flash=args.flash,
        dry_run=args.dry_run,
    )
    print(json.dumps({k: v for k, v in res.items() if k != "plan"}, indent=2))
    return 0


def cmd_deploy_installer(args: argparse.Namespace) -> int:
    b = _bundle_from_args(args)
    work_dir = args.work_dir or (TOOLS_ROOT / "work" / b.codename / "virtual_installer")
    boot_img = args.boot_img or b.boot_image_candidate
    res = run_installer_sparse_deploy(
        b,
        windows_iso=args.iso,
        work_dir=work_dir,
        image_index=args.index,
        esp_mib=args.esp_mib,
        boot_wim_override=args.boot_wim,
        allow_unsigned=args.allow_unsigned,
        disable_testmode=args.no_testmode,
        local_account_oobe=(not args.online_account_oobe),
        debug_usb=args.debug_usb,
        target_disk_bytes=args.target_disk_bytes,
        boot_image=boot_img if args.flash_boot else None,
        boot_slot=args.slot,
        do_flash=args.flash,
        dry_run=args.dry_run,
    )
    print(json.dumps({k: v for k, v in res.items() if k != "plan"}, indent=2))
    return 0


def cmd_raw_to_sparse(args: argparse.Namespace) -> int:
    src = args.input
    if src.suffix.lower() == ".vhdx":
        rep = vhdx_to_sparse(src, args.output, block_size=args.block_size)
    else:
        rep = raw_to_sparse(src, args.output, block_size=args.block_size)
    ver = verify_sparse_image(args.output)
    print(json.dumps({"encoded": rep, "verified": ver}, indent=2))
    return 0


def cmd_verify_sparse(args: argparse.Namespace) -> int:
    print(json.dumps(verify_sparse_image(args.image), indent=2))
    return 0


def cmd_flash_uefi(args: argparse.Namespace) -> int:
    b = _bundle_from_args(args)
    protected = b.defaults.get("safety", {}).get("protected_partitions", [])
    slot = assert_partition_writable(args.slot, "boot_uefi", protected)
    img = args.image or b.boot_image_candidate
    if img is None:
        raise SanToolsError("No UEFI boot.img specified and default SAN_UEFI output not built yet.")
    meta = validate_android_boot_image(img)
    print(f"[GUARD OK] Target={slot} | Image={meta['file']} ({meta['bytes']} B, SHA-256={meta['sha256'][:16]}...)")
    if args.dry_run:
        print(f"[DRY-RUN] Would run: fastboot flash {slot} {img}")
        return 0
    fb = shutil.which("fastboot")
    if not fb:
        raise SanToolsError("fastboot not found in PATH.")
    subprocess.run([fb, "flash", slot, str(img)], check=True)
    if args.reboot:
        subprocess.run([fb, "reboot"], check=True)
    return 0


def cmd_agent(args: argparse.Namespace) -> int:
    b = _bundle_from_args(args)
    return invoke_san_agent(b, args.agent_args)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="san_tools.py",
        description="RennsProject SAN_I_Tools — Common ARM64 Windows Deployer (Virtual Disk + Fastboot Sparse + Test Mode)",
    )
    p.add_argument("--san-uefi", type=Path, help="Path to SAN_UEFI repo (default: ../SAN_UEFI)")
    p.add_argument(
        "--drivers-dir",
        "--final-driver",
        dest="final_driver",
        type=Path,
        help="Path to ARM64 Windows drivers root directory (default: resolved from winpe_drivers.sancfg)",
    )
    p.add_argument("--board", type=Path, help="Path to SAN_UEFI/board.sancfg")
    p.add_argument("--device", "-d", help="Override device tree (<vendor>/<codename>)")
    p.add_argument("--sector-bytes", type=int, choices=(512, 4096), help="Override logical sector size (4096 UFS / 512 eMMC)")

    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info", help="Show active board context & resolved ARM64 drivers")

    pa = sub.add_parser("audit-drivers", help="Audit driver signatures & generate target-only Test Mode plan")
    pa.add_argument("--export-certs", type=Path, help="Export unique public .cer files (never private keys)")
    pa.add_argument("--allow-unsigned", action="store_true", help="Include nointegritychecks=on for unsigned drivers")
    pa.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    pg = sub.add_parser("plan-gpt", help="Compute & verify Nested GPT layout for a given userdata size")
    pg.add_argument("--disk-gib", type=int, default=128, help="Target userdata size in GiB")
    pg.add_argument("--esp-mib", type=int, default=512)
    pg.add_argument("--msr-mib", type=int, default=16)
    pg.add_argument("--data-gib", type=int, default=0, help="Optional 2nd NTFS Data partition size in GiB (0=single C:)")

    sub.add_parser("list-disks", help="List safe non-system USB Virtual Disks (UMS)")

    pv = sub.add_parser("deploy-virtual-disk", help="Deploy Windows 11 ARM64 to USB Virtual Disk (UMS)")
    pv.add_argument("--iso", type=Path, required=True, help="Official Windows 11 ARM64 .iso (read-only)")
    pv.add_argument("--disk", type=int, help="Target USB Disk Number (from `list-disks`)")
    pv.add_argument("--index", type=int, default=1, help="WIM/ESD image index (default: 1)")
    pv.add_argument("--esp-mib", type=int)
    pv.add_argument("--msr-mib", type=int)
    pv.add_argument("--data-gib", type=int, help="Split userdata into Windows (C:) + Data (D:) NTFS")
    pv.add_argument("--work-dir", type=Path)
    pv.add_argument("--allow-unsigned", action="store_true", help="Also set BCD nointegritychecks=on")
    pv.add_argument("--no-testmode", action="store_true", help="Disable Test Mode (only if ALL drivers are WHQL signed)")
    pv.add_argument("--dry-run", action="store_true", help="Generate deploy plan & audit certs without touching any disk")
    pv.add_argument("--assumed-disk-gib", type=int, default=128, help="Disk size used for --dry-run GPT planning")

    pf = sub.add_parser("deploy-fastboot", help="Build 4Kn/512B offline Windows Sparse .simg & optionally fastboot flash userdata")
    pf.add_argument("--iso", type=Path, required=True, help="Official Windows 11 ARM64 .iso (read-only)")
    pf.add_argument("--vhdx-gib", type=int, help="Offline VHDX staging size in GiB (default: 16; auto-extends on first boot)")
    pf.add_argument("--index", type=int, default=1, help="WIM/ESD image index (default: 1)")
    pf.add_argument("--esp-mib", type=int)
    pf.add_argument("--msr-mib", type=int)
    pf.add_argument("--work-dir", type=Path)
    pf.add_argument("--allow-unsigned", action="store_true")
    pf.add_argument("--no-testmode", action="store_true")
    pf.add_argument("--flash", action="store_true", help="Flash generated .simg to userdata via fastboot")
    pf.add_argument("--flash-boot", action="store_true", help="Also flash verified SAN I boot.img to --slot")
    pf.add_argument("--boot-img", type=Path, help="Explicit SAN I UEFI boot.img path")
    pf.add_argument("--slot", default="boot_a", help="Target boot slot (boot_a or boot_b)")
    pf.add_argument("--dry-run", action="store_true", help="Generate plan & export certs without building VHDX or flashing")

    pi = sub.add_parser(
        "deploy-installer",
        help="Build compact ~8.2 GiB Virtual Installer Flashdisk (.simg, zero 28 GiB VHDX) & flash userdata",
    )
    pi.add_argument("--iso", type=Path, required=True, help="Official Windows 11 ARM64 .iso (read-only) or extracted ISO directory")
    pi.add_argument("--index", type=int, default=1, help="WIM/ESD edition index inside sources/install.wim (default: 1)")
    pi.add_argument("--boot-wim", type=Path, help="Optional alternate boot.wim override")
    pi.add_argument("--esp-mib", type=int, default=1024, help="SAN_ESP FAT32 size in MiB (default: 1024)")
    pi.add_argument("--work-dir", type=Path, help="Working directory (needs only ~9-10 GiB free!)")
    pi.add_argument("--target-disk-bytes", type=int, help="Explicit physical userdata size in bytes (auto-probed from fastboot if connected)")
    pi.add_argument("--online-account-oobe", action="store_true", help="Do not write HideOnlineAccountScreens Local Account Unattend.xml")
    pi.add_argument("--debug-usb", action="store_true", help="Diagnostic mode: exclude MUSB host driver and enable privileged USB CDC bridge (P13UsbConsole + p13usb.exe) at Windows startup")
    pi.add_argument("--allow-unsigned", action="store_true")
    pi.add_argument("--no-testmode", action="store_true")
    pi.add_argument("--flash", action="store_true", help="Flash Virtual Installer .simg to userdata via fastboot")
    pi.add_argument("--flash-boot", action="store_true", help="Also flash verified SAN I boot.img to --slot")
    pi.add_argument("--boot-img", type=Path, help="Explicit SAN I UEFI boot.img path")
    pi.add_argument("--slot", default="boot_a", help="Target boot slot (boot_a or boot_b)")
    pi.add_argument("--dry-run", action="store_true", help="Generate plan & export certs without building .simg")

    prs = sub.add_parser("raw-to-sparse", help="Convert raw disk image or Fixed VHDX payload -> Android Sparse .simg")
    prs.add_argument("input", type=Path)
    prs.add_argument("output", type=Path)
    prs.add_argument("--block-size", type=int, default=4096)

    pvs = sub.add_parser("verify-sparse", help="Verify integrity of an Android Sparse .simg file")
    pvs.add_argument("image", type=Path)

    pfb = sub.add_parser("flash-uefi", help="Guarded fastboot flash of SAN I boot.img (boot_a/boot_b ONLY)")
    pfb.add_argument("--image", type=Path, help="Path to ANDROID! SAN I UEFI boot.img")
    pfb.add_argument("--slot", default="boot_a", help="Target boot slot (boot_a or boot_b)")
    pfb.add_argument("--reboot", action="store_true")
    pfb.add_argument("--dry-run", action="store_true")

    pag = sub.add_parser("agent", help="Run SAN_UEFI USB Agent command (e.g. agent devices)")
    pag.add_argument("agent_args", nargs=argparse.REMAINDER)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    dispatch = {
        "info": cmd_info,
        "audit-drivers": cmd_audit_drivers,
        "plan-gpt": cmd_plan_gpt,
        "list-disks": cmd_list_disks,
        "deploy-virtual-disk": cmd_deploy_virtual_disk,
        "deploy-fastboot": cmd_deploy_fastboot,
        "deploy-installer": cmd_deploy_installer,
        "raw-to-sparse": cmd_raw_to_sparse,
        "verify-sparse": cmd_verify_sparse,
        "flash-uefi": cmd_flash_uefi,
        "agent": cmd_agent,
    }
    try:
        return dispatch[args.cmd](args)
    except SanToolsError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
