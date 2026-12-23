#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Comprehensive Offline Verification Suite:
  1. Board & driver bundle resolution (when sibling SAN_UEFI checkout is present)
  2. Nested GPT builder & CRC32 verifier (both 4096 B UFS 4Kn and 512 B eMMC, single & C:+D: split)
  3. Pure-Python Fixed VHDX v1 generator & CRC-32C verifier (4Kn + 512B, zero Hyper-V)
  4. Android Sparse Image (0xED26FF3A) encode -> verify -> decode roundtrip & corruption rejection
  5. Direct Fixed VHDX -> Android Sparse conversion (streaming from 0x400000 payload offset)
  6. Backup & Partition Safety Guard (blocks nvram/vendor_boot/super/lk/system-disks/non-ANDROID!)
  7. Live Read-Only Test Mode & Authenticode Signature Audit (when board drivers are present)
  8. End-to-end --dry-run plans for BOTH Virtual Disk (UMS) and Fastboot Sparse transports
  9. PowerShell syntax validation for Extract-DriverCerts.ps1 and Invoke-SanWindowsDeploy.ps1
"""
from __future__ import annotations

import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

TOOLS_ROOT = Path(__file__).resolve().parent.parent
if str(TOOLS_ROOT) not in sys.path:
    sys.path.insert(0, str(TOOLS_ROOT))

from backends.fastboot_sparse import run_fastboot_sparse_deploy
from backends.installer_sparse import run_installer_sparse_deploy
from backends.virtual_disk import run_virtual_disk_deploy
from core.backup_guard import (
    assert_partition_writable,
    validate_android_boot_image,
    validate_virtual_disk_candidate,
)
from core.board_bridge import SanToolsError, load_defaults, resolve_board_bundle
from core.gpt_builder import GptError, build_gpt_blocks, plan_nested_windows_gpt, verify_gpt_image
from core.installer_img import SourceFileSpec, build_installer_sparse_image
from core.sparse_img import SparseImageError, raw_to_sparse, sparse_to_raw, verify_sparse_image, vhdx_to_sparse
from core.testmode_policy import audit_driver_signatures, build_testmode_plan
from core.vhdx_builder import (
    VHDX_BAT_OFFSET,
    VHDX_PAYLOAD_OFFSET,
    create_dynamic_vhdx,
    create_fixed_vhdx,
    inspect_fixed_vhdx,
    inspect_vhdx,
)


class TestSanToolsCore(unittest.TestCase):
    def test_board_bridge_resolves_active_device_and_drivers(self):
        if not (TOOLS_ROOT.parent / "SAN_UEFI" / "board.sancfg").is_file():
            self.skipTest("Sibling SAN_UEFI checkout not present")
        bundle = resolve_board_bundle()
        self.assertTrue(bool(bundle.device_id))
        self.assertEqual(bundle.bios_vendor, "RennsProject SAN I")
        self.assertIn(bundle.sector_bytes, (512, 4096))
        self.assertGreaterEqual(len(bundle.drivers), 1)
        self.assertTrue(all(d.inf_path.is_file() for d in bundle.drivers))

    def test_nested_gpt_4kn_and_512b_single_and_split_layouts(self):
        # 1. UFS 4Kn single Windows C: (228 GiB)
        p4k = plan_nested_windows_gpt(228 * 1024 ** 3, sector_bytes=4096, esp_mib=512, msr_mib=16, data_gib=0)
        head, tail = build_gpt_blocks(p4k)
        v = verify_gpt_image(head, tail, p4k.total_lbas, 4096)
        self.assertTrue(v["valid"])
        self.assertEqual(v["partitions"], ["SAN_ESP", "MSR", "SAN_Windows"])
        # Primary GPT signature must sit at byte offset 4096 (LBA 1 on 4Kn UFS!)
        self.assertEqual(head[4096:4104], b"EFI PART")

        # 2. UFS 4Kn split Windows C: + Data D: (64 GiB Data)
        psplit = plan_nested_windows_gpt(228 * 1024 ** 3, sector_bytes=4096, esp_mib=512, msr_mib=16, data_gib=64)
        sh, st = build_gpt_blocks(psplit)
        vs = verify_gpt_image(sh, st, psplit.total_lbas, 4096)
        self.assertEqual(vs["partitions"], ["SAN_ESP", "MSR", "SAN_Windows", "SAN_Data"])

        # 3. eMMC 512B disk
        p512 = plan_nested_windows_gpt(64 * 1024 ** 3, sector_bytes=512, esp_mib=512, msr_mib=16, data_gib=0)
        h5, t5 = build_gpt_blocks(p512)
        self.assertEqual(h5[512:520], b"EFI PART")
        self.assertTrue(verify_gpt_image(h5, t5, p512.total_lbas, 512)["valid"])

        # 4. Corruption detection
        bad_head = bytearray(head)
        bad_head[4096 + 24] ^= 0xFF
        with self.assertRaises(GptError):
            verify_gpt_image(bytes(bad_head), tail, p4k.total_lbas, 4096)

    def test_fixed_vhdx_4kn_and_direct_sparse_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            vhdx = tdir / "test_4kn.vhdx"
            size = 8 * 1024 * 1024  # 8 MiB (4 blocks of 2 MiB)
            create_fixed_vhdx(vhdx, virtual_size_bytes=size, logical_sector_size=4096, physical_sector_size=4096)
            info = inspect_fixed_vhdx(vhdx)
            self.assertTrue(info["valid"])
            self.assertEqual(info["logical_sector_size"], 4096)
            self.assertEqual(info["virtual_size_bytes"], size)

            # Write distinctive blocks (RAW, FILL, DONT_CARE zeros) into payload at 0x400000
            raw_blk = bytes((i * 37) & 0xFF for i in range(4096))
            fill_blk = struct.pack("<I", 0xCAFEBABE) * 1024
            with vhdx.open("r+b") as fh:
                fh.seek(VHDX_PAYLOAD_OFFSET)
                fh.write(raw_blk)
                fh.seek(VHDX_PAYLOAD_OFFSET + 3 * 4096)
                fh.write(fill_blk)
                fh.seek(VHDX_PAYLOAD_OFFSET + size - 4096)
                fh.write(raw_blk)

            # Encode straight from VHDX payload -> Android Sparse .simg
            # Zero blocks default to CHUNK_TYPE_FILL(0) so fastboot explicitly zeroes them!
            simg = tdir / "out.simg"
            enc = raw_to_sparse(vhdx, simg, block_size=4096, src_offset=VHDX_PAYLOAD_OFFSET, src_length=size)
            self.assertLess(enc["sparse_bytes"], 32768)  # 8 MiB mostly-zero disk compresses to < 32 KiB!
            self.assertEqual(enc["dont_care_blocks"], 0)
            self.assertGreater(enc["fill_blocks"], 2000)
            self.assertEqual(enc["raw_blocks"], 2)

            ver = verify_sparse_image(simg)
            self.assertTrue(ver["valid"])
            self.assertEqual(ver["logical_bytes"], size)

            # Roundtrip decode must match original VHDX payload byte-for-byte
            expanded = tdir / "expanded.raw"
            sparse_to_raw(simg, expanded)
            with vhdx.open("rb") as fh:
                fh.seek(VHDX_PAYLOAD_OFFSET)
                orig_payload = fh.read(size)
            self.assertEqual(expanded.read_bytes(), orig_payload)

            # Corrupting sparse header must be rejected
            bad_simg = tdir / "bad.simg"
            corrupt = bytearray(simg.read_bytes())
            corrupt[0] ^= 0xFF
            bad_simg.write_bytes(bytes(corrupt))
            with self.assertRaises(SparseImageError):
                verify_sparse_image(bad_simg)

    def test_dynamic_vhdx_bat_out_of_order_and_sparse_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            vhdx = tdir / "dyn_4kn.vhdx"
            size = 8 * 1024 * 1024  # 4 blocks of 2 MiB
            blk_sz = 2 * 1024 * 1024
            create_dynamic_vhdx(vhdx, virtual_size_bytes=size, logical_sector_size=4096, physical_sector_size=4096)
            # Initial Dynamic VHDX must be exactly 4 MiB (zero HDD pre-fill!)
            self.assertEqual(vhdx.stat().st_size, VHDX_PAYLOAD_OFFSET)
            info = inspect_vhdx(vhdx)
            self.assertTrue(info["valid"] and info["is_dynamic"] and info["log_clean"])

            # Simulate vhdmp.sys appending block 3 FIRST (at 4 MiB) and block 0 SECOND (at 6 MiB),
            # leaving blocks 1 and 2 unallocated (BAT state=0).
            blk0 = bytearray(blk_sz)
            blk0[0:4096] = bytes((i * 17) & 0xFF for i in range(4096))
            blk3 = bytearray(blk_sz)
            blk3[-4096:] = struct.pack("<I", 0xDEADBEEF) * 1024

            off_blk3 = VHDX_PAYLOAD_OFFSET
            off_blk0 = VHDX_PAYLOAD_OFFSET + blk_sz
            with vhdx.open("r+b") as fh:
                fh.seek(off_blk3)
                fh.write(blk3)
                fh.seek(off_blk0)
                fh.write(blk0)
                # Patch BAT[3] and BAT[0] -> State=6 (PAYLOAD_BLOCK_FULLY_PRESENT)
                fh.seek(VHDX_BAT_OFFSET + 3 * 8)
                fh.write(struct.pack("<Q", (off_blk3 & ~0xFFFFF) | 6))
                fh.seek(VHDX_BAT_OFFSET + 0 * 8)
                fh.write(struct.pack("<Q", (off_blk0 & ~0xFFFFF) | 6))

            simg = tdir / "dyn.simg"
            enc = vhdx_to_sparse(vhdx, simg, block_size=4096)
            self.assertEqual(enc["vhdx_allocated_blocks"], 2)
            self.assertEqual(enc["vhdx_total_blocks"], 4)
            self.assertEqual(enc["raw_blocks"], 1)
            # Zero blocks inside allocated BAT blocks MUST be CHUNK_TYPE_FILL(0), NOT DONT_CARE!
            self.assertEqual(enc["fill_blocks"], 1023)
            self.assertEqual(enc["dont_care_blocks"], 1024)
            self.assertTrue(verify_sparse_image(simg)["valid"])

            # Expanded raw image must place blk0 at offset 0, zeros at blocks 1..2, and blk3 at offset 6 MiB!
            expanded = tdir / "dyn_expanded.raw"
            sparse_to_raw(simg, expanded)
            raw = expanded.read_bytes()
            self.assertEqual(len(raw), size)
            self.assertEqual(raw[0:blk_sz], bytes(blk0))
            self.assertEqual(raw[blk_sz : 3 * blk_sz], b"\x00" * (2 * blk_sz))
            self.assertEqual(raw[3 * blk_sz : 4 * blk_sz], bytes(blk3))

    def test_vhdx_to_sparse_relocates_nested_gpt_backup_to_target_size(self):
        import zlib

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            vhdx = tdir / "gpt_4kn.vhdx"
            vhdx_sz = 8 * 1024 * 1024   # 8 MiB VHDX (2048 LBAs of 4096 B)
            target_sz = 16 * 1024 * 1024  # 16 MiB target userdata (4096 LBAs of 4096 B)
            blk_sz = 2 * 1024 * 1024
            sec = 4096
            create_dynamic_vhdx(vhdx, virtual_size_bytes=vhdx_sz, logical_sector_size=sec, physical_sector_size=sec)

            # Build minimal valid 4Kn Nested GPT in VHDX block 0 (PMBR + Primary GPT + Entries)
            blk0 = bytearray(blk_sz)
            blk0[510:512] = b"\x55\xaa"
            blk0[446 + 4] = 0xEE
            struct.pack_into("<I", blk0, 446 + 12, (vhdx_sz // sec) - 1)

            entries = bytearray(4 * sec)  # 128 * 128 B
            entries[0:16] = b"\x28\x73\x2a\xc1\x1f\xf8\xd2\x11\xba\x4b\x00\xa0\xc9\x3e\xc9\x3b"  # ESP GUID
            entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

            hdr = bytearray(92)
            hdr[0:8] = b"EFI PART"
            struct.pack_into("<II", hdr, 8, 0x00010000, 92)
            struct.pack_into("<QQQQ", hdr, 24, 1, (vhdx_sz // sec) - 1, 6, (vhdx_sz // sec) - 6)
            struct.pack_into("<QIII", hdr, 72, 2, 128, 128, entries_crc)
            struct.pack_into("<I", hdr, 16, zlib.crc32(hdr) & 0xFFFFFFFF)
            blk0[sec : sec + 92] = hdr
            blk0[2 * sec : 6 * sec] = entries

            # Also put a stale backup marker at the end of VHDX block 3
            blk3 = bytearray(blk_sz)
            blk3[blk_sz - sec : blk_sz - sec + 8] = b"EFI PART"

            with vhdx.open("r+b") as fh:
                fh.seek(VHDX_PAYLOAD_OFFSET)
                fh.write(blk0)
                fh.write(blk3)
                fh.seek(VHDX_BAT_OFFSET + 0 * 8)
                fh.write(struct.pack("<Q", (VHDX_PAYLOAD_OFFSET & ~0xFFFFF) | 6))
                fh.seek(VHDX_BAT_OFFSET + 3 * 8)
                fh.write(struct.pack("<Q", ((VHDX_PAYLOAD_OFFSET + blk_sz) & ~0xFFFFF) | 6))

            simg = tdir / "relocated.simg"
            enc = vhdx_to_sparse(vhdx, simg, block_size=sec, target_disk_bytes=target_sz)
            self.assertTrue(enc["gpt_backup_relocated"])
            self.assertEqual(enc["logical_bytes"], target_sz)
            self.assertTrue(verify_sparse_image(simg)["valid"])

            expanded = tdir / "relocated.raw"
            sparse_to_raw(simg, expanded)
            raw = expanded.read_bytes()
            self.assertEqual(len(raw), target_sz)
            new_last = (target_sz // sec) - 1
            # Primary GPT updated & CRC valid
            pri = bytearray(raw[sec : sec + 92])
            self.assertEqual(struct.unpack_from("<Q", pri, 32)[0], new_last)
            self.assertEqual(struct.unpack_from("<Q", pri, 48)[0], new_last - 5)
            saved_crc = struct.unpack_from("<I", pri, 16)[0]
            struct.pack_into("<I", pri, 16, 0)
            self.assertEqual(zlib.crc32(pri) & 0xFFFFFFFF, saved_crc)
            # Stale 8 MiB tail cleared
            self.assertEqual(raw[vhdx_sz - sec : vhdx_sz], b"\x00" * sec)
            # Relocated Backup GPT at exact end of 16 MiB disk & CRC valid
            bak = bytearray(raw[target_sz - sec : target_sz - sec + 92])
            self.assertEqual(bak[0:8], b"EFI PART")
            self.assertEqual(struct.unpack_from("<Q", bak, 24)[0], new_last)
            self.assertEqual(struct.unpack_from("<Q", bak, 32)[0], 1)
            self.assertEqual(struct.unpack_from("<Q", bak, 72)[0], new_last - 4)
            bak_crc = struct.unpack_from("<I", bak, 16)[0]
            struct.pack_into("<I", bak, 16, 0)
            self.assertEqual(zlib.crc32(bak) & 0xFFFFFFFF, bak_crc)
            self.assertEqual(raw[(new_last - 4) * sec : new_last * sec], bytes(entries))

    def test_safety_guard_blocks_protected_partitions_and_host_disks(self):
        defaults = load_defaults()
        protected = defaults["safety"]["protected_partitions"]

        self.assertEqual(assert_partition_writable("boot_a", "boot_uefi", protected), "boot_a")
        self.assertEqual(assert_partition_writable("userdata", "userdata_windows", protected), "userdata")

        for forbidden in ("vendor_boot", "vendor_boot_a", "super", "nvram", "nvdata", "proinfo", "persist", "lk_a", "preloader"):
            with self.assertRaises(SanToolsError):
                assert_partition_writable(forbidden, "boot_uefi", protected)
            with self.assertRaises(SanToolsError):
                assert_partition_writable(forbidden, "userdata_windows", protected)

        # Host OS disk / NVMe disk must be rejected
        with self.assertRaises(SanToolsError):
            validate_virtual_disk_candidate({"number": 0, "is_system": True, "is_boot": True, "bus_type": "USB", "size_bytes": 128 * 1024 ** 3})
        with self.assertRaises(SanToolsError):
            validate_virtual_disk_candidate({"number": 1, "is_system": False, "is_boot": False, "bus_type": "NVMe", "size_bytes": 512 * 1024 ** 3})
        validate_virtual_disk_candidate({"number": 3, "is_system": False, "is_boot": False, "bus_type": "USB", "size_bytes": 228 * 1024 ** 3})

        # Non-ANDROID! boot image must be rejected
        with tempfile.TemporaryDirectory() as td:
            bad_boot = Path(td) / "not_boot.img"
            bad_boot.write_bytes(b"NOT_ANDROID!" + b"\x00" * 8192)
            with self.assertRaises(SanToolsError):
                validate_android_boot_image(bad_boot)

    def test_testmode_audit_and_both_transports_dry_run(self):
        if not (TOOLS_ROOT.parent / "SAN_UEFI" / "board.sancfg").is_file():
            self.skipTest("Sibling SAN_UEFI checkout not present")
        bundle = resolve_board_bundle()
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            fake_iso = tdir / "Win11_ARM64_Mock.iso"
            fake_iso.write_bytes(b"MOCK")

            # 1. Virtual Disk (UMS) dry-run (including C: + D: split!)
            vd_res = run_virtual_disk_deploy(
                bundle,
                windows_iso=fake_iso,
                disk_number=None,
                work_dir=tdir / "vd_work",
                data_gib=32,
                dry_run=True,
                assumed_disk_gib=228,
            )
            self.assertEqual(vd_res["status"], "DRY_RUN_READY")
            self.assertEqual(len(vd_res["plan"]["nested_gpt"]["partitions"]), 4)
            self.assertTrue(vd_res["plan"]["test_mode"]["enable_testsigning"])
            self.assertTrue(vd_res["plan"]["test_mode"]["disable_target_hvci"])
            self.assertFalse(vd_res["plan"]["test_mode"]["host_pc_modified"])

            # On Windows, real Authenticode audit against FINAL_DRIVER must discover the test cert & export public .cer!
            if os.name == "nt":
                self.assertEqual(vd_res["plan"]["signature_audit"]["unsigned_count"], 0)
                self.assertGreater(vd_res["plan"]["signature_audit"]["test_signed_count"], 20)
                self.assertGreaterEqual(len(vd_res["exported_certs"]), 1)
                self.assertTrue(Path(vd_res["exported_certs"][0]).is_file())

            # 2. Fastboot Sparse dry-run
            fb_res = run_fastboot_sparse_deploy(
                bundle,
                windows_iso=fake_iso,
                work_dir=tdir / "fb_work",
                vhdx_gib=16,
                dry_run=True,
            )
            self.assertEqual(fb_res["status"], "DRY_RUN_READY")
            self.assertTrue(fb_res["plan"]["test_mode"]["auto_extend_c_on_first_boot"])

            # 3. Compact Virtual Installer Flashdisk dry-run
            vi_res = run_installer_sparse_deploy(
                bundle,
                windows_iso=fake_iso,
                work_dir=tdir / "vi_work",
                dry_run=True,
            )
            self.assertEqual(vi_res["status"], "DRY_RUN_READY")
            self.assertEqual(vi_res["transport"], "installer_sparse")

    def test_streaming_virtual_installer_4kn_gpt_fat32_exfat_sparse(self):
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            simg = tdir / "installer.simg"
            rep = build_installer_sparse_image(
                output_simg=simg,
                esp_files=[
                    SourceFileSpec("EFI/Boot/bootaa64.efi", data=b"MZ" + b"\x11" * 4096),
                    SourceFileSpec("EFI/Microsoft/Boot/BCD", data=b"regf" + b"\x22" * 4096),
                    SourceFileSpec("sources/boot.wim", data=b"MSWIM" + b"\x33" * 65536),
                ],
                installer_files=[
                    SourceFileSpec("sources/install.wim", data=b"MSWIM" + b"\x44" * 131072),
                    SourceFileSpec("SAN_I/Drivers/Bus/MtkUfshciBus.inf", data=b"[Version]\r\n"),
                    SourceFileSpec("SAN_I/SetupComplete.cmd", data=b"@echo off\r\n"),
                ],
                sector_bytes=4096,
                esp_mib=300,
                extra_headroom_mib=16,
            )
            self.assertTrue(rep["gpt_verified"]["valid"])
            self.assertTrue(rep["sparse_verified"]["valid"])
            self.assertEqual(rep["gpt_verified"]["partitions"], ["SAN_ESP", "SAN_INSTALLER"])
            self.assertLess(rep["sparse_report"]["sparse_bytes"], 4 * 1024 * 1024)

            # Also verify Backup GPT expansion to full physical userdata size (e.g. 2 GiB target -> huge unallocated tail)
            simg_big = tdir / "installer_big.simg"
            target_2g = 2 * 1024 * 1024 * 1024
            rep_big = build_installer_sparse_image(
                output_simg=simg_big,
                esp_files=[
                    SourceFileSpec("EFI/Boot/bootaa64.efi", data=b"MZ" + b"\x11" * 4096),
                    SourceFileSpec("EFI/Microsoft/Boot/BCD", data=b"regf" + b"\x22" * 4096),
                ],
                installer_files=[
                    SourceFileSpec("sources/install.wim", data=b"MSWIM" + b"\x44" * 65536),
                ],
                sector_bytes=4096,
                esp_mib=300,
                extra_headroom_mib=16,
                target_disk_bytes=target_2g,
            )
            self.assertTrue(rep_big["gpt_verified"]["valid"])
            self.assertTrue(rep_big["sparse_verified"]["valid"])
            self.assertEqual(rep_big["sparse_report"]["logical_bytes"], target_2g)
            self.assertLess(rep_big["sparse_report"]["sparse_bytes"], 4 * 1024 * 1024)
            self.assertGreater(rep_big["sparse_verified"]["chunk_counts"]["dont_care"], 0)

    def test_powershell_scripts_parse_cleanly(self):
        if os.name != "nt":
            self.skipTest("PowerShell parser check runs on Windows")
        for ps1 in (
            TOOLS_ROOT / "scripts" / "Extract-DriverCerts.ps1",
            TOOLS_ROOT / "scripts" / "Invoke-SanWindowsDeploy.ps1",
            TOOLS_ROOT / "scripts" / "Invoke-SanBootWimPatch.ps1",
        ):
            cmd = [
                "powershell",
                "-NoProfile",
                "-Command",
                f"$err=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('{ps1}', [ref]$null, [ref]$err); "
                "if ($err.Count -gt 0) { $err | ForEach-Object { Write-Error $_.Message }; exit 1 }",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=f"Syntax error in {ps1}: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
