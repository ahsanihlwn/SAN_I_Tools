#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Test Mode & Driver Signature Auditor.

Community ARM64 Windows drivers (UFS, Mali GPU, Battery, Touch, Wi-Fi, BT,
Audio, Modem, Camera) are typically test-signed (self-signed kernel test cert)
rather than Microsoft WHQL-signed.

If Test Mode is misconfigured on a fresh deployment:
  - Boot-critical storage driver (UFS) fails in winload.efi -> 0x7B / 0xc0000428 BSOD.
  - PnP/WDDM drivers fail Code 39 / Code 52 if the test cert is missing from
    target Root + TrustedPublisher or if HVCI (Memory Integrity) stays enabled.

This module:
  1. Audits every .sys/.cat across the resolved FINAL_DRIVER tree.
  2. Auto-exports ONLY public X.509 .cer files (NEVER private .pfx keys!).
  3. Flags any completely UNSIGNED .sys files BEFORE deployment.
  4. Generates a target-only Test Mode plan (target ESP BCD, offline target
     SOFTWARE hive cert trust, offline target SYSTEM HVCI disable, and
     idempotent SetupComplete.cmd) — ZERO modification to the host PC!
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

from core.board_bridge import ResolvedBoardBundle, TOOLS_ROOT

EXTRACT_CERTS_PS1 = TOOLS_ROOT / "scripts" / "Extract-DriverCerts.ps1"


def audit_driver_signatures(
    bundle: ResolvedBoardBundle,
    export_cert_dir: Path | None = None,
) -> dict[str, Any]:
    """
    Audit Authenticode signatures across all .sys and .cat files in `bundle.drivers`.
    On Windows, invokes PowerShell `Extract-DriverCerts.ps1` (read-only) to inspect
    every file and optionally export unique public `.cer` files.
    """
    all_files: list[dict[str, str]] = []
    for drv in bundle.drivers:
        for f in drv.cat_files + drv.sys_files:
            all_files.append({"driver": drv.name, "stage": drv.stage, "path": str(f)})

    if not all_files:
        return {
            "platform": sys.platform,
            "audited_files": 0,
            "whql_trusted_count": 0,
            "test_signed_count": 0,
            "unsigned_count": 0,
            "unsigned_files": [],
            "certificates": [],
            "recommended_testsigning": False,
            "recommended_allow_unsigned": False,
            "warnings": ["No .sys or .cat binaries declared in this device tree."],
        }

    if os.name != "nt" or not EXTRACT_CERTS_PS1.is_file():
        return {
            "platform": sys.platform,
            "audited_files": len(all_files),
            "whql_trusted_count": 0,
            "test_signed_count": len(all_files),
            "unsigned_count": 0,
            "unsigned_files": [],
            "certificates": [],
            "recommended_testsigning": True,
            "recommended_allow_unsigned": False,
            "warnings": [
                "Authenticode signature inspection requires Windows PowerShell; "
                "assuming Test Mode (testsigning=on) is required for community drivers."
            ],
        }

    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tf:
        json.dump(all_files, tf)
        manifest_tmp = Path(tf.name)
    try:
        cmd = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(EXTRACT_CERTS_PS1),
            "-ManifestFile",
            str(manifest_tmp),
        ]
        if export_cert_dir is not None:
            export_cert_dir.mkdir(parents=True, exist_ok=True)
            cmd.extend(["-ExportCertDir", str(export_cert_dir)])

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    finally:
        manifest_tmp.unlink(missing_ok=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Extract-DriverCerts.ps1 failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
        )

    raw = proc.stdout.strip()
    # Guard against any stray lines before JSON object
    start_idx = raw.find("{")
    if start_idx < 0:
        raise RuntimeError(f"Unexpected output from Extract-DriverCerts.ps1: {raw[:200]}")
    data = json.loads(raw[start_idx:])

    unsigned_files = data.get("unsigned_files", [])
    test_signed_count = int(data.get("test_signed_count", 0))
    whql_count = int(data.get("whql_trusted_count", 0))
    certs = data.get("certificates", [])
    warnings: list[str] = []

    if unsigned_files:
        warnings.append(
            f"WARNING: {len(unsigned_files)} driver binary(s) are COMPLETELY UNSIGNED! "
            "On Windows 11 ARM64, boot-critical unsigned .sys drivers fail KMCS even with testsigning=on. "
            "Test-sign them first, or pass --allow-unsigned only for diagnostic bring-up."
        )
    if test_signed_count > 0:
        warnings.append(
            f"{test_signed_count} driver file(s) are self/test-signed ({len(certs)} unique public cert(s)). "
            "SAN_I_Tools will enable target BCD testsigning=on, inject public .cer into offline target "
            "Root + TrustedPublisher, and disable target HVCI automatically."
        )

    return {
        "platform": sys.platform,
        "audited_files": int(data.get("audited_files", len(all_files))),
        "whql_trusted_count": whql_count,
        "test_signed_count": test_signed_count,
        "unsigned_count": len(unsigned_files),
        "unsigned_files": unsigned_files,
        "certificates": certs,
        "recommended_testsigning": (test_signed_count > 0 or len(unsigned_files) > 0),
        "recommended_allow_unsigned": (len(unsigned_files) > 0),
        "warnings": warnings,
    }


def build_testmode_plan(
    bundle: ResolvedBoardBundle,
    sig_audit: dict[str, Any],
    *,
    force_testsigning: bool | None = None,
    allow_unsigned: bool | None = None,
    disable_hvci: bool | None = None,
    disable_recovery: bool | None = None,
    auto_extend_c: bool = False,
) -> dict[str, Any]:
    """Produce a complete, auditable Target-Only Test Mode configuration plan."""
    tm_cfg = bundle.defaults.get("test_mode", {})
    use_testsigning = (
        bool(tm_cfg.get("enable_testsigning", True)) or bool(sig_audit.get("recommended_testsigning", False))
        if force_testsigning is None
        else force_testsigning
    )
    use_nointegrity = (
        bool(tm_cfg.get("allow_unsigned", False))
        if allow_unsigned is None
        else allow_unsigned
    )
    use_disable_hvci = (
        bool(tm_cfg.get("disable_target_hvci", True))
        if disable_hvci is None
        else disable_hvci
    )
    use_disable_rec = (
        bool(tm_cfg.get("disable_recovery_boot", True))
        if disable_recovery is None
        else disable_recovery
    )

    bcd_ops = [
        ["/set", "{default}", "testsigning", "on" if use_testsigning else "off"],
        ["/set", "{bootmgr}", "testsigning", "on" if use_testsigning else "off"],
        ["/set", "{default}", "bootmenupolicy", "legacy"],
    ]
    if use_nointegrity:
        bcd_ops.append(["/set", "{default}", "nointegritychecks", "on"])
    if use_disable_rec:
        bcd_ops.append(["/set", "{default}", "recoveryenabled", "no"])

    return {
        "host_pc_modified": False,
        "uefi_secure_boot_requirement": "MUST be Disabled (SAN I UI v2 default = OFF) while Test Mode is active.",
        "enable_testsigning": use_testsigning,
        "allow_unsigned_nointegritychecks": use_nointegrity,
        "disable_target_hvci": use_disable_hvci,
        "disable_target_recovery_loop": use_disable_rec,
        "inject_offline_certs": bool(tm_cfg.get("inject_offline_certs", True)),
        "auto_extend_c_on_first_boot": auto_extend_c,
        "target_bcd_operations": bcd_ops,
        "certificates": sig_audit.get("certificates", []),
        "unsigned_count": sig_audit.get("unsigned_count", 0),
        "warnings": sig_audit.get("warnings", []),
    }
