#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Reproducible Deployment Plan Builder.
Generates a complete JSON plan before any disk or USB write occurs.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from core.board_bridge import ResolvedBoardBundle
from core.gpt_builder import plan_nested_windows_gpt
from core.testmode_policy import audit_driver_signatures, build_testmode_plan


def build_deploy_plan(
    bundle: ResolvedBoardBundle,
    *,
    transport: str,  # "virtual_disk" | "fastboot_sparse"
    disk_bytes: int,
    windows_iso: Path | None,
    image_index: int = 1,
    esp_mib: int | None = None,
    msr_mib: int | None = None,
    data_gib: int | None = None,
    force_testsigning: bool | None = None,
    allow_unsigned: bool | None = None,
    disable_hvci: bool | None = None,
    auto_extend_c: bool = False,
    export_cert_dir: Path | None = None,
) -> dict[str, Any]:
    part_cfg = bundle.defaults.get("partitioning", {})
    esp = int(part_cfg.get("esp_mib", 512)) if esp_mib is None else esp_mib
    msr = int(part_cfg.get("msr_mib", 16)) if msr_mib is None else msr_mib
    data = int(part_cfg.get("data_partition_gib", 0)) if data_gib is None else data_gib
    align = int(part_cfg.get("alignment_bytes", 1048576))

    gpt_plan = plan_nested_windows_gpt(
        disk_bytes=disk_bytes,
        sector_bytes=bundle.sector_bytes,
        esp_mib=esp,
        msr_mib=msr,
        data_gib=data,
        alignment_bytes=align,
    )
    sig_audit = audit_driver_signatures(bundle, export_cert_dir=export_cert_dir)
    tm_plan = build_testmode_plan(
        bundle,
        sig_audit,
        force_testsigning=force_testsigning,
        allow_unsigned=allow_unsigned,
        disable_hvci=disable_hvci,
        auto_extend_c=auto_extend_c,
    )

    return {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "transport": transport,
        "board": {
            "device_id": bundle.device_id,
            "device_name": bundle.device_name,
            "codename": bundle.codename,
            "soc": bundle.soc,
            "maintainer": bundle.maintainer,
            "bios_vendor": bundle.bios_vendor,
            "firmware_ver": bundle.firmware_ver,
            "sector_bytes": bundle.sector_bytes,
            "boot_image_candidate": str(bundle.boot_image_candidate) if bundle.boot_image_candidate else None,
        },
        "windows_media": {
            "iso_path": str(windows_iso.resolve()) if windows_iso else None,
            "iso_exists": bool(windows_iso and windows_iso.is_file()),
            "image_index": image_index,
            "source_iso_modified": False,
        },
        "nested_gpt": gpt_plan.to_dict(),
        "test_mode": tm_plan,
        "signature_audit": sig_audit,
        "drivers": [
            {
                "name": d.name,
                "stage": d.stage,
                "source_dir": str(d.source_dir),
                "inf": d.inf_path.name,
                "exclude_dirs": d.exclude_dirs,
                "sys_count": len(d.sys_files),
                "cat_count": len(d.cat_files),
            }
            for d in bundle.drivers
        ],
        "firmware_files": [
            {
                "name": fw.name,
                "source_path": str(fw.source_path),
                "target_rel": fw.target_rel,
                "startup_task": fw.startup_task,
                "description": fw.description,
            }
            for fw in bundle.firmware_files
        ],
    }


def save_deploy_plan(plan: dict[str, Any], out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    return out_path
