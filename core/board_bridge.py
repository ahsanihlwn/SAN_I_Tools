#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Common Board & Driver Context Resolver.

Reads any SAN_UEFI/board.sancfg + Device Tree and resolves:
  - Active board identity (device_id, device_name, codename, soc, maintainer)
  - Canonical SAN I BIOS Vendor ("RennsProject SAN I")
  - Storage geometry defaults (4096 B for UFS vs 512 B for eMMC)
  - Verified Windows ARM64 driver list declared in winpe_drivers.sancfg (boot_critical + full_os)
  - Expected SAN I UEFI boot.img path

100% common: zero hardcoded board/model names in SAN_I_Tools core!
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import sys
import tomllib
from typing import Any

TOOLS_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CFG_PATH = TOOLS_ROOT / "config" / "deploy_defaults.toml"
CANONICAL_BIOS_VENDOR = "RennsProject SAN I"


class SanToolsError(RuntimeError):
    """Raised when SAN_I_Tools encounters an invalid config, missing driver, or safety block."""


@dataclass
class ResolvedDriver:
    name: str
    stage: str  # "boot_critical" | "full_os"
    source_dir: Path
    inf_path: Path
    exclude_dirs: list[str] = field(default_factory=list)
    description: str = ""
    sys_files: list[Path] = field(default_factory=list)
    cat_files: list[Path] = field(default_factory=list)


@dataclass
class ResolvedFirmwareFile:
    name: str
    source_path: Path
    target_rel: str
    startup_task: str = ""
    description: str = ""


@dataclass
class ResolvedBoardBundle:
    san_uefi_dir: Path
    final_driver_root: Path
    workspace_root: Path
    board_cfg_path: Path
    device_id: str
    device_name: str
    codename: str
    manufacturer: str
    soc: str
    maintainer: str
    bios_vendor: str
    firmware_ver: str
    revision: str
    sector_bytes: int
    boot_image_name: str
    boot_image_candidate: Path | None
    boot_header_version: int
    drivers: list[ResolvedDriver]
    defaults: dict[str, Any]
    usb_agent_meta: dict[str, Any]
    firmware_files: list[ResolvedFirmwareFile] = field(default_factory=list)


def load_defaults(path: Path | None = None) -> dict[str, Any]:
    p = path or DEFAULT_CFG_PATH
    if not p.is_file():
        raise SanToolsError(f"Missing SAN_I_Tools defaults file: {p}")
    return tomllib.loads(p.read_text(encoding="utf-8"))


def _resolve_repo_dir(explicit: Path | None, rel_default: str, label: str) -> Path:
    if explicit is not None:
        p = explicit.resolve()
        if not p.is_dir():
            raise SanToolsError(f"{label} directory not found: {p}")
        return p
    cand = (TOOLS_ROOT / rel_default).resolve()
    if cand.is_dir():
        return cand
    raise SanToolsError(
        f"Cannot auto-locate {label} at '{cand}'. Pass --{label.lower().replace('_', '-')} explicitly."
    )


def _infer_sector_bytes(cfg_merged: dict[str, Any], default_sector: int) -> int:
    storage = cfg_merged.get("storage", {})
    if isinstance(storage, dict) and "sector_bytes" in storage:
        sb = int(storage["sector_bytes"])
        if sb not in (512, 4096):
            raise SanToolsError(f"Unsupported storage.sector_bytes={sb} (must be 512 or 4096)")
        return sb
    # Heuristic fallback from boot_image.page_size / device hints; default 4096 for modern UFS
    return default_sector if default_sector in (512, 4096) else 4096


def resolve_board_bundle(
    san_uefi_dir: Path | None = None,
    final_driver_dir: Path | None = None,
    board_cfg_path: Path | None = None,
    device_override: str | None = None,
    sector_bytes_override: int | None = None,
    defaults_path: Path | None = None,
) -> ResolvedBoardBundle:
    defaults = load_defaults(defaults_path)
    p_cfg = defaults.get("paths", {})
    san_dir = _resolve_repo_dir(san_uefi_dir, str(p_cfg.get("san_uefi_dir", "../SAN_UEFI")), "SAN_UEFI")
    if final_driver_dir is not None:
        drv_root = _resolve_repo_dir(final_driver_dir, "", "drivers-dir")
    else:
        cand_drv = (TOOLS_ROOT / str(p_cfg.get("final_driver_dir", "../FINAL_DRIVER"))).resolve()
        drv_root = cand_drv if cand_drv.is_dir() else san_dir.parent

    san_tools_dir = san_dir / "tools"
    if not (san_tools_dir / "san_cfg.py").is_file():
        raise SanToolsError(f"Invalid SAN_UEFI repo (missing tools/san_cfg.py): {san_dir}")
    if str(san_tools_dir) not in sys.path:
        sys.path.insert(0, str(san_tools_dir))

    from san_cfg import CANONICAL_BIOS_VENDOR as CORE_VENDOR, format_firmware_version, load_board_config, resolve_workspace_root

    cfg = load_board_config(
        san_dir,
        board_cfg_path=board_cfg_path,
        device_id_override=device_override,
    )
    ws_root = resolve_workspace_root(san_dir)
    b = cfg.merged["board"]
    bi = cfg.merged["boot_image"]
    rev = str(cfg.merged.get("build", {}).get("revision", "051"))

    # Resolve driver root robustly whether SAN_I_Tools is cloned inside or outside workspace
    final_rel = str(
        cfg.winpe_meta.get("driver_root_rel")
        or cfg.winpe_meta.get("final_driver_rel", "")
    ).strip()
    rel_parts = Path(final_rel).parts if final_rel else ()
    if final_driver_dir is not None:
        # User passed --drivers-dir explicitly: accept either the board root itself
        # (e.g. FINAL_DRIVER/P13001L) or the parent root (e.g. FINAL_DRIVER).
        first_src = cfg.winpe_drivers[0].source if cfg.winpe_drivers else ""
        if first_src and (drv_root / first_src).is_dir():
            board_drv_root = drv_root
        elif rel_parts and rel_parts[0].lower() == "final_driver" and drv_root.joinpath(*rel_parts[1:]).is_dir():
            board_drv_root = drv_root.joinpath(*rel_parts[1:])
        else:
            board_drv_root = drv_root
    elif final_rel:
        candidates = [
            (ws_root / final_rel).resolve(),
            (san_dir.parent / final_rel).resolve(),
        ]
        if rel_parts and rel_parts[0].lower() == "final_driver":
            candidates.append((TOOLS_ROOT / str(p_cfg.get("final_driver_dir", "../FINAL_DRIVER"))).resolve().joinpath(*rel_parts[1:]))
            candidates.append(drv_root.joinpath(*rel_parts[1:]))
        board_drv_root = next((c for c in candidates if c.is_dir()), candidates[0])
    else:
        board_drv_root = drv_root

    resolved_drivers: list[ResolvedDriver] = []
    for entry in cfg.winpe_drivers:
        src_dir = (board_drv_root / entry.source).resolve()
        if not src_dir.is_dir():
            raise SanToolsError(
                f"[{cfg.device_id}] Driver '{entry.name}' folder missing: {src_dir} "
                f"(pass --drivers-dir or check driver_root_rel in winpe_drivers.sancfg)"
            )
        inf_p = src_dir / entry.inf
        if not inf_p.is_file():
            raise SanToolsError(f"[{cfg.device_id}] Driver '{entry.name}' INF missing: {inf_p}")
        excl = {e.lower() for e in entry.exclude_dirs}
        sys_list: list[Path] = []
        cat_list: list[Path] = []
        for f in sorted(src_dir.rglob("*")):
            if not f.is_file():
                continue
            rel = f.relative_to(src_dir)
            if any(part.lower() in excl for part in rel.parts[:-1]):
                continue
            suf = f.suffix.lower()
            if suf == ".sys":
                sys_list.append(f)
            elif suf == ".cat":
                cat_list.append(f)
        resolved_drivers.append(
            ResolvedDriver(
                name=entry.name,
                stage=entry.stage,
                source_dir=src_dir,
                inf_path=inf_p,
                exclude_dirs=list(entry.exclude_dirs),
                description=entry.description,
                sys_files=sys_list,
                cat_files=cat_list,
            )
        )

    resolved_fw_files: list[ResolvedFirmwareFile] = []
    for fw in cfg.winpe_meta.get("firmware_files", []):
        fw_name = str(fw.get("name", "firmware"))
        fw_src_str = str(fw.get("source", "")).strip()
        fw_target = str(fw.get("target_rel", "")).strip().replace("\\", "/").lstrip("/")
        fw_opt = bool(fw.get("optional", False))
        fw_task = str(fw.get("startup_task", "")).strip()
        if not fw_src_str or not fw_target:
            continue
        if fw_src_str.startswith("@WORKSPACE/"):
            fw_path = (ws_root / fw_src_str[len("@WORKSPACE/"):]).resolve()
        elif fw_src_str.startswith("@FINAL_DRIVER/"):
            fw_path = (board_drv_root / fw_src_str[len("@FINAL_DRIVER/"):]).resolve()
        else:
            fw_path = (board_drv_root / fw_src_str).resolve()
        if not fw_path.is_file():
            if fw_opt:
                continue
            raise SanToolsError(
                f"[{cfg.device_id}] Required runtime firmware file '{fw_name}' not found: {fw_path}"
            )
        resolved_fw_files.append(
            ResolvedFirmwareFile(
                name=fw_name,
                source_path=fw_path,
                target_rel=fw_target,
                startup_task=fw_task,
                description=str(fw.get("description", "")),
            )
        )

    boot_img_name = str(bi.get("output_name", f"boot-SAN-I-{b['codename']}.img"))
    cand_boot = san_dir / "out" / str(b["codename"]) / rev / boot_img_name
    if cand_boot.is_file():
        boot_candidate = cand_boot
    else:
        board_out = san_dir / "out" / str(b["codename"])
        found = sorted(
            (p for p in board_out.glob(f"*/{boot_img_name}") if p.is_file()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        ) if board_out.is_dir() else []
        boot_candidate = found[0] if found else None

    default_sector = int(defaults.get("partitioning", {}).get("default_sector_bytes", 4096))
    sector_bytes = sector_bytes_override if sector_bytes_override is not None else _infer_sector_bytes(cfg.merged, default_sector)
    if sector_bytes not in (512, 4096):
        raise SanToolsError(f"sector_bytes must be 512 or 4096, got {sector_bytes}")

    return ResolvedBoardBundle(
        san_uefi_dir=san_dir,
        final_driver_root=drv_root,
        workspace_root=ws_root,
        board_cfg_path=cfg.board_cfg_path,
        device_id=cfg.device_id,
        device_name=str(b["device_name"]),
        codename=str(b["codename"]),
        manufacturer=str(b["manufacturer"]),
        soc=cfg.soc_id.upper(),
        maintainer=str(b["maintainer"]),
        bios_vendor=CORE_VENDOR,
        firmware_ver=format_firmware_version(cfg.soc_id),
        revision=rev,
        sector_bytes=sector_bytes,
        boot_image_name=boot_img_name,
        boot_image_candidate=boot_candidate,
        boot_header_version=int(bi["header_version"]),
        drivers=resolved_drivers,
        defaults=defaults,
        usb_agent_meta=dict(cfg.merged.get("usb_agent", {})),
        firmware_files=resolved_fw_files,
    )
