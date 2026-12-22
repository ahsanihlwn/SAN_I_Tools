#!/usr/bin/env python3
"""Generic MediaTek MT6789 BL2_EXT NoGZ Hook Compiler & Guarded Binary Patcher.

Compiles MtkBl2NoGzHooks.S into a standalone AArch64 code-cave payload and,
when given a board profile JSON and an input lk.img backup, injects the payload
plus 4 branch hooks into bl2_ext without changing image size, MKIMG member
layout, or certificate blocks.

Never modifies original input files and never flashes hardware.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_ASM = SCRIPT_DIR / "MtkBl2NoGzHooks.S"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_int(val: int | str) -> int:
    if isinstance(val, int):
        return val
    return int(str(val), 0)


def find_llvm_tools(llvm_bin: Path | None) -> tuple[str, str, str]:
    candidates: list[Path] = []
    if llvm_bin is not None:
        candidates.append(llvm_bin)

    for env_key in ("MTK_LLVM_BIN", "LLVM_BIN"):
        if os.environ.get(env_key):
            candidates.append(Path(os.environ[env_key]))

    if sys.platform == "win32":
        for pattern in (
            r"C:\Program Files (x86)\Microsoft Visual Studio\*\*\VC\Tools\Llvm\x64\bin",
            r"C:\Program Files\Microsoft Visual Studio\*\*\VC\Tools\Llvm\x64\bin",
            r"C:\Program Files\LLVM\bin",
        ):
            for hit in sorted(glob.glob(pattern), reverse=True):
                candidates.append(Path(hit))

    suffix = ".exe" if sys.platform == "win32" else ""
    for folder in candidates:
        c = folder / f"clang{suffix}"
        l = folder / f"ld.lld{suffix}"
        o = folder / f"llvm-objcopy{suffix}"
        if c.is_file() and l.is_file() and o.is_file():
            return str(c), str(l), str(o)

    c_path = shutil.which("clang")
    l_path = shutil.which("ld.lld")
    o_path = shutil.which("llvm-objcopy")
    if c_path and l_path and o_path:
        return c_path, l_path, o_path

    raise FileNotFoundError(
        "Unable to locate clang, ld.lld, and llvm-objcopy. "
        "Pass --llvm-bin <dir> or install LLVM."
    )


def parse_elf_symbols(elf_path: Path) -> tuple[int, dict[str, int]]:
    from elftools.elf.elffile import ELFFile

    with elf_path.open("rb") as handle:
        elf = ELFFile(handle)
        text = elf.get_section_by_name(".text")
        symtab = elf.get_section_by_name(".symtab")
        if text is None or symtab is None:
            raise RuntimeError("Compiled hook ELF missing .text or .symtab")
        symbols = {sym.name: int(sym["st_value"]) for sym in symtab.iter_symbols()}
        return int(text["sh_addr"]), symbols


def compile_hooks(
    asm_source: Path,
    profile: dict,
    out_dir: Path,
    llvm_bin: Path | None,
) -> tuple[bytes, dict[str, int], Path, Path]:
    clang, ld_lld, objcopy = find_llvm_tools(llvm_bin)
    base_va = parse_int(profile["bl2_ext"]["base_va"])
    cave_off = parse_int(profile["bl2_ext"]["code_cave_offset"])
    rodata_off = parse_int(profile["bl2_ext"]["rodata_offset"])
    lk_entry = parse_int(profile["bl2_ext"]["lk_entry_addr"])
    syms = profile["bl2_ext"]["link_symbols"]

    constants = {
        "Bl2GzFlag": base_va + parse_int(syms["bl2_gz_flag_offset"]),
        "OriginalPlatNext": base_va + parse_int(syms["original_plat_next_offset"]),
        "OriginalParaNext": base_va + parse_int(syms["original_para_next_offset"]),
        "OriginalHandoffNext": base_va + parse_int(syms["original_handoff_next_offset"]),
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    obj_path = out_dir / "hooks.o"
    elf_path = out_dir / "hooks.elf"
    bin_path = out_dir / "hooks.bin"
    log_path = out_dir / "build.log"

    defines = [f"-DMTK_LK_ENTRY_ADDR={hex(lk_entry)}"]
    overrides = profile["bl2_ext"].get("displaced_insn_overrides", {})
    for macro in (
        "MTK_DISPLACED_PLAT_INSN",
        "MTK_DISPLACED_PARA_INSN",
        "MTK_DISPLACED_HANDOFF_INSN",
    ):
        if macro in overrides:
            defines.append(f"-D{macro}={overrides[macro]}")

    commands = [
        [clang, "--target=aarch64-none-elf", *defines, "-c", str(asm_source), "-o", str(obj_path)],
        [
            ld_lld,
            "--no-relax",
            f"-Ttext={hex(base_va + cave_off)}",
            "-e",
            "MtkBl2NoGzInfo",
            *[f"--defsym={k}={hex(v)}" for k, v in constants.items()],
            "-o",
            str(elf_path),
            str(obj_path),
        ],
        [objcopy, "--only-section=.text", "-O", "binary", str(elf_path), str(bin_path)],
    ]

    with log_path.open("wb") as log:
        for cmd in commands:
            done = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, timeout=60)
            if done.returncode != 0:
                raise RuntimeError(f"Command failed ({done.returncode}): {' '.join(cmd)}; see {log_path}")

    code = bin_path.read_bytes()
    cave_cap = rodata_off - cave_off
    if not (0 < len(code) <= cave_cap and len(code) % 4 == 0):
        raise RuntimeError(f"Invalid compiled hook size {len(code)} (capacity {cave_cap})")

    text_addr, elf_symbols = parse_elf_symbols(elf_path)
    if text_addr != base_va + cave_off:
        raise RuntimeError(f"Linked .text VA {hex(text_addr)} != expected {hex(base_va + cave_off)}")

    return code, elf_symbols, elf_path, bin_path


def patch_image(
    profile: dict,
    input_path: Path,
    out_dir: Path,
    code: bytes,
    elf_symbols: dict[str, int],
    allow_any_input_sha: bool,
) -> dict:
    raw = input_path.read_bytes()
    in_sha = sha256_bytes(raw)
    pins = profile.get("image_pins", {})
    expected_len = parse_int(pins["prefix_size_bytes"]) if "prefix_size_bytes" in pins else None
    if expected_len is not None and len(raw) != expected_len:
        raise RuntimeError(f"Input length {len(raw)} != expected {expected_len}")

    accepted_shas = set(pins.get("accepted_input_sha256", []))
    if accepted_shas and not allow_any_input_sha and in_sha not in accepted_shas:
        raise RuntimeError(
            f"Input SHA-256 {in_sha} not in profile accepted_input_sha256 "
            "(pass --allow-any-input-sha only when intentionally porting)"
        )

    bl2 = profile["bl2_ext"]
    base_va = parse_int(bl2["base_va"])
    member_off = parse_int(bl2["member_data_offset"])
    member_size = parse_int(bl2["member_size_bytes"])
    cave_off = parse_int(bl2["code_cave_offset"])
    rodata_off = parse_int(bl2["rodata_offset"])
    rodata_ptr_off = parse_int(bl2["rodata_pointer_offset"])

    orig_bl2 = raw[member_off : member_off + member_size]
    if len(orig_bl2) != member_size:
        raise RuntimeError("Input image truncated before end of bl2_ext member")

    observed_rodata = struct.unpack_from("<Q", orig_bl2, rodata_ptr_off)[0]
    if observed_rodata != base_va + rodata_off:
        raise RuntimeError(
            f"bl2_ext rodata boundary pointer {hex(observed_rodata)} != expected {hex(base_va + rodata_off)}"
        )

    if orig_bl2[cave_off:rodata_off] != bytes(rodata_off - cave_off):
        raise RuntimeError("bl2_ext code cave region is not zero-filled; refusing to overwrite")

    candidate = bytearray(raw)
    changes = []
    allowed_offsets = {member_off + i for i in range(cave_off, cave_off + len(code))}

    for site in bl2["hook_sites"]:
        site_off = parse_int(site["member_offset"])
        sym_name = site["target_symbol"]
        expected_hex = site["expected_original_hex"].lower()
        actual_hex = orig_bl2[site_off : site_off + 4].hex()
        if actual_hex != expected_hex:
            raise RuntimeError(
                f"Opcode mismatch at bl2_ext+{hex(site_off)}: found {actual_hex}, expected {expected_hex}"
            )

        dst_va = elf_symbols[sym_name]
        if not (base_va + cave_off <= dst_va < base_va + cave_off + len(code)):
            raise RuntimeError(f"Symbol {sym_name} VA {hex(dst_va)} outside code cave")

        delta = dst_va - (base_va + site_off)
        if delta % 4 != 0 or not (-(1 << 27) <= delta < (1 << 27)):
            raise RuntimeError(f"Branch delta {hex(delta)} out of AArch64 B range")

        branch_insn = struct.pack("<I", 0x14000000 | ((delta >> 2) & 0x03FFFFFF))
        candidate[member_off + site_off : member_off + site_off + 4] = branch_insn
        allowed_offsets.update(range(member_off + site_off, member_off + site_off + 4))
        changes.append(
            {
                "name": site["name"],
                "member_offset": hex(site_off),
                "bytes": 4,
                "original_hex": expected_hex,
                "replacement_hex": branch_insn.hex(),
                "target_symbol": sym_name,
                "target_va": hex(dst_va),
            }
        )

    candidate[member_off + cave_off : member_off + cave_off + len(code)] = code

    diffs = [i for i, (a, b) in enumerate(zip(raw, candidate)) if a != b]
    if not set(diffs) <= allowed_offsets:
        raise RuntimeError("Unexpected byte mutation outside allowed hook sites and code cave")
    if candidate[:member_off] != raw[:member_off] or candidate[member_off + member_size :] != raw[member_off + member_size :]:
        raise RuntimeError("Bytes outside bl2_ext member changed")

    out_bytes = bytes(candidate)
    out_sha = sha256_bytes(out_bytes)
    out_img = out_dir / "lk-nogz-patched.img"
    out_img.write_bytes(out_bytes)

    expected_map = pins.get("expected_output_sha256_by_input", {})
    expected_out_sha = expected_map.get(in_sha)
    if expected_out_sha and out_sha != expected_out_sha:
        raise RuntimeError(f"Output SHA-256 {out_sha} != expected {expected_out_sha}")

    return {
        "input_sha256": in_sha,
        "output_image": str(out_img),
        "output_sha256": out_sha,
        "output_bytes": len(out_bytes),
        "expected_output_sha256_matched": bool(expected_out_sha and out_sha == expected_out_sha),
        "changed_bytes": len(diffs),
        "changes": changes,
        "container_layout_unchanged": True,
        "certificates_unchanged": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path, help="Board BL2_EXT NoGZ profile JSON")
    parser.add_argument("--output-dir", required=True, type=Path, help="Output build directory")
    parser.add_argument("--input", type=Path, help="Input lk.img prefix backup to patch (never overwritten)")
    parser.add_argument("--asm", type=Path, default=DEFAULT_ASM, help="Path to MtkBl2NoGzHooks.S")
    parser.add_argument("--llvm-bin", type=Path, help="Optional directory containing clang/ld.lld/llvm-objcopy")
    parser.add_argument("--compile-only", action="store_true", help="Compile hooks.bin/hooks.elf only without patching an image")
    parser.add_argument("--allow-any-input-sha", action="store_true", help="Skip input SHA-256 whitelist check (still checks opcodes/cave)")
    args = parser.parse_args()

    profile = json.loads(args.profile.read_text(encoding="utf-8"))
    code, elf_symbols, elf_path, bin_path = compile_hooks(args.asm, profile, args.output_dir, args.llvm_bin)

    manifest: dict = {
        "profile_name": profile.get("profile_name", "mt6789-bl2-nogz"),
        "soc": profile.get("soc", "MT6789"),
        "asm_source_sha256": sha256_bytes(args.asm.read_bytes()),
        "hook_bytes": len(code),
        "hook_sha256": sha256_bytes(code),
        "hook_link_va": hex(
            parse_int(profile["bl2_ext"]["base_va"]) + parse_int(profile["bl2_ext"]["code_cave_offset"])
        ),
        "symbols": {
            site["target_symbol"]: hex(elf_symbols[site["target_symbol"]])
            for site in profile["bl2_ext"]["hook_sites"]
        },
        "hook_bin": str(bin_path.name),
        "hook_elf": str(elf_path.name),
        "compile_only": bool(args.compile_only or args.input is None),
    }

    if not args.compile_only and args.input is not None:
        manifest["patch_result"] = patch_image(
            profile,
            args.input,
            args.output_dir,
            code,
            elf_symbols,
            args.allow_any_input_sha,
        )

    manifest_path = args.output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
