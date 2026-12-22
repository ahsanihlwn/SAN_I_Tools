/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * MediaTek MT6789 BL2_EXT NoGZ (Disable GenieZone / EL2 Boot Route) Hooks
 *
 * Generic AArch64 code-cave payload injected into the zero-filled RX tail of
 * the bl2_ext member inside lk.img. Does NOT modify preloader, ATF (tee_a),
 * GenieZone (gz_a), or OS executables.
 *
 * Required linker symbols (--defsym):
 *   Bl2GzFlag            - Virtual address of BL2_EXT global GZ status flag
 *   OriginalPlatNext     - Return VA right after displaced GZ_PLAT instruction
 *   OriginalParaNext     - Return VA right after displaced GZ_PARA instruction
 *   OriginalHandoffNext  - Return VA right after displaced handoff instruction
 *
 * Optional board overrides (-D via clang preprocessor):
 *   MTK_LK_ENTRY_ADDR            (default: 0x50f00000)
 *   MTK_DISPLACED_PLAT_INSN      (default: ldr x8, [x0, #0x10])
 *   MTK_DISPLACED_PARA_INSN      (default: ldp x8, x12, [x0, #8])
 *   MTK_DISPLACED_HANDOFF_INSN   (default: str x22, [x1, #0x18])
 */

#ifndef MTK_LK_ENTRY_ADDR
#define MTK_LK_ENTRY_ADDR 0x50f00000
#endif

#ifndef MTK_DISPLACED_PLAT_INSN
#define MTK_DISPLACED_PLAT_INSN ldr x8, [x0, #0x10]
#endif

#ifndef MTK_DISPLACED_PARA_INSN
#define MTK_DISPLACED_PARA_INSN ldp x8, x12, [x0, #8]
#endif

#ifndef MTK_DISPLACED_HANDOFF_INSN
#define MTK_DISPLACED_HANDOFF_INSN str x22, [x1, #0x18]
#endif

.text
.balign 4
.global MtkBl2NoGzInfo, MtkBl2NoGzPlat, MtkBl2NoGzPara, MtkBl2NoGzHandoff

/*
 * Hook 1: PL_BOOTTAG GZ_INFO (0x88610023) handler
 * Writes status = 1 (GZ disabled) directly into the input boot-tag so ATF
 * observes gz_is_booting = (~1) & 1 == 0, and mirrors 1 to Bl2GzFlag.
 */
MtkBl2NoGzInfo:
  mov w8, #1
  str w8, [x0, #8]
  adrp x9, Bl2GzFlag
  str w8, [x9, #:lo12:Bl2GzFlag]
  ret

/* Preserve caller scratch registers and NZCV while checking Bl2GzFlag == 1. */
.macro MtkReadGzDisabledFlag
  stp x16, x17, [sp, #-16]!
  adrp x16, Bl2GzFlag
  ldr w16, [x16, #:lo12:Bl2GzFlag]
  eor w16, w16, #1
.endm

.macro MtkRestoreScratch
  ldp x16, x17, [sp], #16
.endm

/*
 * Hook 2: PL_BOOTTAG GZ_PLAT (0x88610025) handler
 * When Bl2GzFlag == 1, clears tag->id ([x0, #4] = 0) so ATF skips this tag
 * without disturbing tag size ([x0, #0]) or chain walking. Otherwise executes
 * the displaced original instruction and resumes the stock handler.
 */
MtkBl2NoGzPlat:
  MtkReadGzDisabledFlag
  cbnz w16, .Lplat_original
  str wzr, [x0, #4]
  MtkRestoreScratch
  ret
.Lplat_original:
  MtkRestoreScratch
  MTK_DISPLACED_PLAT_INSN
  b OriginalPlatNext

/*
 * Hook 3: PL_BOOTTAG GZ_PARA (0x88610024) handler
 * Same conditional tag-ID clear as GZ_PLAT.
 */
MtkBl2NoGzPara:
  MtkReadGzDisabledFlag
  cbnz w16, .Lpara_original
  str wzr, [x0, #4]
  MtkRestoreScratch
  ret
.Lpara_original:
  MtkRestoreScratch
  MTK_DISPLACED_PARA_INSN
  b OriginalParaNext

/*
 * Hook 4: Final BL2_EXT -> ATF handoff structure patch
 * Retains the displaced TEE-argument store, then overwrites handoff->bl33_entry
 * ([x1, #0x10]) with the LK entry address when Bl2GzFlag == 1 so ATF boots LK
 * directly instead of GenieZone.
 */
MtkBl2NoGzHandoff:
  MTK_DISPLACED_HANDOFF_INSN
  MtkReadGzDisabledFlag
  cbnz w16, .Lhandoff_original
  mov w16, #MTK_LK_ENTRY_ADDR
  str x16, [x1, #0x10]
.Lhandoff_original:
  MtkRestoreScratch
  b OriginalHandoffNext

.section .note.GNU-stack, "", %progbits
