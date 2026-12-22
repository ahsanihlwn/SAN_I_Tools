# MediaTek MT6789 `BL2_EXT` NoGZ (EL2 Boot Route)

Modul generik lintas perangkat **MediaTek MT6789** untuk menonaktifkan **GenieZone (`gz_a`)** melalui hook kecil pada member `bl2_ext` di dalam `lk.img`, **tanpa memodifikasi `preloader`, `tee_a` (ATF), `gz_a`, maupun executable OS**.

---

## 1. Kenapa NoGZ Dibutuhkan?

Pada alur boot standar MediaTek MT6789:
```text
Preloader ──► BL2_EXT (di lk_a) ──► ATF (di tee_a, EL3)
                                       │
                    [Stock: GZ_INFO=2] ├─► GenieZone (gz_a, EL2) ──► LK / UEFI (EL1)
                    [NoGZ : GZ_INFO=1] └─► (SKIP gz_a) ──► LK (0x50f00000) ──► UEFI (EL2) ──► OS (EL2/EL1)
```

Saat GenieZone aktif di EL2:
- UEFI & OS dipaksa turun ke **EL1**.
- Pada jalur PSCI `CPU_ON64`, argumen konteks non-nol `X0` yang dikirim oleh Windows ARM64 (`HalpStartupStub`) tiba di CPU sekunder sebagai `0x0`, menyebabkan core 1–7 timeout sehingga OS hanya berjalan dengan 1 core.
- Ketika `BL2_EXT` menandai `GZ_INFO = 1` langsung pada input boot-tag dan mengarahkan handoff `BL33` langsung ke entry `LK`, **ATF stock (`tee_a`) sendiri** yang secara resmi melewati GenieZone dan menjalankan UEFI di **EL2 (`SPSR 0x3c9`)** sehingga `PSCI CPU_ON64` preserves `X0` utuh dan semua 8 core menyala.

---

## 2. Kontrak `PL_BOOTTAG` ↔ `BL2_EXT` ↔ `ATF`

| `GZ_INFO` (`tag +0x08`) | Getter ATF `(~val) & 1` | Cold `BL33` SPSR | Jalur Kernel-Boot SMC ATF | Hasil Akhir |
|---|---|---|---|---|
| `2` (Stock) | `1` (`gz_is_booting=true`) | `0x3c9` (EL2h untuk GZ) | Dilewati (dipegang GZ) | GZ jalan di EL2; LK/UEFI turun ke EL1 |
| `1` (**NoGZ**) | `0` (`gz_is_booting=false`) | `0x3c5` (EL1h untuk LK) | Aktif → memilih **`0x3c9` (EL2h)** | GZ dilewati; UEFI & PSCI jalan di **EL2** |

---

## 3. Pseudo-C Lengkap (4 Hook + 148-Byte Code Cave)

Source code assembly AArch64 aslinya ada di [`MtkBl2NoGzHooks.S`](MtkBl2NoGzHooks.S). Berikut representasi pseudo-C yang 1:1 dengan 148 byte machine code hasil kompilasinya:

```c
/* Variabel global milik stock BL2_EXT (disuplai via linker --defsym Bl2GzFlag) */
extern volatile uint32_t Bl2GzFlag;

/* Layout PL_BOOTTAG MediaTek di memory boot-tag */
typedef struct {
    uint32_t size;    /* +0x00: ukuran tag dalam byte (TIDAK BOLEH diubah agar chain walk aman) */
    uint32_t id;      /* +0x04: tag ID (0x88610023 / 0x88610024 / 0x88610025) */
    uint32_t status;  /* +0x08: payload awal (untuk GZ_INFO: 1=disabled, 2=enabled) */
} PlBootTag;

/* Layout struktur handoff BL2_EXT -> ATF yang sudah di-map oleh BL2_EXT */
typedef struct {
    uint64_t reserved_00;
    uint64_t reserved_08;
    uint64_t bl33_entry;  /* +0x10: alamat entry BL33 (stock -> GZ; NoGZ -> LK 0x50F00000) */
    uint64_t tee_arg;     /* +0x18: argumen TEE (dipertahankan persis seperti stock) */
} AtfHandoff;

/* Hook 1: Handler PL_BOOTTAG GZ_INFO (0x88610023)
 * Stock BL2_EXT hanya membaca tag->status ke Bl2GzFlag tanpa memodifikasi buffer tag.
 * Kita paksa status = 1 pada input tag (agar ATF membacanya) DAN Bl2GzFlag.
 */
void MtkBl2NoGzInfo(PlBootTag *tag) {
    tag->status = 1;
    Bl2GzFlag   = 1;
}

/* Hook 2 & 3: Handler PL_BOOTTAG GZ_PLAT (0x88610025) dan GZ_PARA (0x88610024)
 * Jika Bl2GzFlag == 1, nolkan tag->id (+0x04) agar ATF melewati tag tanpa merusak
 * tag->size (+0x00) dan panjang rantai tag. Jika bukan 1, jalankan instruksi asli
 * yang tergeser lalu lompat kembali ke fungsi stock.
 */
void MtkBl2NoGzPlat_or_Para(PlBootTag *tag) {
    if (Bl2GzFlag == 1) {
        tag->id = 0;
        return;
    }
    execute_displaced_original_instruction();
    goto original_handler_next_insn;
}

/* Hook 4: Final handoff BL2_EXT -> ATF
 * Pertahankan store argumen TEE (+0x18), lalu saat Bl2GzFlag == 1 timpa bl33_entry
 * (+0x10) menjadi alamat entry LK (mis. 0x50F00000) agar ATF langsung melompat ke LK.
 */
void MtkBl2NoGzHandoff(void *r0, AtfHandoff *handoff, uint64_t tee_arg) {
    handoff->tee_arg = tee_arg;
    if (Bl2GzFlag == 1) {
        handoff->bl33_entry = MTK_LK_ENTRY_ADDR;
    }
    goto original_handoff_next_insn;
}
```

---

## 4. Cara Kompilasi & Patch Menggunakan `mtk_bl2_nogz_patcher.py`

### A. Compile Hook Payload Saja (Tanpa File OEM `lk.img`)
```bash
python mtk_bl2_nogz_patcher.py \
  --profile <path/to/bl2_nogz_profile.json> \
  --output-dir <path/to/out> \
  --compile-only
```

### B. Patch Salinan Backup `lk.img` Lokal
```bash
python mtk_bl2_nogz_patcher.py \
  --profile <path/to/bl2_nogz_profile.json> \
  --input <path/to/backup_lk_a_prefix.img> \
  --output-dir <path/to/out>
```
Patcher akan secara ketat menolak jika:
- Pointer batas `.rodata` di `bl2_ext` tidak cocok dengan profil.
- Area *code cave* sebelum `.rodata` tidak 100% berisi byte `0x00`.
- Salah satu dari 4 opcode asli pada `hook_sites` berbeda dari yang diharapkan.
- Ada 1 byte pun berubah di luar 4 branch + 148-byte code cave, atau di luar member `bl2_ext` (member `lk`, `aee`, `lk_main_dtb`, dan seluruh blok `cert1`/`cert2` dipastikan 100% tidak tersentuh).

---

## 5. Panduan Porting ke Perangkat MT6789 Lain

Untuk membuat `bl2_nogz_profile.json` bagi perangkat MediaTek MT6789 lain:
1. **Ekstrak member `bl2_ext`** dari `lk.img` dengan membaca header MKIMG (`0x58881688`, header 512 byte, 16-byte aligned) sampai menemukan member bernama `bl2_ext`. Catat `member_data_offset` dan `member_size_bytes`.
2. **Tentukan `base_va` dan batas `.rodata`**: Di awal `bl2_ext` terdapat tabel mapping fisik/virtual (umumnya `base_va = 0xffff000062f00000`) dan pointer batas `.rodata` (`base_va + rodata_offset`). Cari tail padding `0x00` tepat sebelum `rodata_offset` minimal 256 byte untuk `code_cave_offset`.
3. **Cari tabel callback `PL_BOOTTAG`** di `bl2_ext` dengan mencari 3 konstanta tag MediaTek:
   - `0x88610023` (`GZ_INFO`) → ambil alamat handler-nya dan variabel global `Bl2GzFlag` yang ditulis oleh handler tersebut.
   - `0x88610025` (`GZ_PLAT`) → catat offset handler dan instruksi 4-byte pertamanya (`displaced_insn`).
   - `0x88610024` (`GZ_PARA`) → catat offset handler dan instruksi 4-byte pertamanya (`displaced_insn`).
4. **Cari fungsi handoff `BL2_EXT → ATF`**: Cari fungsi yang memuat alamat entry LK (biasanya `0x50f00000`) dan menulis argumen TEE ke `[x1, #0x18]` tepat setelah memetakan struktur handoff. Catat offset store `[x1, #0x18]` sebagai site ke-4.
5. **Uji di Unicorn dulu sebelum flash**: Verifikasi eksekusi ke-4 hook + parsing ATF stock secara offline, siapkan backup penuh `lk_a` 4 MiB dan akses recovery BROM/Preloader sebelum menyentuh hardware.
