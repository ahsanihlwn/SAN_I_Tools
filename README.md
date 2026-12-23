# SAN_I_Tools — Common ARM64 Windows 11 Deployment Suite

**`SAN_I_Tools`** is the official PC deployment toolkit for the **RennsProject SAN I** ARM64 UEFI ecosystem (MediaTek ARM64). It prepares an unformatted Android `userdata` partition with a **Bounded Nested GPT (`ESP` + `MSR` + `NTFS`)**, applies **Windows 11 ARM64**, injects your ARM64 drivers, and configures **Target-Only Test Mode** — without WinPE, without Hyper-V, and without touching your Android Outer GPT or factory NV partitions.

- **Full Step-by-Step Documentation:** [https://ahsanihlwn.github.io/SAN_UEFI_Utility/](https://ahsanihlwn.github.io/SAN_UEFI_Utility/)
- **Common MediaTek MT6789 ACPI Source:** [https://github.com/ahsanihlwn/MT6789_ACPI](https://github.com/ahsanihlwn/MT6789_ACPI)

---

## Key Capabilities

- **Bounded Nested GPT Builder (`4096 B` UFS `4Kn` & `512 B` eMMC):** Creates `SAN_ESP` (512 MiB FAT32) + `MSR` (16 MiB) + `SAN_Windows` (`C:` NTFS) + optional `SAN_Data` (`D:` NTFS) strictly inside `userdata` with verified CRC32 headers.
- **Pure-Python Fixed VHDX Generator (`4Kn` / `512 B`):** Builds `[MS-VHDX]`-compliant fixed virtual disks with exact `4096`-byte logical sectors for UFS **without requiring Hyper-V `New-VHD`**.
- **Android Sparse Image (`.simg`) Encoder & Verifier:** Streams raw or Fixed VHDX payloads directly into `0xED26FF3A` sparse images, skipping empty blocks for fast `fastboot flash userdata`.
- **Three High-Speed USB Deployment Paths:**
  1. **Virtual Bootable Installer (`deploy-installer`, Recommended — ~5 GiB `.simg`)** — Streams an **unmodified official Microsoft Windows 11 ARM64 `install.wim`** directly from a single ISO into a compact 4Kn/512B Nested GPT (`SAN_ESP` FAT32 + `SAN_INSTALL` exFAT) and flashes via Fastboot. On boot, WinPE runs an automated 8-stage setup (`diskpart` -> `dism /Apply-Image` -> `dism /Add-Driver` -> runtime firmware -> Target-Only Test Mode + `SetupComplete.cmd` -> `bcdboot` + `testsigning on` -> reboot into OOBE).
  2. **Virtual Disk / UMS (`deploy-virtual-disk`)** — Exposes only `userdata` via Recovery ConfigFS (`scripts/Setup-RecoveryUms.sh`) or UEFI UMS (~30–40 MB/s on USB 2.0 HS).
  3. **Offline Pre-Installed Fastboot Sparse (`deploy-fastboot`)** — Builds an offline 28 GiB Dynamic VHDX, converts it to `.simg`, flashes via MediaTek LK Fastboot, and auto-extends `C:` to fill `userdata` on first boot.
- **Target-Only Test Mode Engine (`ZERO` Host PC Modification):**
  - Audits `.sys` / `.cat` Authenticode signatures and exports **only public `.cer`** certificates (never touches `.pfx` private keys).
  - Sets `testsigning on` strictly on target `S:\EFI\Microsoft\Boot\BCD`.
  - Injects public `.cer` into target offline `SOFTWARE` hive (`ROOT` + `TrustedPublisher`) via Win32 `CertOpenStore(CERT_STORE_PROV_REG)`.
  - Disables HVCI (`Enabled = 0`) in target offline `SYSTEM` hive so Windows 11 24H2 loads test-signed drivers cleanly.
- **Hard Partition & Host-Disk Safety Guard:** Strictly blocks writes to `preloader`, `lk*`, `vendor_boot*`, `super`, `nvram`, `nvdata`, `proinfo`, `persist`, `vbmeta*`, and all host PC system/NVMe/SATA disks.

---

## Quick Start (Linear Workflow)

### 1. Check Active Board Context & Driver Signatures
```powershell
# Inspect resolved SAN_UEFI board config, sector size & driver manifest
.\san-tools.cmd --san-uefi ..\SAN_UEFI --drivers-dir C:\path\to\arm64-drivers info

# Audit .sys / .cat signatures and preview the Target-Only Test Mode plan
.\san-tools.cmd --san-uefi ..\SAN_UEFI --drivers-dir C:\path\to\arm64-drivers audit-drivers

# Preview Nested GPT geometry (4096 B UFS or 512 B eMMC)
.\san-tools.cmd --san-uefi ..\SAN_UEFI plan-gpt --disk-gib 128
```

### 2. Deploy Path 1 (Recommended) — Automated Single-ISO Virtual Installer (`deploy-installer`)
```powershell
# (A) Dry-run first (validates drivers, certs, and sparse layout):
.\san-tools.cmd --san-uefi ..\SAN_UEFI --drivers-dir C:\path\to\arm64-drivers deploy-installer --iso D:\ISO\Win11_ARM64.iso --work-dir E:\SAN_I_Work --dry-run

# (B) Build ~5 GiB .simg (streams unmodified official install.wim) & flash via Fastboot (Admin PowerShell):
.\san-tools.cmd --san-uefi ..\SAN_UEFI --drivers-dir C:\path\to\arm64-drivers deploy-installer --iso D:\ISO\Win11_ARM64.iso --work-dir E:\SAN_I_Work --index 1 --flash
```

### 3. Deploy Path 2 — High-Speed Virtual Disk (UMS)
```powershell
# (A) In Recovery with ADB root, expose ONLY userdata over USB Mass Storage:
adb push scripts\Setup-RecoveryUms.sh /tmp/
adb shell sh /tmp/Setup-RecoveryUms.sh start

# (B) List safe non-system USB disks on Windows:
.\san-tools.cmd list-disks

# (C) Dry-run first (verifies GPT plan & exports public .cer without writing disk):
.\san-tools.cmd --san-uefi ..\SAN_UEFI --drivers-dir C:\path\to\arm64-drivers deploy-virtual-disk --iso D:\ISO\Win11_ARM64.iso --dry-run

# (D) Full deploy (Admin PowerShell) — add `--data-gib 64` to split C: + D: NTFS:
.\san-tools.cmd --san-uefi ..\SAN_UEFI --drivers-dir C:\path\to\arm64-drivers deploy-virtual-disk --iso D:\ISO\Win11_ARM64.iso --disk 3
```

### 4. Deploy Path 3 — Offline Pre-Installed Fastboot Sparse (`.simg`)
```powershell
# (A) Dry-run first:
.\san-tools.cmd --san-uefi ..\SAN_UEFI --drivers-dir C:\path\to\arm64-drivers deploy-fastboot --iso D:\ISO\Win11_ARM64.iso --dry-run

# (B) Build offline 4Kn/512B image, convert to .simg, and flash userdata + boot_a (Admin PowerShell):
.\san-tools.cmd --san-uefi ..\SAN_UEFI --drivers-dir C:\path\to\arm64-drivers deploy-fastboot --iso D:\ISO\Win11_ARM64.iso --flash --flash-boot
```

### 5. Standalone Utility Commands
```powershell
# Convert any raw image or Fixed VHDX payload -> Android Sparse .simg
.\san-tools.cmd raw-to-sparse win11_4kn.vhdx win11_userdata.simg --block-size 4096

# Verify integrity of a .simg archive before flashing
.\san-tools.cmd verify-sparse win11_userdata.simg

# Guarded UEFI boot image flash (ONLY boot_a / boot_b allowed; verifies ANDROID! magic)
.\san-tools.cmd --san-uefi ..\SAN_UEFI flash-uefi --image ..\SAN_UEFI\out\board\051\boot-SAN-I-board.img --slot boot_a --reboot
```

---

## Running Offline Tests

```powershell
python -m unittest discover -s tests -v
```

---

## License

Licensed under **BSD-2-Clause-Patent**. See [LICENSE](LICENSE) for details.
