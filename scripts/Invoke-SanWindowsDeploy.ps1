# SPDX-License-Identifier: BSD-2-Clause-Patent
# ==============================================================================
# SAN_I_Tools — Common Windows 11 ARM64 Deployment Engine (PowerShell Admin)
#
# Supports TWO High-Speed Deployment Modes (starting from unformatted userdata):
#   1. -Mode VirtualDisk : Formats a USB Mass Storage (UMS) virtual disk exposing
#                          ONLY the device's userdata window -> Nested GPT
#                          (ESP FAT32 + MSR + Windows NTFS [+ optional Data NTFS]),
#                          DISM /Apply-Image, FINAL_DRIVER injection, offline
#                          Test Mode (certs + HVCI + target BCD), and bcdboot!
#   2. -Mode OfflineVhdx : Mounts a 4Kn (4096B) or 512B Fixed VHDX created by
#                          SAN_I_Tools, deploys Windows + FINAL_DRIVER + Test Mode
#                          + FirstBoot AutoExtend, then dismounts cleanly so
#                          SAN_I_Tools converts it to Android Sparse (.simg) for
#                          High-Speed `fastboot flash userdata`!
#
# SAFETY GUARANTEES:
#   - NEVER modifies the original Windows ISO (mounts Read-Only).
#   - NEVER touches the host PC's BCD or host PC's Root/TrustedPublisher stores.
#   - In VirtualDisk mode, strictly blocks System, Boot, or non-USB drives!
#   - Always unloads offline registry hives & dismounts ISO/VHDX in `finally`.
# ==============================================================================
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("VirtualDisk", "OfflineVhdx")]
    [string]$Mode,

    [Parameter(Mandatory = $true)]
    [string]$WindowsIso,

    [Parameter(Mandatory = $true)]
    [string]$DriverPlanJson,

    [int]$TargetDiskNumber = -1,
    [string]$VhdxPath = "",

    [int]$ImageIndex = 1,
    [int]$EspSizeMiB = 512,
    [int]$MsrSizeMiB = 16,
    [int]$DataSizeGiB = 0,

    [switch]$EnableTestMode,
    [switch]$AllowUnsigned,
    [switch]$DisableTargetHvci,
    [switch]$DisableRecoveryBoot,
    [switch]$AutoExtendFirstBoot,
    [string]$BoardLabel = "RennsProject SAN I",
    [string]$CertExportDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Assert-Administrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "SAN_I_Tools deployment requires Administrator privileges (DISM / Disk / Offline Registry / bcdboot)."
    }
}

# Win32 CryptoAPI helper: injects public .cer directly into a LOADED OFFLINE registry hive
# (ZERO modification to host PC's LocalMachine\Root or TrustedPublisher!)
$OfflineCertHelperCs = @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32;

public static class SanOfflineCertStore {
    private const uint CERT_STORE_PROV_REG = 4;
    private const uint X509_ASN_ENCODING = 0x00000001;
    private const uint PKCS_7_ASN_ENCODING = 0x00010000;
    private const uint CERT_STORE_ADD_REPLACE_EXISTING = 3;

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern IntPtr CertOpenStore(
        IntPtr lpszStoreProvider,
        uint dwMsgAndCertEncodingType,
        IntPtr hCryptProv,
        uint dwFlags,
        IntPtr pvPara);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CertAddEncodedCertificateToStore(
        IntPtr hCertStore,
        uint dwCertEncodingType,
        byte[] pbCertEncoded,
        int cbCertEncoded,
        uint dwAddDisposition,
        IntPtr ppCertContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CertCloseStore(IntPtr hCertStore, uint dwFlags);

    public static void AddCerToOfflineHive(string hklmSubKeyPath, string cerFilePath) {
        byte[] raw = File.ReadAllBytes(cerFilePath);
        using (RegistryKey key = Registry.LocalMachine.CreateSubKey(hklmSubKeyPath, true)) {
            if (key == null) {
                throw new InvalidOperationException("Failed to open offline registry key HKLM\\" + hklmSubKeyPath);
            }
            IntPtr hKey = key.Handle.DangerousGetHandle();
            IntPtr hStore = CertOpenStore(
                new IntPtr(CERT_STORE_PROV_REG),
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                IntPtr.Zero,
                0,
                hKey);
            if (hStore == IntPtr.Zero) {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "CertOpenStore(CERT_STORE_PROV_REG) failed");
            }
            try {
                bool ok = CertAddEncodedCertificateToStore(
                    hStore,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    raw,
                    raw.Length,
                    CERT_STORE_ADD_REPLACE_EXISTING,
                    IntPtr.Zero);
                if (!ok) {
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "CertAddEncodedCertificateToStore failed");
                }
            } finally {
                CertCloseStore(hStore, 0);
            }
        }
    }
}
"@

function Invoke-Checked {
    param([string]$Exe, [string[]]$Arguments)
    Write-Host "  > $Exe $($Arguments -join ' ')" -ForegroundColor DarkGray
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed (exit=$LASTEXITCODE): $Exe $($Arguments -join ' ')"
    }
}

function Find-FreeDriveLetter {
    param([char[]]$Exclude = @())
    $used = (Get-Volume | Where-Object { $_.DriveLetter } | ForEach-Object { [char]$_.DriveLetter }) + $Exclude
    foreach ($c in [char[]]('W','V','U','T','S','R','Q','P','O','N','M','L','K','J','I','H')) {
        if ($used -notcontains $c) { return $c }
    }
    throw "No free drive letters available for temporary target mount."
}

Assert-Administrator

if (-not (Test-Path -LiteralPath $WindowsIso)) { throw "Windows ISO not found: $WindowsIso" }
if (-not (Test-Path -LiteralPath $DriverPlanJson)) { throw "Driver plan JSON not found: $DriverPlanJson" }
$plan = Get-Content -LiteralPath $DriverPlanJson -Raw | ConvertFrom-Json

$mountedIso = $null
$mountedVhdx = $null
$swHiveLoaded = $false
$sysHiveLoaded = $false
$espLetter = $null
$winLetter = $null
$dataLetter = $null

try {
    # 1. Resolve & Guard Target Disk
    if ($Mode -eq "OfflineVhdx") {
        if (-not $VhdxPath -or -not (Test-Path -LiteralPath $VhdxPath)) {
            throw "OfflineVhdx mode requires an existing -VhdxPath (generated by SAN_I_Tools vhdx_builder.py)"
        }
        Write-Host "[1/8] Mounting Fixed VHDX: $VhdxPath" -ForegroundColor Cyan
        $mountedVhdx = Mount-DiskImage -ImagePath (Resolve-Path -LiteralPath $VhdxPath).Path -PassThru
        Start-Sleep -Milliseconds 600
        $disk = Get-DiskImage -ImagePath $mountedVhdx.ImagePath | Get-Disk
        $TargetDiskNumber = $disk.Number
    } else {
        if ($TargetDiskNumber -lt 0) {
            throw "VirtualDisk mode requires explicit -TargetDiskNumber."
        }
        Write-Host "[1/8] Validating USB Virtual Disk #$TargetDiskNumber..." -ForegroundColor Cyan
        $disk = Get-Disk -Number $TargetDiskNumber
        if ($disk.IsSystem -or $disk.IsBoot) {
            throw "SAFETY BLOCK: Disk #$TargetDiskNumber is a System/Boot disk!"
        }
        if ($disk.BusType -ne "USB") {
            throw "SAFETY BLOCK: Disk #$TargetDiskNumber has BusType='$($disk.BusType)' (expected USB UMS virtual disk)!"
        }
        if ($disk.Size -lt 16GB -or $disk.Size -gt 2TB) {
            throw "SAFETY BLOCK: Disk #$TargetDiskNumber size ($([math]::Round($disk.Size/1GB,2)) GiB) outside safe mobile userdata range!"
        }
    }

    Write-Host ("      Target Disk #{0}: {1} | Size={2:N2} GiB | LogicalSector={3} B | Bus={4}" -f `
        $disk.Number, $disk.FriendlyName, ($disk.Size / 1GB), $disk.LogicalSectorSize, $disk.BusType)

    # 2. Clean & Create Nested GPT (ESP FAT32 + MSR + Windows NTFS [+ optional Data NTFS])
    Write-Host "[2/8] Creating Nested GPT layout (ESP=${EspSizeMiB}MiB FAT32, MSR=${MsrSizeMiB}MiB, Windows NTFS)..." -ForegroundColor Cyan
    if ($disk.IsOffline) { Set-Disk -Number $TargetDiskNumber -IsOffline $false }
    if ($disk.IsReadOnly) { Set-Disk -Number $TargetDiskNumber -IsReadOnly $false }

    if ($disk.PartitionStyle -ne "RAW") {
        Clear-Disk -Number $TargetDiskNumber -RemoveData -RemoveOEM -Confirm:$false
        Update-Disk -Number $TargetDiskNumber
    }
    Initialize-Disk -Number $TargetDiskNumber -PartitionStyle GPT
    Update-Disk -Number $TargetDiskNumber
    $disk = Get-Disk -Number $TargetDiskNumber
    if ($disk.PartitionStyle -ne "GPT") {
        throw "Failed to initialize Disk #$TargetDiskNumber as GPT (actual PartitionStyle=$($disk.PartitionStyle))."
    }

    $espLetter = Find-FreeDriveLetter
    $winLetter = Find-FreeDriveLetter -Exclude @($espLetter)

    $espPart = New-Partition -DiskNumber $TargetDiskNumber -Size ($EspSizeMiB * 1MB) -GptType "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"
    Format-Volume -Partition $espPart -FileSystem FAT32 -NewFileSystemLabel "SAN_ESP" -Confirm:$false | Out-Null

    # Assign temporary drive letter to ESP via diskpart (New-Partition -DriveLetter rejects ESP GUID on Windows 11)
    $dpAssign = Join-Path $env:TEMP ("san_esp_assign_" + [guid]::NewGuid().ToString("N") + ".txt")
    @(
        "select disk $TargetDiskNumber",
        "select partition $($espPart.PartitionNumber)",
        "assign letter=$espLetter"
    ) | Set-Content -LiteralPath $dpAssign -Encoding ASCII
    try {
        Invoke-Checked "diskpart.exe" @("/s", $dpAssign)
    } finally {
        Remove-Item -LiteralPath $dpAssign -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 400

    if ($MsrSizeMiB -gt 0) {
        New-Partition -DiskNumber $TargetDiskNumber -Size ($MsrSizeMiB * 1MB) -GptType "{e3c9e316-0b5c-4db8-817d-f92df00215ae}" | Out-Null
    }

    if ($DataSizeGiB -gt 0) {
        $dataLetter = Find-FreeDriveLetter -Exclude @($espLetter, $winLetter)
        $remainingBytes = (Get-Disk -Number $TargetDiskNumber).LargestFreeExtent
        $winBytes = $remainingBytes - ($DataSizeGiB * 1GB)
        if ($winBytes -lt 10GB) {
            throw "Insufficient disk space for Windows + ${DataSizeGiB} GiB Data partition."
        }
        $winPart = New-Partition -DiskNumber $TargetDiskNumber -Size $winBytes -DriveLetter $winLetter
        Format-Volume -Partition $winPart -FileSystem NTFS -NewFileSystemLabel "SAN_Windows" -Confirm:$false | Out-Null
        $dataPart = New-Partition -DiskNumber $TargetDiskNumber -UseMaximumSize -DriveLetter $dataLetter
        Format-Volume -Partition $dataPart -FileSystem NTFS -NewFileSystemLabel "SAN_Data" -Confirm:$false | Out-Null
    } else {
        $winPart = New-Partition -DiskNumber $TargetDiskNumber -UseMaximumSize -DriveLetter $winLetter
        Format-Volume -Partition $winPart -FileSystem NTFS -NewFileSystemLabel "SAN_Windows" -Confirm:$false | Out-Null
    }

    $espRoot = "${espLetter}:"
    $winRoot = "${winLetter}:"

    # 3. Mount Windows 11 ARM64 ISO READ-ONLY (never touches source ISO)
    Write-Host "[3/8] Mounting Windows ISO Read-Only: $WindowsIso" -ForegroundColor Cyan
    $mountedIso = Mount-DiskImage -ImagePath (Resolve-Path -LiteralPath $WindowsIso).Path -Access ReadOnly -PassThru
    $isoVol = $null
    for ($try = 0; $try -lt 20; $try++) {
        $isoVol = $mountedIso | Get-Volume | Where-Object { $_.DriveLetter } | Select-Object -First 1
        if ($isoVol) { break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $isoVol) {
        throw "Mounted ISO did not receive a Windows drive letter: $WindowsIso"
    }
    $isoRoot = "$($isoVol.DriveLetter):"
    $installImage = Join-Path $isoRoot "sources\install.wim"
    if (-not (Test-Path -LiteralPath $installImage)) {
        $installImage = Join-Path $isoRoot "sources\install.esd"
    }
    if (-not (Test-Path -LiteralPath $installImage)) {
        throw "Neither sources\install.wim nor sources\install.esd found inside ISO $WindowsIso"
    }

    # 4. Apply Windows 11 ARM64 Image via DISM
    Write-Host "[4/8] Applying Windows image (Index=$ImageIndex) -> $winRoot\ ..." -ForegroundColor Cyan
    Invoke-Checked "dism.exe" @("/Apply-Image", "/ImageFile:$installImage", "/Index:$ImageIndex", "/ApplyDir:$winRoot\")

    # 5. Inject All Verified Drivers from FINAL_DRIVER
    Write-Host "[5/8] Injecting FINAL_DRIVER packages into $winRoot\ ..." -ForegroundColor Cyan
    $stageDir = Join-Path $env:TEMP ("san_drv_stage_" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
    try {
        foreach ($drv in $plan.drivers) {
            $dst = Join-Path $stageDir $drv.name
            New-Item -ItemType Directory -Path $dst -Force | Out-Null
            $excl = @()
            if ($drv.exclude_dirs) { $excl = @($drv.exclude_dirs | ForEach-Object { $_.ToLowerInvariant() }) }
            Get-ChildItem -LiteralPath $drv.source_dir -Recurse -File | ForEach-Object {
                $rel = $_.FullName.Substring($drv.source_dir.Length).TrimStart('\','/')
                $parts = $rel.Split('\','/')
                $skip = $false
                for ($i = 0; $i -lt $parts.Length - 1; $i++) {
                    if ($excl -contains $parts[$i].ToLowerInvariant()) { $skip = $true; break }
                }
                if (-not $skip) {
                    $outFile = Join-Path $dst $rel
                    $outParent = Split-Path -Parent $outFile
                    if (-not (Test-Path -LiteralPath $outParent)) { New-Item -ItemType Directory -Path $outParent -Force | Out-Null }
                    Copy-Item -LiteralPath $_.FullName -Destination $outFile -Force
                }
            }
            Write-Host "      + Driver: $($drv.name) ($($drv.stage))" -ForegroundColor Green
            Invoke-Checked "dism.exe" @("/Image:$winRoot\", "/Add-Driver", "/Driver:$dst", "/Recurse", "/ForceUnsigned")
        }
    } finally {
        if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    # 6. Install UEFI Bootloader & Target-Only BCD + Test Mode
    Write-Host "[6/8] Installing UEFI Boot Manager -> $espRoot & configuring Target BCD..." -ForegroundColor Cyan
    Invoke-Checked "bcdboot.exe" @("$winRoot\Windows", "/s", $espRoot, "/f", "UEFI")
    $bcdStore = Join-Path $espRoot "EFI\Microsoft\Boot\BCD"
    if (-not (Test-Path -LiteralPath $bcdStore)) { throw "Target BCD was not created at $bcdStore" }

    if ($EnableTestMode) {
        Write-Host "      Enabling Target-Only Test Mode (testsigning=on) on $bcdStore ..." -ForegroundColor Yellow
        Invoke-Checked "bcdedit.exe" @("/store", $bcdStore, "/set", "{default}", "testsigning", "on")
        Invoke-Checked "bcdedit.exe" @("/store", $bcdStore, "/set", "{bootmgr}", "testsigning", "on")
    }
    if ($AllowUnsigned) {
        Write-Host "      Enabling Target-Only nointegritychecks=on (unsigned driver diagnostic mode)..." -ForegroundColor Yellow
        Invoke-Checked "bcdedit.exe" @("/store", $bcdStore, "/set", "{default}", "nointegritychecks", "on")
    }
    if ($DisableRecoveryBoot) {
        Invoke-Checked "bcdedit.exe" @("/store", $bcdStore, "/set", "{default}", "recoveryenabled", "no")
    }
    Invoke-Checked "bcdedit.exe" @("/store", $bcdStore, "/set", "{default}", "bootmenupolicy", "legacy")
    Invoke-Checked "bcdedit.exe" @("/store", $bcdStore, "/set", "{default}", "description", "Windows 11 ARM64 ($BoardLabel)")

    # 7. Offline Target Registry: Inject Public Test Certs (Root + TrustedPublisher) & Disable Target HVCI
    Write-Host "[7/8] Configuring Offline Target Registry (Certs + HVCI) — ZERO host PC changes..." -ForegroundColor Cyan
    $sanDir = Join-Path $winRoot "Windows\SAN_I"
    $certTargetDir = Join-Path $sanDir "Certs"
    New-Item -ItemType Directory -Path $certTargetDir -Force | Out-Null

    $exportedCers = @()
    if ($CertExportDir -and (Test-Path -LiteralPath $CertExportDir)) {
        $exportedCers = @(Get-ChildItem -LiteralPath $CertExportDir -Filter "*.cer" -File)
        foreach ($cer in $exportedCers) {
            Copy-Item -LiteralPath $cer.FullName -Destination (Join-Path $certTargetDir $cer.Name) -Force
        }
    }

    if ($EnableTestMode -and $exportedCers.Count -gt 0) {
        Add-Type -TypeDefinition $OfflineCertHelperCs -Language CSharp
        $swHivePath = Join-Path $winRoot "Windows\System32\config\SOFTWARE"
        Invoke-Checked "reg.exe" @("load", "HKLM\SAN_OFFLINE_SW", $swHivePath)
        $swHiveLoaded = $true
        foreach ($cer in $exportedCers) {
            Write-Host "      + Trusting public cert in offline target Root & TrustedPublisher: $($cer.Name)" -ForegroundColor Green
            [SanOfflineCertStore]::AddCerToOfflineHive("SAN_OFFLINE_SW\Microsoft\SystemCertificates\ROOT", $cer.FullName)
            [SanOfflineCertStore]::AddCerToOfflineHive("SAN_OFFLINE_SW\Microsoft\SystemCertificates\TrustedPublisher", $cer.FullName)
        }
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
        Invoke-Checked "reg.exe" @("unload", "HKLM\SAN_OFFLINE_SW")
        $swHiveLoaded = $false
    }

    if ($DisableTargetHvci) {
        $sysHivePath = Join-Path $winRoot "Windows\System32\config\SYSTEM"
        Invoke-Checked "reg.exe" @("load", "HKLM\SAN_OFFLINE_SYS", $sysHivePath)
        $sysHiveLoaded = $true
        $hvciKey = "HKLM\SAN_OFFLINE_SYS\ControlSet001\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
        Invoke-Checked "reg.exe" @("add", $hvciKey, "/v", "Enabled", "/t", "REG_DWORD", "/d", "0", "/f")
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
        Invoke-Checked "reg.exe" @("unload", "HKLM\SAN_OFFLINE_SYS")
        $sysHiveLoaded = $false
    }

    # 8. Install Idempotent SetupComplete.cmd (Cert re-verify + optional First-Boot C: Auto-Extend)
    Write-Host "[8/8] Writing SetupComplete.cmd first-boot helper..." -ForegroundColor Cyan
    $setupScripts = Join-Path $winRoot "Windows\Setup\Scripts"
    New-Item -ItemType Directory -Path $setupScripts -Force | Out-Null
    $setupCmd = Join-Path $setupScripts "SetupComplete.cmd"
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("@echo off")
    $lines.Add("REM Auto-generated by RennsProject SAN_I_Tools ($BoardLabel)")
    $lines.Add("if exist C:\Windows\SAN_I\firstboot.done goto :eof")
    $lines.Add("for %%F in (C:\Windows\SAN_I\Certs\*.cer) do (")
    $lines.Add("  certutil -addstore -f Root ""%%F"" >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $lines.Add("  certutil -addstore -f TrustedPublisher ""%%F"" >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $lines.Add(")")
    if ($AutoExtendFirstBoot) {
        $lines.Add("REM Expand C: volume to fill full userdata partition (Fastboot Sparse deploy)")
        $lines.Add("(")
        $lines.Add("  echo select volume C")
        $lines.Add("  echo extend")
        $lines.Add(") > C:\Windows\SAN_I\extend_c.txt")
        $lines.Add("diskpart /s C:\Windows\SAN_I\extend_c.txt >> C:\Windows\SAN_I\firstboot.log 2>&1")
    }
    $lines.Add("echo DONE > C:\Windows\SAN_I\firstboot.done")
    $lines | Set-Content -LiteralPath $setupCmd -Encoding ASCII

    Write-Host ""
    Write-Host "[SUCCESS] Windows 11 ARM64 + FINAL_DRIVER + Test Mode deployed cleanly!" -ForegroundColor Green
}
finally {
    if ($swHiveLoaded) {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg.exe unload "HKLM\SAN_OFFLINE_SW" 2>$null | Out-Null
    }
    if ($sysHiveLoaded) {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg.exe unload "HKLM\SAN_OFFLINE_SYS" 2>$null | Out-Null
    }
    if ($mountedIso) {
        Dismount-DiskImage -ImagePath $mountedIso.ImagePath -ErrorAction SilentlyContinue | Out-Null
    }
    if ($mountedVhdx) {
        Write-Host "      Dismounting VHDX cleanly..." -ForegroundColor DarkGray
        Dismount-DiskImage -ImagePath $mountedVhdx.ImagePath -ErrorAction SilentlyContinue | Out-Null
    }
}
