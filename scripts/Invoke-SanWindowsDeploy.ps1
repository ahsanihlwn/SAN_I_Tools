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
    $usedList = New-Object System.Collections.Generic.HashSet[char]
    foreach ($c in $Exclude) { [void]$usedList.Add([char]::ToUpperInvariant($c)) }
    foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
        if ($d.Name.Length -ge 1) { [void]$usedList.Add([char]::ToUpperInvariant($d.Name[0])) }
    }
    foreach ($p in (Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) {
        if ($p.Name.Length -eq 1) { [void]$usedList.Add([char]::ToUpperInvariant($p.Name[0])) }
    }
    foreach ($v in (Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter })) {
        [void]$usedList.Add([char]::ToUpperInvariant([char]$v.DriveLetter))
    }
    foreach ($pt in (Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter })) {
        [void]$usedList.Add([char]::ToUpperInvariant([char]$pt.DriveLetter))
    }
    foreach ($c in [char[]]('W','V','U','T','S','R','Q','P','O','N','M','L','K','J','I','H')) {
        if (-not $usedList.Contains($c)) { return $c }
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

    # 2. Clean & Create Nested GPT (ESP FAT32 + MSR + Windows NTFS [+ optional Data NTFS]) via diskpart
    #    Using diskpart avoids Windows 11 StorageWMI bugs on 4Kn VHDX (duplicate MSR / Format-Volume Error 5 / ESP letter).
    Write-Host "[2/8] Creating Nested GPT layout (ESP=${EspSizeMiB}MiB FAT32, MSR=${MsrSizeMiB}MiB, Windows NTFS)..." -ForegroundColor Cyan
    $espLetter = Find-FreeDriveLetter
    $winLetter = Find-FreeDriveLetter -Exclude @($espLetter)

    $dpLines = New-Object System.Collections.Generic.List[string]
    $dpLines.Add("select disk $TargetDiskNumber")
    $dpLines.Add("attributes disk clear readonly noerr")
    $dpLines.Add("online disk noerr")
    $dpLines.Add("clean")
    $dpLines.Add("convert gpt")
    $dpLines.Add("create partition efi size=$EspSizeMiB")
    $dpLines.Add("format quick fs=fat32 label=`"SAN_ESP`"")
    $dpLines.Add("assign letter=$espLetter")
    if ($MsrSizeMiB -gt 0) {
        $dpLines.Add("create partition msr size=$MsrSizeMiB")
    }
    if ($DataSizeGiB -gt 0) {
        $dataLetter = Find-FreeDriveLetter -Exclude @($espLetter, $winLetter)
        $totalMiB = [math]::Floor($disk.Size / 1MB)
        $dataMiB = $DataSizeGiB * 1024
        $winMiB = $totalMiB - $EspSizeMiB - $MsrSizeMiB - $dataMiB - 32
        if ($winMiB -lt 10240) {
            throw "Insufficient disk space for Windows + ${DataSizeGiB} GiB Data partition."
        }
        $dpLines.Add("create partition primary size=$winMiB")
        $dpLines.Add("format quick fs=ntfs label=`"SAN_Windows`"")
        $dpLines.Add("assign letter=$winLetter")
        $dpLines.Add("create partition primary")
        $dpLines.Add("format quick fs=ntfs label=`"SAN_Data`"")
        $dpLines.Add("assign letter=$dataLetter")
    } else {
        $dpLines.Add("create partition primary")
        $dpLines.Add("format quick fs=ntfs label=`"SAN_Windows`"")
        $dpLines.Add("assign letter=$winLetter")
    }

    $dpScript = Join-Path $env:TEMP ("san_gpt_" + [guid]::NewGuid().ToString("N") + ".txt")
    $dpLines | Set-Content -LiteralPath $dpScript -Encoding ASCII
    try {
        Invoke-Checked "diskpart.exe" @("/s", $dpScript)
    } finally {
        Remove-Item -LiteralPath $dpScript -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 600

    $espRoot = "${espLetter}:"
    $winRoot = "${winLetter}:"
    if (-not (Test-Path -LiteralPath "$espRoot\")) { throw "Formatted ESP volume not accessible at $espRoot\" }
    if (-not (Test-Path -LiteralPath "$winRoot\")) { throw "Formatted Windows volume not accessible at $winRoot\" }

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

    # 5. Inject ALL Verified Drivers offline via DISM using exact declared .inf
    #    Using the exact declared .inf prevents WinPE-only helper INFs from leaking
    #    into Full Windows, while ensuring Wi-Fi, GPU, Audio, BT, Camera, Modem,
    #    Touch, Battery, and Storage are all ready immediately on first boot!
    Write-Host "[5/8] Injecting ALL FINAL_DRIVER packages offline into $winRoot\ ..." -ForegroundColor Cyan
    $sanDir = Join-Path $winRoot "Windows\SAN_I"
    New-Item -ItemType Directory -Path $sanDir -Force | Out-Null

    $stageDir = Join-Path $env:TEMP ("san_drv_stage_" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
    try {
        foreach ($drv in $plan.drivers) {
            $dst = Join-Path $stageDir $drv.name
            New-Item -ItemType Directory -Path $dst -Force | Out-Null
            $excl = @()
            if ($drv.exclude_dirs) { $excl = @($drv.exclude_dirs | ForEach-Object { $_.ToLowerInvariant() }) }
            Get-ChildItem -LiteralPath $drv.source_dir -Recurse -File | ForEach-Object {
                $rel = $_.FullName.Substring($drv.source_dir.Length).TrimStart([char[]]@('\','/'))
                $parts = $rel.Split([char[]]@('\','/'))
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
            $infTarget = $null
            if ($drv.inf) {
                $cand = Join-Path $dst $drv.inf
                if (Test-Path -LiteralPath $cand) { $infTarget = $cand }
            }
            if ($infTarget) {
                Invoke-Checked "dism.exe" @("/Image:$winRoot\", "/Add-Driver", "/Driver:$infTarget", "/ForceUnsigned")
            } else {
                Invoke-Checked "dism.exe" @("/Image:$winRoot\", "/Add-Driver", "/Driver:$dst", "/Recurse", "/ForceUnsigned")
            }
        }
    } finally {
        if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    # 5b. Copy declared runtime firmware files & companion tools (e.g. Wi-Fi RAM firmware, Modem FSD)
    $fwTasks = New-Object System.Collections.Generic.List[object]
    if ($plan.PSObject.Properties["firmware_files"] -and $plan.firmware_files) {
        foreach ($fw in $plan.firmware_files) {
            if (Test-Path -LiteralPath $fw.source_path) {
                $relNorm = $fw.target_rel.Replace("/", "\").TrimStart("\")
                $dstFile = Join-Path $winRoot $relNorm
                $dstParent = Split-Path -Parent $dstFile
                if (-not (Test-Path -LiteralPath $dstParent)) {
                    New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
                }
                Copy-Item -LiteralPath $fw.source_path -Destination $dstFile -Force
                Write-Host "      + Firmware/Tool: $($fw.name) -> C:\$relNorm" -ForegroundColor Green
                if ($fw.startup_task) {
                    $fwTasks.Add(@{ TaskName = $fw.startup_task; ExePath = "C:\$relNorm" }) | Out-Null
                }
            }
        }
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

    # 7. Offline Target Registry: Trust Public Test Certs (Root + TrustedPublisher), RunOnce fallback & HVCI=0
    Write-Host "[7/8] Configuring Offline Target Registry (Certs + HVCI + FirstBoot) — ZERO host PC changes..." -ForegroundColor Cyan
    $certTargetDir = Join-Path $sanDir "Certs"
    New-Item -ItemType Directory -Path $certTargetDir -Force | Out-Null

    $exportedCers = @()
    if ($CertExportDir -and (Test-Path -LiteralPath $CertExportDir)) {
        $exportedCers = @(Get-ChildItem -LiteralPath $CertExportDir -Filter "*.cer" -File)
        foreach ($cer in $exportedCers) {
            Copy-Item -LiteralPath $cer.FullName -Destination (Join-Path $certTargetDir $cer.Name) -Force
        }
    }

    if ($EnableTestMode -or $AutoExtendFirstBoot) {
        $swHivePath = Join-Path $winRoot "Windows\System32\config\SOFTWARE"
        Invoke-Checked "reg.exe" @("load", "HKLM\SAN_OFFLINE_SW", $swHivePath)
        $swHiveLoaded = $true
        if ($EnableTestMode -and $exportedCers.Count -gt 0) {
            Add-Type -TypeDefinition $OfflineCertHelperCs -Language CSharp
            foreach ($cer in $exportedCers) {
                Write-Host "      + Trusting public cert in offline target Root & TrustedPublisher: $($cer.Name)" -ForegroundColor Green
                [SanOfflineCertStore]::AddCerToOfflineHive("SAN_OFFLINE_SW\Microsoft\SystemCertificates\ROOT", $cer.FullName)
                [SanOfflineCertStore]::AddCerToOfflineHive("SAN_OFFLINE_SW\Microsoft\SystemCertificates\TrustedPublisher", $cer.FullName)
            }
        }
        # Register RunOnce fallback so even Retail ISOs that skip SetupComplete.cmd still extend C: & verify certs
        Invoke-Checked "reg.exe" @("add", "HKLM\SAN_OFFLINE_SW\Microsoft\Windows\CurrentVersion\RunOnce", "/v", "SAN_I_FirstBoot", "/t", "REG_SZ", "/d", "cmd.exe /c C:\Windows\Setup\Scripts\SetupComplete.cmd", "/f")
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
    foreach ($ft in $fwTasks) {
        $lines.Add("schtasks /create /tn ""$($ft.TaskName)"" /tr ""$($ft.ExePath)"" /sc ONSTART /ru SYSTEM /rl HIGHEST /f >> C:\Windows\SAN_I\firstboot.log 2>&1")
        $lines.Add("schtasks /run /tn ""$($ft.TaskName)"" >> C:\Windows\SAN_I\firstboot.log 2>&1")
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
