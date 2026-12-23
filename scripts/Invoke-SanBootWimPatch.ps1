# SPDX-License-Identifier: BSD-2-Clause-Patent
# ==============================================================================
# SAN_I_Tools — WinPE Boot.wim & Installer BCD Patcher (Administrator PowerShell)
#
# Used by `san_tools.py deploy-installer` (Compact ~8.2 GiB Virtual Installer
# Flashdisk — ZERO 28 GiB VHDX unpack on PC!):
#   1. Copies ONLY `sources\boot.wim` (~608 MiB) & `efi\microsoft\boot\bcd`
#      from the read-only Windows 11 ARM64 ISO into `$WorkDir`.
#   2. Patches `BCD_patched` with Target-Only `testsigning=on` + `bootmenupolicy=legacy`.
#   3. Mounts `boot.wim` Index 2 (Microsoft Windows Setup), injects ALL board
#      drivers from `$DriverPlanJson`, trusts public `.cer` in WinPE offline
#      SOFTWARE (`Root` + `TrustedPublisher`), exports `san_offline_certs.reg`
#      for automatic post-Setup injection into the newly installed Windows OS,
#      disables WinPE HVCI, and installs `winpeshl.ini` + `san_setup_wrapper.cmd`.
#   4. Unmounts & commits `boot_patched.wim` cleanly.
# ==============================================================================
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$IsoRoot,

    [Parameter(Mandatory = $true)]
    [string]$DriverPlanJson,

    [Parameter(Mandatory = $true)]
    [string]$WorkDir,

    [Parameter(Mandatory = $true)]
    [string]$CertExportDir,

    [switch]$EnableTestMode,
    [switch]$AllowUnsigned,
    [switch]$DisableTargetHvci,
    [string]$BoardLabel = "RennsProject SAN I"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Assert-Administrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "SAN_I_Tools boot.wim patching requires Administrator privileges (DISM /Mount-Image & offline registry)."
    }
}

$OfflineCertHelperCs = @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32;

public static class SanWinPeCertStore {
    private const uint CERT_STORE_PROV_REG = 4;
    private const uint X509_ASN_ENCODING = 0x00000001;
    private const uint PKCS_7_ASN_ENCODING = 0x00010000;
    private const uint CERT_STORE_ADD_REPLACE_EXISTING = 3;

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern IntPtr CertOpenStore(IntPtr lpszStoreProvider, uint dwEncoding, IntPtr hCryptProv, uint dwFlags, IntPtr pvPara);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CertAddEncodedCertificateToStore(IntPtr hCertStore, uint dwEncoding, byte[] pbCertEncoded, int cbCertEncoded, uint dwAddDisposition, IntPtr ppCertContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CertCloseStore(IntPtr hCertStore, uint dwFlags);

    public static void AddCerToOfflineHive(string hklmSubKeyPath, string cerFilePath) {
        byte[] raw = File.ReadAllBytes(cerFilePath);
        using (RegistryKey key = Registry.LocalMachine.CreateSubKey(hklmSubKeyPath, true)) {
            if (key == null) throw new InvalidOperationException("Failed to open HKLM\\" + hklmSubKeyPath);
            IntPtr hStore = CertOpenStore(new IntPtr(CERT_STORE_PROV_REG), X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, IntPtr.Zero, 0, key.Handle.DangerousGetHandle());
            if (hStore == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "CertOpenStore failed");
            try {
                if (!CertAddEncodedCertificateToStore(hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, raw, raw.Length, CERT_STORE_ADD_REPLACE_EXISTING, IntPtr.Zero)) {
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

Assert-Administrator

New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
$plan = Get-Content -LiteralPath $DriverPlanJson -Raw | ConvertFrom-Json

$srcBootWim = Join-Path $IsoRoot "sources\boot.wim"
$srcBcd = Join-Path $IsoRoot "efi\microsoft\boot\bcd"
if (-not (Test-Path -LiteralPath $srcBootWim)) { throw "boot.wim not found at $srcBootWim" }
if (-not (Test-Path -LiteralPath $srcBcd)) { throw "EFI BCD not found at $srcBcd" }

$patchedWim = Join-Path $WorkDir "boot_patched.wim"
$patchedBcd = Join-Path $WorkDir "BCD_patched"
$mountDir = Join-Path $WorkDir "winpe_mount"
$regExport = Join-Path $WorkDir "san_offline_certs.reg"
$setupCompleteOut = Join-Path $WorkDir "SetupComplete.cmd"

# 1. Patch WinPE EFI BCD (Enable Target-Only Test Mode for boot.wim)
Write-Host "[Installer 1/4] Patching WinPE EFI BCD ($patchedBcd)..." -ForegroundColor Cyan
Copy-Item -LiteralPath $srcBcd -Destination $patchedBcd -Force
Set-ItemProperty -LiteralPath $patchedBcd -Name IsReadOnly -Value $false
if ($EnableTestMode) {
    Invoke-Checked "bcdedit.exe" @("/store", $patchedBcd, "/set", "{default}", "testsigning", "on")
    Invoke-Checked "bcdedit.exe" @("/store", $patchedBcd, "/set", "{bootmgr}", "testsigning", "on")
}
if ($AllowUnsigned) {
    Invoke-Checked "bcdedit.exe" @("/store", $patchedBcd, "/set", "{default}", "nointegritychecks", "on")
}
Invoke-Checked "bcdedit.exe" @("/store", $patchedBcd, "/set", "{default}", "bootmenupolicy", "legacy")
Invoke-Checked "bcdedit.exe" @("/store", $patchedBcd, "/set", "{default}", "description", "Windows 11 ARM64 Setup ($BoardLabel)")

# 2. Copy & Mount boot.wim Index 2 (Microsoft Windows Setup)
Write-Host "[Installer 2/4] Copying & mounting boot.wim (Index 2: Windows Setup)..." -ForegroundColor Cyan
Copy-Item -LiteralPath $srcBootWim -Destination $patchedWim -Force
Set-ItemProperty -LiteralPath $patchedWim -Name IsReadOnly -Value $false

if (Test-Path -LiteralPath $mountDir) {
    & dism.exe /Unmount-Image "/MountDir:$mountDir" /Discard 2>$null | Out-Null
    Remove-Item -LiteralPath $mountDir -Recurse -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Path $mountDir -Force | Out-Null

$wimMounted = $false
$swLoaded = $false
$sysLoaded = $false
$stageDir = Join-Path $WorkDir ("drv_stage_" + [guid]::NewGuid().ToString("N"))

try {
    Invoke-Checked "dism.exe" @("/Mount-Image", "/ImageFile:$patchedWim", "/Index:2", "/MountDir:$mountDir")
    $wimMounted = $true

    # 3. Inject all board drivers into WinPE Setup (UFS, Touch, Keyboard, Battery, etc.)
    Write-Host "[Installer 3/4] Injecting board drivers into boot.wim Index 2..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
    foreach ($drv in $plan.drivers) {
        $dst = Join-Path $stageDir $drv.name
        New-Item -ItemType Directory -Path $dst -Force | Out-Null
        $excl = @()
        if ($drv.exclude_dirs) { $excl = @($drv.exclude_dirs | ForEach-Object { $_.ToLowerInvariant() }) }
        Get-ChildItem -LiteralPath $drv.source_dir -Recurse -File | ForEach-Object {
            $rel = $_.FullName.Substring($drv.source_dir.Length).TrimStart([char[]]@('\', '/'))
            $parts = $rel.Split([char[]]@('\', '/'))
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
        Write-Host "      + WinPE Driver: $($drv.name) ($($drv.stage))" -ForegroundColor Green
        Invoke-Checked "dism.exe" @("/Image:$mountDir", "/Add-Driver", "/Driver:$dst", "/Recurse", "/ForceUnsigned")
    }

    # 4. Inject Public Test Certs into WinPE SOFTWARE & export .reg for installed target OS
    Write-Host "[Installer 4/4] Injecting offline test certs & installing SAN I post-Setup wrapper..." -ForegroundColor Cyan
    $exportedCers = @()
    if ($CertExportDir -and (Test-Path -LiteralPath $CertExportDir)) {
        $exportedCers = @(Get-ChildItem -LiteralPath $CertExportDir -Filter "*.cer" -File)
    }

    $regLines = New-Object System.Collections.Generic.List[string]
    $regLines.Add("Windows Registry Editor Version 5.00")
    $regLines.Add("")

    if ($EnableTestMode -and $exportedCers.Count -gt 0) {
        Add-Type -TypeDefinition $OfflineCertHelperCs -Language CSharp
        $swHive = Join-Path $mountDir "Windows\System32\config\SOFTWARE"
        Invoke-Checked "reg.exe" @("load", "HKLM\SAN_OFFLINE_SW", $swHive)
        $swLoaded = $true

        $idx = 0
        foreach ($cer in $exportedCers) {
            $idx++
            $x509 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($cer.FullName)
            $thumb = $x509.Thumbprint.ToUpperInvariant()
            Write-Host "      + Trusting cert [$thumb] in WinPE Root & TrustedPublisher" -ForegroundColor Green
            [SanWinPeCertStore]::AddCerToOfflineHive("SAN_OFFLINE_SW\Microsoft\SystemCertificates\ROOT", $cer.FullName)
            [SanWinPeCertStore]::AddCerToOfflineHive("SAN_OFFLINE_SW\Microsoft\SystemCertificates\TrustedPublisher", $cer.FullName)

            foreach ($storeName in @("ROOT", "TrustedPublisher")) {
                $tmpReg = Join-Path $WorkDir "tmp_cert_${idx}_${storeName}.reg"
                $keyPath = "HKLM\SAN_OFFLINE_SW\Microsoft\SystemCertificates\$storeName\Certificates\$thumb"
                Invoke-Checked "reg.exe" @("export", $keyPath, $tmpReg, "/y")
                $content = Get-Content -LiteralPath $tmpReg
                foreach ($line in $content) {
                    if ($line -ne "Windows Registry Editor Version 5.00") {
                        $regLines.Add($line)
                    }
                }
                Remove-Item -LiteralPath $tmpReg -Force -ErrorAction SilentlyContinue
            }
        }
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
        Invoke-Checked "reg.exe" @("unload", "HKLM\SAN_OFFLINE_SW")
        $swLoaded = $false
    }
    $regLines | Set-Content -LiteralPath $regExport -Encoding Unicode

    if ($DisableTargetHvci) {
        $sysHive = Join-Path $mountDir "Windows\System32\config\SYSTEM"
        Invoke-Checked "reg.exe" @("load", "HKLM\SAN_OFFLINE_SYS", $sysHive)
        $sysLoaded = $true
        $hvciKey = "HKLM\SAN_OFFLINE_SYS\ControlSet001\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
        Invoke-Checked "reg.exe" @("add", $hvciKey, "/v", "Enabled", "/t", "REG_DWORD", "/d", "0", "/f")
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
        Invoke-Checked "reg.exe" @("unload", "HKLM\SAN_OFFLINE_SYS")
        $sysLoaded = $false
    }

    # Write SetupComplete.cmd (copied into installed Windows by san_setup_wrapper.cmd)
    @(
        "@echo off",
        "REM Auto-generated by RennsProject SAN_I_Tools ($BoardLabel)",
        "if exist C:\Windows\SAN_I\firstboot.done goto :eof",
        "for %%F in (C:\Windows\SAN_I\Certs\*.cer) do (",
        "  certutil -addstore -f Root ""%%F"" >> C:\Windows\SAN_I\firstboot.log 2>&1",
        "  certutil -addstore -f TrustedPublisher ""%%F"" >> C:\Windows\SAN_I\firstboot.log 2>&1",
        ")",
        "echo DONE > C:\Windows\SAN_I\firstboot.done"
    ) | Set-Content -LiteralPath $setupCompleteOut -Encoding ASCII

    # Write san_setup_wrapper.cmd & winpeshl.ini into boot.wim Index 2
    $sys32 = Join-Path $mountDir "Windows\System32"
    $allowUnsignedLine = if ($AllowUnsigned) { 'bcdedit /store "%ESP_DRV%\EFI\Microsoft\Boot\BCD" /set {default} nointegritychecks on' } else { "REM nointegritychecks not needed (all drivers test-signed)" }
    $wrapperCmd = @"
@echo off
setlocal enabledelayedexpansion
title RennsProject SAN I - Windows 11 ARM64 Setup
echo ============================================================================
echo  RennsProject SAN I Virtual Installer ($BoardLabel)
echo ============================================================================
echo  Tip: In Windows Setup, select the Unallocated Space on Disk 0 and click Next.
echo  After Phase 1 finishes, SAN I will automatically inject all board drivers,
echo  trust offline test certificates, disable HVCI, and enable Target Test Mode
echo  before rebooting into Phase 2!
echo ============================================================================
echo.
X:\sources\setup.exe /noreboot
set SETUP_RC=%ERRORLEVEL%
echo.
echo [SAN I] Windows Setup exited with code %SETUP_RC%.

set "INST_DRV="
for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
  if exist "%%D:\SAN_I\san_offline_certs.reg" set "INST_DRV=%%D:"
)
echo [SAN I] Installer Volume : %INST_DRV%

set "WIN_DRV="
for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
  if exist "%%D:\Windows\System32\config\SYSTEM" (
    if not exist "%%D:\sources\install.wim" (
      set "WIN_DRV=%%D:"
    )
  )
)
echo [SAN I] Target Windows   : %WIN_DRV%

if "%WIN_DRV%"=="" (
  echo [SAN I] No newly installed Windows volume found ^(Setup cancelled or not completed^).
  echo [SAN I] Opening WinPE command prompt. Run `wpeutil reboot` to restart.
  cmd.exe
  exit /b 0
)

if not "%INST_DRV%"=="" (
  if exist "%INST_DRV%\$WinPEDriver$" (
    echo [1/5] Injecting board drivers into %WIN_DRV%\ ...
    dism /Image:%WIN_DRV%\ /Add-Driver /Driver:"%INST_DRV%\$WinPEDriver$" /Recurse /ForceUnsigned
  )
  if exist "%INST_DRV%\SAN_I\san_offline_certs.reg" (
    echo [2/5] Importing offline test certificates into %WIN_DRV%\ SOFTWARE hive...
    reg load HKLM\SAN_OFFLINE_SW "%WIN_DRV%\Windows\System32\config\SOFTWARE"
    reg import "%INST_DRV%\SAN_I\san_offline_certs.reg"
    reg unload HKLM\SAN_OFFLINE_SW
  )
  echo [3/5] Disabling target HVCI in %WIN_DRV%\ SYSTEM hive...
  reg load HKLM\SAN_OFFLINE_SYS "%WIN_DRV%\Windows\System32\config\SYSTEM"
  reg add "HKLM\SAN_OFFLINE_SYS\ControlSet001\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled /t REG_DWORD /d 0 /f
  reg unload HKLM\SAN_OFFLINE_SYS

  echo [4/5] Copying SetupComplete.cmd and public certs to %WIN_DRV%\Windows\SAN_I ...
  mkdir "%WIN_DRV%\Windows\SAN_I\Certs" 2>nul
  mkdir "%WIN_DRV%\Windows\Setup\Scripts" 2>nul
  copy /y "%INST_DRV%\SAN_I\Certs\*.cer" "%WIN_DRV%\Windows\SAN_I\Certs\" >nul 2>&1
  copy /y "%INST_DRV%\SAN_I\SetupComplete.cmd" "%WIN_DRV%\Windows\Setup\Scripts\SetupComplete.cmd" >nul 2>&1
)

echo [5/5] Enabling Target-Only Test Mode on EFI Boot Manager BCD...
set "ESP_DRV="
for %%D in (S C D E F G H I J K L M N O P Q R T U V W Y Z) do (
  if exist "%%D:\EFI\Microsoft\Boot\BCD" (
    if not exist "%%D:\sources\install.wim" set "ESP_DRV=%%D:"
  )
)
if "%ESP_DRV%"=="" (
  (
    echo select disk 0
    echo select partition 1
    echo assign letter=S
  ) > X:\san_mount_esp.txt
  diskpart /s X:\san_mount_esp.txt >nul 2>&1
  if exist "S:\EFI\Microsoft\Boot\BCD" set "ESP_DRV=S:"
)
echo [SAN I] Target ESP       : %ESP_DRV%
if not "%ESP_DRV%"=="" (
  bcdedit /store "%ESP_DRV%\EFI\Microsoft\Boot\BCD" /set {default} testsigning on
  bcdedit /store "%ESP_DRV%\EFI\Microsoft\Boot\BCD" /set {bootmgr} testsigning on
  bcdedit /store "%ESP_DRV%\EFI\Microsoft\Boot\BCD" /set {default} bootmenupolicy legacy
  bcdedit /store "%ESP_DRV%\EFI\Microsoft\Boot\BCD" /set {default} recoveryenabled no
  $allowUnsignedLine
) else (
  bcdedit /set {default} testsigning on
  bcdedit /set {bootmgr} testsigning on
)

echo.
echo [SAN I] All post-Setup steps completed cleanly! Rebooting into Windows 11 ARM64 in 5 seconds...
ping -n 6 127.0.0.1 >nul
wpeutil reboot
"@
    $wrapperCmd | Set-Content -LiteralPath (Join-Path $sys32 "san_setup_wrapper.cmd") -Encoding ASCII

    @(
        "[LaunchApps]",
        "%SYSTEMDRIVE%\Windows\System32\cmd.exe, /c %SYSTEMDRIVE%\Windows\System32\san_setup_wrapper.cmd"
    ) | Set-Content -LiteralPath (Join-Path $sys32 "winpeshl.ini") -Encoding ASCII

    Write-Host "      Committing patched boot.wim (~650 MiB)..." -ForegroundColor Cyan
    Invoke-Checked "dism.exe" @("/Unmount-Image", "/MountDir:$mountDir", "/Commit")
    $wimMounted = $false
    Write-Host "[OK] Patched boot.wim & BCD ready in $WorkDir" -ForegroundColor Green
}
finally {
    if ($swLoaded) {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg.exe unload "HKLM\SAN_OFFLINE_SW" 2>$null | Out-Null
    }
    if ($sysLoaded) {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg.exe unload "HKLM\SAN_OFFLINE_SYS" 2>$null | Out-Null
    }
    if ($wimMounted) {
        & dism.exe /Unmount-Image "/MountDir:$mountDir" /Discard 2>$null | Out-Null
    }
    if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $mountDir) { Remove-Item -LiteralPath $mountDir -Recurse -Force -ErrorAction SilentlyContinue }
}
