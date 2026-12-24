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
    [switch]$EnableLocalAccountOobe,
    [switch]$EnableDebugUsb,
    [int]$ImageIndex = 1,
    [string]$BootWimOverride = "",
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
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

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

public static class SanRegAclHelper {
    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
    private const uint REG_OPTION_BACKUP_RESTORE = 0x00000004;
    private const uint READ_CONTROL = 0x00020000;
    private const uint WRITE_DAC = 0x00040000;
    private static readonly IntPtr HKEY_LOCAL_MACHINE = new IntPtr(unchecked((int)0x80000002));

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES {
        public uint PrivilegeCount;
        public LUID Luid;
        public uint Attributes;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValueW(string lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegCreateKeyExW(IntPtr hKey, string lpSubKey, int Reserved, string lpClass, uint dwOptions, uint samDesired, IntPtr lpSecurityAttributes, out IntPtr phkResult, out uint lpdwDisposition);

    [DllImport("advapi32.dll")]
    private static extern int RegSetKeySecurity(IntPtr hKey, uint SecurityInformation, byte[] pSecurityDescriptor);

    private const uint DACL_SECURITY_INFORMATION = 0x00000004;

    private static void EnablePrivilege(string name) {
        IntPtr hToken;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hToken)) {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken failed");
        }
        try {
            LUID luid;
            if (!LookupPrivilegeValueW(null, name, out luid)) {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "LookupPrivilegeValueW failed for " + name);
            }
            TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = SE_PRIVILEGE_ENABLED
            };
            if (!AdjustTokenPrivileges(hToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "AdjustTokenPrivileges failed for " + name);
            }
        } finally {
            CloseHandle(hToken);
        }
    }

    public static void GrantAdminFullControl(string hklmSubKeyPath) {
        EnablePrivilege("SeBackupPrivilege");
        EnablePrivilege("SeRestorePrivilege");
        EnablePrivilege("SeTakeOwnershipPrivilege");

        IntPtr hKey;
        uint disp;
        int rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            hklmSubKeyPath,
            0,
            null,
            REG_OPTION_BACKUP_RESTORE,
            READ_CONTROL | WRITE_DAC,
            IntPtr.Zero,
            out hKey,
            out disp
        );
        if (rc != 0) {
            throw new System.ComponentModel.Win32Exception(rc, "RegCreateKeyExW(BACKUP_RESTORE) failed for HKLM\\" + hklmSubKeyPath);
        }
        using (var safe = new SafeRegistryHandle(hKey, true))
        using (var key = RegistryKey.FromHandle(safe)) {
            var sec = key.GetAccessControl(AccessControlSections.Access);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            sec.AddAccessRule(new RegistryAccessRule(
                adminSid,
                RegistryRights.FullControl,
                InheritanceFlags.ContainerInherit,
                PropagationFlags.None,
                AccessControlType.Allow
            ));
            byte[] sdBytes = sec.GetSecurityDescriptorBinaryForm();
            int secRc = RegSetKeySecurity(hKey, DACL_SECURITY_INFORMATION, sdBytes);
            if (secRc != 0) {
                throw new System.ComponentModel.Win32Exception(secRc, "RegSetKeySecurity failed for HKLM\\" + hklmSubKeyPath);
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
if (-not ([System.Management.Automation.PSTypeName]"SanWinPeCertStore").Type) {
    Add-Type -TypeDefinition $OfflineCertHelperCs -Language CSharp
}

New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
$plan = Get-Content -LiteralPath $DriverPlanJson -Raw | ConvertFrom-Json

$srcBootWim = if ($BootWimOverride) { $BootWimOverride } else { Join-Path $IsoRoot "sources\boot.wim" }
$srcBcd = Join-Path $IsoRoot "efi\microsoft\boot\bcd"
if (-not (Test-Path -LiteralPath $srcBootWim)) { throw "boot.wim not found at $srcBootWim" }
if (-not (Test-Path -LiteralPath $srcBcd)) { throw "EFI BCD not found at $srcBcd" }
if ($BootWimOverride) {
    Write-Host "[Installer] Using WinRE-capable alternate boot.wim: $srcBootWim" -ForegroundColor Yellow
}

$patchedWim = Join-Path $WorkDir "boot_patched.wim"
$patchedBcd = Join-Path $WorkDir "BCD_patched"
$mountDir = Join-Path $WorkDir "winpe_mount"
$regExport = Join-Path $WorkDir "san_offline_certs.reg"
$setupCompleteOut = Join-Path $WorkDir "SetupComplete.cmd"
$unattendOut = Join-Path $WorkDir "Unattend.xml"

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

    # 3a. Repair missing inbox MsHidKmdf.inf + DriverDatabase entries in WinPE
    #     (Official 26100.1742 boot.wim ships hidvhf.inf + mshidkmdf.sys, but omits
    #     Windows\INF\mshidkmdf.inf, FileRepository\mshidkmdf.inf_arm64_*, and its
    #     SYSTEM\DriverDatabase entries, causing HID_DEVICE_SYSTEM_VHF / VHF touch
    #     drivers to fail PnP installation!).
    $mshidPkgName = $null
    $mshidInstSysHive = $null
    $hidFixDir = $null
    $existingMshidRepo = Get-ChildItem -LiteralPath (Join-Path $mountDir "Windows\System32\DriverStore\FileRepository") -Directory -Filter "mshidkmdf.inf_*" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $existingMshidRepo -or -not (Test-Path -LiteralPath (Join-Path $mountDir "Windows\INF\mshidkmdf.inf"))) {
        Write-Host "      [Repair] boot.wim is missing inbox mshidkmdf.inf DriverStore package (required by hidvhf.inf for VHF Touch)!" -ForegroundColor Yellow
        $instWim = Join-Path $IsoRoot "sources\install.wim"
        $sevenZip = $null
        foreach ($cand7z in @("C:\Program Files\7-Zip\7z.exe", "C:\Program Files (x86)\7-Zip\7z.exe")) {
            if (Test-Path -LiteralPath $cand7z) { $sevenZip = $cand7z; break }
        }
        if (-not $sevenZip) {
            $cmd7z = Get-Command 7z -ErrorAction SilentlyContinue
            if ($cmd7z) { $sevenZip = $cmd7z.Source }
        }
        if ($sevenZip -and (Test-Path -LiteralPath $instWim)) {
            $hidFixDir = Join-Path $WorkDir ("mshid_fix_" + [guid]::NewGuid().ToString("N"))
            New-Item -ItemType Directory -Path $hidFixDir -Force | Out-Null
            & $sevenZip x -y "-o$hidFixDir" $instWim `
                "Windows\INF\mshidkmdf.inf" `
                "Windows\System32\DriverStore\FileRepository\mshidkmdf.inf_*" `
                "Windows\System32\config\SYSTEM" `
                "1\Windows\INF\mshidkmdf.inf" `
                "1\Windows\System32\DriverStore\FileRepository\mshidkmdf.inf_*" `
                "1\Windows\System32\config\SYSTEM" 2>$null | Out-Null

            $foundInf = Get-ChildItem -LiteralPath $hidFixDir -Filter "mshidkmdf.inf" -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($foundInf) {
                Copy-Item -LiteralPath $foundInf.FullName -Destination (Join-Path $mountDir "Windows\INF\mshidkmdf.inf") -Force
            }
            $foundRepoDir = Get-ChildItem -LiteralPath $hidFixDir -Filter "mshidkmdf.inf_*" -Recurse -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($foundRepoDir) {
                $mshidPkgName = $foundRepoDir.Name
                $repoRoot = Join-Path $mountDir "Windows\System32\DriverStore\FileRepository"
                Invoke-Checked "takeown.exe" @("/F", $repoRoot, "/A")
                Invoke-Checked "icacls.exe" @($repoRoot, "/grant", "*S-1-5-32-544:(OI)(CI)F")
                $dstRepo = Join-Path $repoRoot $mshidPkgName
                Copy-Item -LiteralPath $foundRepoDir.FullName -Destination $dstRepo -Recurse -Force
                Write-Host "      + Restored FileRepository\$mshidPkgName from ISO install.wim" -ForegroundColor Green
            }
            $foundSys = Get-ChildItem -LiteralPath $hidFixDir -Filter "SYSTEM" -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Directory.Name -eq "config" } | Select-Object -First 1
            if ($foundSys) {
                $mshidInstSysHive = $foundSys.FullName
            }
        }
    }

    # 3. Inject boot_critical board drivers ONLY into WinPE Setup (UFS, Touch, Keyboard, Battery, etc.)
    #    Full OS drivers (GPU/Wi-Fi/BT/Audio/Camera/Modem) are injected into the installed Windows volume
    #    right after Phase 1 via san_setup_wrapper.cmd so boot.wim RAMDISK stays lean and fast!
    Write-Host "[Installer 3/4] Injecting boot_critical board drivers into boot.wim Index 2..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
    foreach ($drv in $plan.drivers) {
        if ($drv.stage -ne "boot_critical") {
            Write-Host "      - Deferring full_os driver to post-Phase-1 target OS: $($drv.name)" -ForegroundColor DarkGray
            continue
        }
        if ($EnableDebugUsb -and $drv.name -eq "MT6789_MUSB20_Host") {
            Write-Host "      - [DebugUSB] Skipping MT6789_MUSB20_Host so P13UsbConsole owns MUSB20" -ForegroundColor Yellow
            continue
        }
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
        $infTarget = $null
        if ($drv.inf) {
            $cand = Join-Path $dst $drv.inf
            if (Test-Path -LiteralPath $cand) { $infTarget = $cand }
        }
        Write-Host "      + WinPE Driver: $($drv.name) ($($drv.stage))" -ForegroundColor Green
        if ($infTarget) {
            Invoke-Checked "dism.exe" @("/Image:$mountDir", "/Add-Driver", "/Driver:$infTarget", "/ForceUnsigned")
        } else {
            Invoke-Checked "dism.exe" @("/Image:$mountDir", "/Add-Driver", "/Driver:$dst", "/Recurse", "/ForceUnsigned")
        }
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

    $sysHive = Join-Path $mountDir "Windows\System32\config\SYSTEM"
    Invoke-Checked "reg.exe" @("load", "HKLM\SAN_OFFLINE_SYS", $sysHive)
    $sysLoaded = $true
    if ($DisableTargetHvci) {
        $hvciKey = "HKLM\SAN_OFFLINE_SYS\ControlSet001\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
        Invoke-Checked "reg.exe" @("add", $hvciKey, "/v", "Enabled", "/t", "REG_DWORD", "/d", "0", "/f")
    }
    # Allow Windows Setup in WinPE to install on custom MediaTek ARM64 UEFI hardware with
    # Secure Boot disabled (required for test-signed board drivers). Does not alter activation/licensing.
    $labCfg = "HKLM\SAN_OFFLINE_SYS\Setup\LabConfig"
    Invoke-Checked "reg.exe" @("add", $labCfg, "/v", "BypassCPUCheck", "/t", "REG_DWORD", "/d", "1", "/f")
    Invoke-Checked "reg.exe" @("add", $labCfg, "/v", "BypassSecureBootCheck", "/t", "REG_DWORD", "/d", "1", "/f")
    Invoke-Checked "reg.exe" @("add", $labCfg, "/v", "BypassTPMCheck", "/t", "REG_DWORD", "/d", "1", "/f")

    if ($mshidPkgName -and $mshidInstSysHive -and (Test-Path -LiteralPath $mshidInstSysHive)) {
        Write-Host "      + Copying DriverDatabase entries for $mshidPkgName from ISO install.wim SYSTEM hive..." -ForegroundColor Green
        [SanRegAclHelper]::GrantAdminFullControl("SAN_OFFLINE_SYS\DriverDatabase\DriverInfFiles")
        [SanRegAclHelper]::GrantAdminFullControl("SAN_OFFLINE_SYS\DriverDatabase\DriverPackages")
        Invoke-Checked "reg.exe" @("load", "HKLM\SAN_INST_SYS", $mshidInstSysHive)
        try {
            Invoke-Checked "reg.exe" @("copy", "HKLM\SAN_INST_SYS\DriverDatabase\DriverInfFiles\mshidkmdf.inf", "HKLM\SAN_OFFLINE_SYS\DriverDatabase\DriverInfFiles\mshidkmdf.inf", "/s", "/f")
            Invoke-Checked "reg.exe" @("copy", "HKLM\SAN_INST_SYS\DriverDatabase\DriverPackages\$mshidPkgName", "HKLM\SAN_OFFLINE_SYS\DriverDatabase\DriverPackages\$mshidPkgName", "/s", "/f")
            & reg.exe copy "HKLM\SAN_INST_SYS\ControlSet001\Services\mshidkmdf" "HKLM\SAN_OFFLINE_SYS\ControlSet001\Services\mshidkmdf" /s /f 2>$null | Out-Null
            Invoke-Checked "reg.exe" @("query", "HKLM\SAN_OFFLINE_SYS\DriverDatabase\DriverInfFiles\mshidkmdf.inf")
            Invoke-Checked "reg.exe" @("query", "HKLM\SAN_OFFLINE_SYS\DriverDatabase\DriverPackages\$mshidPkgName")
        } finally {
            [GC]::Collect()
            [GC]::WaitForPendingFinalizers()
            & reg.exe unload "HKLM\SAN_INST_SYS" 2>$null | Out-Null
        }
    }
    if ($hidFixDir -and (Test-Path -LiteralPath $hidFixDir)) {
        Remove-Item -LiteralPath $hidFixDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
    Invoke-Checked "reg.exe" @("unload", "HKLM\SAN_OFFLINE_SYS")
    $sysLoaded = $false

    # Write SetupComplete.cmd (copied into installed Windows by san_setup_wrapper.cmd)
    $setupLines = New-Object System.Collections.Generic.List[string]
    $setupLines.Add("@echo off")
    $setupLines.Add("REM Auto-generated by RennsProject SAN_I_Tools ($BoardLabel)")
    $setupLines.Add("if exist C:\Windows\SAN_I\firstboot.done goto :eof")
    $setupLines.Add("mkdir C:\ProgramData\SAN-I\ModemOverlay 2>nul")
    $setupLines.Add("for %%F in (C:\Windows\SAN_I\Certs\*.cer) do (")
    $setupLines.Add("  certutil -addstore -f Root ""%%F"" >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("  certutil -addstore -f TrustedPublisher ""%%F"" >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add(")")
    $setupLines.Add("REM Disable Fast Startup & Hibernation so Shut Down performs clean S5 power-off instead of rebooting")
    $setupLines.Add("powercfg /h off >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("powercfg /change hibernate-timeout-ac 0 >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("powercfg /change hibernate-timeout-dc 0 >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("powercfg /setacvalueindex SCHEME_CURRENT SUB_BATTERY BATACTIONCRIT 3 >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("powercfg /setdcvalueindex SCHEME_CURRENT SUB_BATTERY BATACTIONCRIT 3 >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("REM Map physical Power button to Turn off display (4) since Hibernate/S3 are disabled")
    $setupLines.Add("powercfg /setacvalueindex SCHEME_CURRENT 4f971e89-eebd-4455-a8de-9e59040e7347 7648efa3-dd9c-4e3e-b566-50f929386280 4 >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("powercfg /setdcvalueindex SCHEME_CURRENT 4f971e89-eebd-4455-a8de-9e59040e7347 7648efa3-dd9c-4e3e-b566-50f929386280 4 >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("powercfg /setactive SCHEME_CURRENT >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("reg add ""HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power"" /v HiberbootEnabled /t REG_DWORD /d 0 /f >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("REM Ensure WWAN AutoConfig starts automatically from first boot so Cellular/SIM initializes without reboot")
    $setupLines.Add("sc config WwanSvc start= auto >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("net start WwanSvc >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("set TASK_OK=1")
    if ($plan.PSObject.Properties["firmware_files"] -and $plan.firmware_files) {
        foreach ($fw in $plan.firmware_files) {
            if ($fw.startup_task) {
                $relNorm = $fw.target_rel.Replace("/", "\").TrimStart("\")
                $exePath = "C:\$relNorm"
                $taskName = $fw.startup_task
                $psReg = "`$t1=New-ScheduledTaskTrigger -AtStartup; `$t2=New-ScheduledTaskTrigger -AtLogOn; `$a=New-ScheduledTaskAction -Execute '$exePath'; `$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([timespan]::Zero) -MultipleInstances IgnoreNew -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1); Register-ScheduledTask -TaskName '$taskName' -Action `$a -Trigger @(`$t1,`$t2) -Settings `$s -User 'SYSTEM' -RunLevel Highest -Force | Out-Null; Start-ScheduledTask -TaskName '$taskName'"
                $setupLines.Add("powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ""$psReg"" >> C:\Windows\SAN_I\firstboot.log 2>&1")
                $setupLines.Add("if errorlevel 1 set TASK_OK=0")
            }
        }
    }
    if ($EnableDebugUsb) {
        $psDbg = "`$t=New-ScheduledTaskTrigger -AtStartup; `$a=New-ScheduledTaskAction -Execute 'C:\Windows\SAN_I\Tools\p13usb.exe' -Argument '--serve'; `$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([timespan]::Zero) -MultipleInstances IgnoreNew -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1); Register-ScheduledTask -TaskName 'SAN-I USB Bridge' -Action `$a -Trigger `$t -Settings `$s -User 'SYSTEM' -RunLevel Highest -Force | Out-Null; Start-ScheduledTask -TaskName 'SAN-I USB Bridge'"
        $setupLines.Add("powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ""$psDbg"" >> C:\Windows\SAN_I\firstboot.log 2>&1")
        $setupLines.Add("if errorlevel 1 set TASK_OK=0")
    }
    # Ensure Pogo Dock driver binds even on UEFI builds predating ACPI\SANI000F (creates ROOT\MIDUARTPOGO fallback if SANI000F absent)
    $hasPogo = $false
    foreach ($d in $plan.drivers) {
        if ($d.name -eq "MID_UART_PogoDock") { $hasPogo = $true; break }
    }
    if ($hasPogo) {
        $pogoPs = Join-Path $WorkDir "Ensure-SanPogoNode.ps1"
        @"
`$ErrorActionPreference = 'SilentlyContinue'
`$hasAcpi = Get-PnpDevice | Where-Object { `$_.InstanceId -like 'ACPI\SANI000F*' }
`$hasRoot = Get-PnpDevice | Where-Object { `$_.InstanceId -like 'ROOT\HIDCLASS*' -or `$_.HardwareID -contains 'ROOT\MIDUARTPOGO' }
if (-not `$hasAcpi -and -not `$hasRoot) {
  Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SanRootDev {
  [StructLayout(LayoutKind.Sequential)]
  public struct SP_DEVINFO_DATA { public uint cbSize; public Guid ClassGuid; public uint DevInst; public IntPtr Reserved; }
  [DllImport("setupapi.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid ClassGuid, IntPtr hwndParent);
  [DllImport("setupapi.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern bool SetupDiCreateDeviceInfoW(IntPtr DeviceInfoSet, string DeviceName, ref Guid ClassGuid, string DeviceDescription, IntPtr hwndParent, uint CreationFlags, ref SP_DEVINFO_DATA DeviceInfoData);
  [DllImport("setupapi.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern bool SetupDiSetDeviceRegistryPropertyW(IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData, uint Property, byte[] PropertyBuffer, uint PropertyBufferSize);
  [DllImport("setupapi.dll", SetLastError=true)]
  public static extern bool SetupDiCallClassInstaller(uint InstallFunction, IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData);
  [DllImport("setupapi.dll", SetLastError=true)]
  public static extern bool SetupDiDestroyDeviceInfoList(IntPtr DeviceInfoSet);
  public static bool CreateRoot(string hidGuidStr, string hwid) {
    Guid g = new Guid(hidGuidStr);
    IntPtr set = SetupDiCreateDeviceInfoList(ref g, IntPtr.Zero);
    if (set == new IntPtr(-1)) return false;
    try {
      SP_DEVINFO_DATA d = new SP_DEVINFO_DATA();
      d.cbSize = (uint)Marshal.SizeOf(typeof(SP_DEVINFO_DATA));
      if (!SetupDiCreateDeviceInfoW(set, "HIDClass", ref g, null, IntPtr.Zero, 1, ref d)) return false;
      byte[] buf = System.Text.Encoding.Unicode.GetBytes(hwid + "\0\0");
      if (!SetupDiSetDeviceRegistryPropertyW(set, ref d, 1, buf, (uint)buf.Length)) return false;
      return SetupDiCallClassInstaller(0x19, set, ref d);
    } finally { SetupDiDestroyDeviceInfoList(set); }
  }
}
'@
  [SanRootDev]::CreateRoot('745a17a0-74d3-11d0-b6fe-00a0c90f57da', 'ROOT\MIDUARTPOGO') | Out-Null
  & pnputil.exe /scan-devices | Out-Null
}
"@ | Set-Content -LiteralPath $pogoPs -Encoding ASCII
        $setupLines.Add("if exist C:\Windows\SAN_I\Tools\Ensure-SanPogoNode.ps1 powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Windows\SAN_I\Tools\Ensure-SanPogoNode.ps1 >> C:\Windows\SAN_I\firstboot.log 2>&1")
    }
    # Stage default Landscape orientation helper (1920x1200 DMDO_270 matching Pogo dock bottom)
    $landPs = Join-Path $WorkDir "Set-SanLandscape.ps1"
    @"
`$ErrorActionPreference = 'SilentlyContinue'
`$marker = 'C:\Windows\SAN_I\landscape.done'
if (Test-Path -LiteralPath `$marker) { exit 0 }
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SanDispOrient {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct DEVMODEW {
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
    public ushort dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
    public uint dmFields;
    public int dmPositionX, dmPositionY;
    public uint dmDisplayOrientation, dmDisplayFixedOutput;
    public short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
    public ushort dmLogPixels;
    public uint dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
    public uint dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2;
    public uint dmPanningWidth, dmPanningHeight;
  }
  [DllImport("user32.dll", CharSet = CharSet.Unicode)]
  public static extern bool EnumDisplaySettingsW(string lpszDeviceName, int iModeNum, ref DEVMODEW lpDevMode);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)]
  public static extern int ChangeDisplaySettingsExW(string lpszDeviceName, ref DEVMODEW lpDevMode, IntPtr hwnd, uint dwflags, IntPtr lParam);
  public static int ApplyLandscape270() {
    DEVMODEW dm = new DEVMODEW();
    dm.dmSize = (ushort)Marshal.SizeOf(typeof(DEVMODEW));
    if (!EnumDisplaySettingsW(null, -1, ref dm)) return -100;
    if (dm.dmPelsWidth > dm.dmPelsHeight) return 0;
    uint w = dm.dmPelsWidth, h = dm.dmPelsHeight;
    dm.dmDisplayOrientation = 3; /* DMDO_270: Pogo dock at bottom, front camera at top */
    dm.dmPelsWidth = h;
    dm.dmPelsHeight = w;
    dm.dmFields = 0x00000080u | 0x00080000u | 0x00100000u; /* ORIENTATION | PELSWIDTH | PELSHEIGHT */
    return ChangeDisplaySettingsExW(null, ref dm, IntPtr.Zero, 0x00000001u | 0x00000008u, IntPtr.Zero); /* CDS_UPDATEREGISTRY | CDS_GLOBAL */
  }
}
'@
for (`$attempt = 0; `$attempt -lt 20; `$attempt++) {
  `$gpu = Get-PnpDevice -Class Display -Status OK | Where-Object { `$_.InstanceId -like 'ACPI\SANI0062*' }
  if (`$gpu) {
    Start-Sleep -Seconds 4
    `$rc = [SanDispOrient]::ApplyLandscape270()
    if (`$rc -eq 0) {
      'DONE' | Set-Content -LiteralPath `$marker -Encoding ASCII
      exit 0
    }
  }
  Start-Sleep -Seconds 2
}
"@ | Set-Content -LiteralPath $landPs -Encoding ASCII
    $setupLines.Add("if exist C:\Windows\SAN_I\Tools\Set-SanLandscape.ps1 (")
    $setupLines.Add("  reg add ""HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"" /v SAN_I_Landscape /t REG_SZ /d ""powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\Windows\SAN_I\Tools\Set-SanLandscape.ps1"" /f >> C:\Windows\SAN_I\firstboot.log 2>&1")
    $setupLines.Add("  start """" /b powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\Windows\SAN_I\Tools\Set-SanLandscape.ps1")
    $setupLines.Add(")")
    $setupLines.Add("if ""%TASK_OK%""==""1"" echo DONE > C:\Windows\SAN_I\firstboot.done")
    $setupLines | Set-Content -LiteralPath $setupCompleteOut -Encoding ASCII

    if ($EnableLocalAccountOobe) {
        @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="arm64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <OOBE>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
      </OOBE>
    </component>
  </settings>
</unattend>
"@ | Set-Content -LiteralPath $unattendOut -Encoding UTF8
    } elseif (Test-Path -LiteralPath $unattendOut) {
        Remove-Item -LiteralPath $unattendOut -Force -ErrorAction SilentlyContinue
    }

    # Write san_setup_wrapper.cmd & winpeshl.ini into boot.wim Index 2
    # Uses official Microsoft WinPE tools (diskpart + dism /Apply-Image + bcdboot + bcdedit)
    # so installation completes deterministically in ONE clean pass without setup.exe ignoring
    # /noreboot in WinPE, and works with ANY official unmodified Windows 11 ARM64 ISO!
    $sys32 = Join-Path $mountDir "Windows\System32"
    $allowUnsignedLine = if ($AllowUnsigned) { 'bcdedit /store "%ESP_DRV%\EFI\Microsoft\Boot\BCD" /set {default} nointegritychecks on' } else { "REM nointegritychecks not needed (all drivers test-signed)" }
    $wrapperCmd = @"
@echo off
setlocal enabledelayedexpansion
title RennsProject SAN I - Windows 11 ARM64 Installer
echo ============================================================================
echo  RennsProject SAN I Virtual Installer ($BoardLabel)
echo  Official Unmodified Windows 11 ARM64 (Image Index $ImageIndex)
echo ============================================================================
echo.
echo [1/8] Initializing WinPE hardware drivers ^(UFS storage, touch, battery^)...
wpeinit
echo       Waiting for SAN_INSTALL volume ^(\sources\install.wim or .esd^)...
set "INST_DRV="
set "INST_IMG="
for /L %%T in (1,1,15) do (
  if "!INST_IMG!"=="" (
    for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
      if exist "%%D:\sources\install.wim" (
        set "INST_DRV=%%D:"
        set "INST_IMG=%%D:\sources\install.wim"
      ) else if exist "%%D:\sources\install.esd" (
        set "INST_DRV=%%D:"
        set "INST_IMG=%%D:\sources\install.esd"
      )
    )
    if "!INST_IMG!"=="" ping -n 2 127.0.0.1 >nul
  )
)
echo       Installer Volume : %INST_DRV%
echo       Windows Image    : %INST_IMG%
if "%INST_IMG%"=="" (
  echo [ERROR] Could not locate \sources\install.wim or \sources\install.esd!
  goto :fail_shell
)

set "WIN_DRV="
for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
  if exist "%%D:\Windows\System32\config\SYSTEM" (
    if not exist "%%D:\sources\install.wim" (
      if not exist "%%D:\sources\install.esd" (
        set "WIN_DRV=%%D:"
      )
    )
  )
)

if not "%WIN_DRV%"=="" (
  echo [2/8] Existing Windows volume detected at %WIN_DRV% ^(skipping repartition/apply^).
  (
    echo select disk 0
    echo select partition 1
    echo assign letter=S noerr
  ) > X:\san_mount_esp.txt
  diskpart /s X:\san_mount_esp.txt
  goto :post_apply
)

echo.
echo [2/8] Partitioning unallocated space on Disk 0 ^(16 MiB MSR + NTFS Windows^)...
(
  echo select disk 0
  echo select partition 1
  echo assign letter=S noerr
  echo select disk 0
  echo create partition msr size=16
  echo create partition primary
  echo format quick fs=ntfs label="Windows"
  echo assign letter=W
) > X:\san_partition.txt
diskpart /s X:\san_partition.txt
if errorlevel 1 (
  echo [ERROR] diskpart failed! Check Disk 0 layout below.
  goto :fail_shell
)
if not exist "W:\" (
  echo [ERROR] Target Windows volume W:\ was not mounted after diskpart!
  goto :fail_shell
)
set "WIN_DRV=W:"

echo.
echo [3/8] Applying official unmodified Windows 11 ARM64 image ^(Index $ImageIndex^)...
echo       Source : %INST_IMG%
echo       Target : %WIN_DRV%\
dism /Apply-Image /ImageFile:"%INST_IMG%" /Index:$ImageIndex /ApplyDir:%WIN_DRV%\
if errorlevel 1 (
  echo [ERROR] dism /Apply-Image failed with exit code !ERRORLEVEL!
  goto :fail_shell
)

:post_apply
mkdir "%WIN_DRV%\Windows\Temp" >nul 2>&1

echo.
echo [4/8] Injecting declared ARM64 board drivers into %WIN_DRV%\ ...
if exist "%INST_DRV%\SAN_I\driver_infs.txt" (
  for /f "usebackq delims=" %%I in ("%INST_DRV%\SAN_I\driver_infs.txt") do (
    if exist "%INST_DRV%\%%I" (
      echo       + %%I
      dism /Image:%WIN_DRV%\ /ScratchDir:%WIN_DRV%\Windows\Temp /Add-Driver /Driver:"%INST_DRV%\%%I" /ForceUnsigned
      if errorlevel 1 echo       [WARN] dism returned !ERRORLEVEL! for %%I
    )
  )
) else if exist "%INST_DRV%\SAN_I\Drivers" (
  dism /Image:%WIN_DRV%\ /ScratchDir:%WIN_DRV%\Windows\Temp /Add-Driver /Driver:"%INST_DRV%\SAN_I\Drivers" /Recurse /ForceUnsigned
)

echo.
echo [5/8] Copying runtime firmware and companion tools into %WIN_DRV%\ ...
if exist "%INST_DRV%\SAN_I\Firmware" (
  xcopy /e /i /y "%INST_DRV%\SAN_I\Firmware\*" "%WIN_DRV%\"
)
if exist "%INST_DRV%\SAN_I\DebugUsb" (
  echo       + [DebugUSB] Installing P13UsbConsole.sys + p13usb.exe + mtkmdstat.exe
  mkdir "%WIN_DRV%\Windows\SAN_I\Tools" 2>nul
  copy /y "%INST_DRV%\SAN_I\DebugUsb\P13UsbConsole.sys" "%WIN_DRV%\Windows\System32\drivers\P13UsbConsole.sys"
  copy /y "%INST_DRV%\SAN_I\DebugUsb\p13usb.exe" "%WIN_DRV%\Windows\SAN_I\Tools\p13usb.exe"
  if exist "%INST_DRV%\SAN_I\DebugUsb\mtkmdstat.exe" copy /y "%INST_DRV%\SAN_I\DebugUsb\mtkmdstat.exe" "%WIN_DRV%\Windows\SAN_I\Tools\mtkmdstat.exe"
)

echo.
echo [6/8] Configuring offline test certificates, HVCI=0, SetupComplete & OOBE...
if exist "%INST_DRV%\SAN_I\san_offline_certs.reg" (
  reg load HKLM\SAN_OFFLINE_SW "%WIN_DRV%\Windows\System32\config\SOFTWARE"
  reg import "%INST_DRV%\SAN_I\san_offline_certs.reg"
  reg add "HKLM\SAN_OFFLINE_SW\Microsoft\Windows\CurrentVersion\RunOnce" /v SAN_I_FirstBoot /t REG_SZ /d "cmd.exe /c C:\Windows\Setup\Scripts\SetupComplete.cmd" /f
  reg unload HKLM\SAN_OFFLINE_SW
)
reg load HKLM\SAN_OFFLINE_SYS "%WIN_DRV%\Windows\System32\config\SYSTEM"
reg add "HKLM\SAN_OFFLINE_SYS\ControlSet001\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled /t REG_DWORD /d 0 /f
reg add "HKLM\SAN_OFFLINE_SYS\ControlSet001\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f
reg add "HKLM\SAN_OFFLINE_SYS\ControlSet001\Control\Power" /v HibernateEnabled /t REG_DWORD /d 0 /f
reg add "HKLM\SAN_OFFLINE_SYS\ControlSet001\Control\Power" /v HibernateEnabledDefault /t REG_DWORD /d 0 /f
reg add "HKLM\SAN_OFFLINE_SYS\ControlSet001\Services\WwanSvc" /v Start /t REG_DWORD /d 2 /f
reg unload HKLM\SAN_OFFLINE_SYS

mkdir "%WIN_DRV%\Windows\SAN_I\Certs" 2>nul
mkdir "%WIN_DRV%\Windows\SAN_I\Tools" 2>nul
mkdir "%WIN_DRV%\Windows\Setup\Scripts" 2>nul
if exist "%INST_DRV%\SAN_I\Certs\*.cer" copy /y "%INST_DRV%\SAN_I\Certs\*.cer" "%WIN_DRV%\Windows\SAN_I\Certs\" >nul 2>&1
if exist "%INST_DRV%\SAN_I\SetupComplete.cmd" copy /y "%INST_DRV%\SAN_I\SetupComplete.cmd" "%WIN_DRV%\Windows\Setup\Scripts\SetupComplete.cmd" >nul 2>&1
if exist "%INST_DRV%\SAN_I\Ensure-SanPogoNode.ps1" copy /y "%INST_DRV%\SAN_I\Ensure-SanPogoNode.ps1" "%WIN_DRV%\Windows\SAN_I\Tools\Ensure-SanPogoNode.ps1" >nul 2>&1
if exist "%INST_DRV%\SAN_I\Set-SanLandscape.ps1" copy /y "%INST_DRV%\SAN_I\Set-SanLandscape.ps1" "%WIN_DRV%\Windows\SAN_I\Tools\Set-SanLandscape.ps1" >nul 2>&1
if exist "%INST_DRV%\SAN_I\Unattend.xml" (
  mkdir "%WIN_DRV%\Windows\Panther" 2>nul
  copy /y "%INST_DRV%\SAN_I\Unattend.xml" "%WIN_DRV%\Windows\Panther\Unattend.xml" >nul 2>&1
)

echo.
echo [7/8] Installing UEFI Boot Manager ^(bcdboot^) & enabling Target Test Mode...
set "ESP_DRV="
if exist "S:\EFI\Boot\bootaa64.efi" set "ESP_DRV=S:"
if "%ESP_DRV%"=="" (
  mountvol S: /S >nul 2>&1
  if exist "S:\EFI" set "ESP_DRV=S:"
)
if "%ESP_DRV%"=="" (
  echo [ERROR] Could not mount SAN_ESP partition as S:!
  goto :fail_shell
)
attrib -h -s -r "%ESP_DRV%\EFI\Microsoft\Boot\BCD" >nul 2>&1
attrib -h -s -r "%ESP_DRV%\EFI\Microsoft\Boot\BCD.LOG*" >nul 2>&1
del /f /q "%ESP_DRV%\EFI\Microsoft\Boot\BCD.winpe" >nul 2>&1
ren "%ESP_DRV%\EFI\Microsoft\Boot\BCD" BCD.winpe >nul 2>&1
del /f /q "%ESP_DRV%\EFI\Microsoft\Boot\BCD.LOG*" >nul 2>&1

bcdboot "%WIN_DRV%\Windows" /s %ESP_DRV% /f UEFI
if errorlevel 1 (
  echo [ERROR] bcdboot failed with exit code !ERRORLEVEL!
  goto :fail_shell
)
bcdedit /store "%ESP_DRV%\EFI\Microsoft\Boot\BCD" /set {default} testsigning on
if errorlevel 1 (
  echo [ERROR] bcdedit testsigning on ^(default^) failed!
  goto :fail_shell
)
bcdedit /store "%ESP_DRV%\EFI\Microsoft\Boot\BCD" /set {bootmgr} testsigning on
bcdedit /store "%ESP_DRV%\EFI\Microsoft\Boot\BCD" /set {default} bootmenupolicy legacy
bcdedit /store "%ESP_DRV%\EFI\Microsoft\Boot\BCD" /set {default} recoveryenabled no
$allowUnsignedLine

echo.
echo [8/8] Verifying target BCD Test Mode:
bcdedit /store "%ESP_DRV%\EFI\Microsoft\Boot\BCD" /enum {default} | findstr /i "description device osdevice testsigning"
echo.
echo ============================================================================
echo  [OK] Windows 11 ARM64 installation completed cleanly!
echo       Rebooting into installed Windows 11 ARM64 in 5 seconds...
echo ============================================================================
ping -n 6 127.0.0.1 >nul
wpeutil reboot
exit /b 0

:fail_shell
echo.
echo [SAN I] Installation halted due to an error above.
echo [SAN I] Dropping to WinPE command prompt ^(run `wpeutil reboot` to restart^).
cmd.exe
exit /b 1
"@
    $wrapperCmd | Set-Content -LiteralPath (Join-Path $sys32 "san_setup_wrapper.cmd") -Encoding ASCII

    # Copy target ISO's ei.cfg / pid.txt into boot.wim X:\sources\ so cross-edition/Eval
    # install.wim matches the exact Channel (e.g. Eval vs Retail) for License Terms lookup.
    foreach ($metaFile in @("ei.cfg", "pid.txt")) {
        $srcMeta = Join-Path $IsoRoot ("sources\" + $metaFile)
        if (Test-Path -LiteralPath $srcMeta) {
            Copy-Item -LiteralPath $srcMeta -Destination (Join-Path $mountDir ("sources\" + $metaFile)) -Force
            Write-Host "      + Copied ISO sources\$metaFile into boot.wim X:\sources\" -ForegroundColor Green
        }
    }

    # CRITICAL: Official Microsoft boot.wim Index 2 includes X:\setup.exe at root.
    # winpeshl.exe checks X:\setup.exe BEFORE winpeshl.ini and completely ignores
    # winpeshl.ini (skipping wpeinit & our post-Setup wrapper!) if X:\setup.exe exists.
    $rootSetup = Join-Path $mountDir "setup.exe"
    if (Test-Path -LiteralPath $rootSetup) {
        Write-Host "      Renaming root X:\setup.exe -> setup_orig.exe so winpeshl.exe executes winpeshl.ini + wpeinit" -ForegroundColor Yellow
        Rename-Item -LiteralPath $rootSetup -NewName "setup_orig.exe" -Force
    }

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
