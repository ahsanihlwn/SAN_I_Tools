# SPDX-License-Identifier: BSD-2-Clause-Patent
# ==============================================================================
# SAN_I_Tools — Driver Signature Auditor & Public .cer Extractor (Read-Only)
#
# Audits Authenticode signatures across FINAL_DRIVER .sys/.cat binaries and
# optionally exports ONLY public X.509 DER certificates (.cer) — NEVER private
# keys (.pfx) — for offline injection into target Windows Root/TrustedPublisher.
# ==============================================================================
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ManifestFile,

    [string]$ExportCertDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$entries = Get-Content -LiteralPath $ManifestFile -Raw -Encoding UTF8 | ConvertFrom-Json
if ($entries -isnot [System.Array]) {
    $entries = @($entries)
}

$certMap = @{}
$unsignedFiles = New-Object System.Collections.Generic.List[object]
$whqlCount = 0
$testSignedCount = 0
$auditedCount = 0

if ($ExportCertDir -and -not (Test-Path -LiteralPath $ExportCertDir)) {
    New-Item -ItemType Directory -Path $ExportCertDir -Force | Out-Null
}

foreach ($item in $entries) {
    $p = [string]$item.path
    if (-not (Test-Path -LiteralPath $p)) {
        continue
    }
    $auditedCount++
    $sig = Get-AuthenticodeSignature -LiteralPath $p
    if ($null -eq $sig.SignerCertificate) {
        $unsignedFiles.Add([PSCustomObject]@{
            driver = [string]$item.driver
            stage  = [string]$item.stage
            file   = [System.IO.Path]::GetFileName($p)
            path   = $p
            status = [string]$sig.Status
        })
        continue
    }

    $cert = $sig.SignerCertificate
    $thumb = $cert.Thumbprint.ToUpperInvariant()

    if ($sig.Status -eq "Valid") {
        $whqlCount++
    } else {
        $testSignedCount++
    }

    if (-not $certMap.ContainsKey($thumb)) {
        $cerOut = ""
        if ($ExportCertDir) {
            $cerOut = Join-Path $ExportCertDir ("san_test_" + $thumb + ".cer")
            [System.IO.File]::WriteAllBytes($cerOut, $cert.RawData)
        }
        $certMap[$thumb] = [PSCustomObject]@{
            thumbprint = $thumb
            subject    = $cert.Subject
            issuer     = $cert.Issuer
            not_before = $cert.NotBefore.ToUniversalTime().ToString("o")
            not_after  = $cert.NotAfter.ToUniversalTime().ToString("o")
            self_signed = ($cert.Subject -eq $cert.Issuer)
            status     = [string]$sig.Status
            cer_path   = $cerOut
            file_count = 1
        }
    } else {
        $certMap[$thumb].file_count++
    }
}

$certList = @()
foreach ($k in ($certMap.Keys | Sort-Object)) {
    $certList += $certMap[$k]
}

$result = [ordered]@{
    audited_files      = $auditedCount
    whql_trusted_count = $whqlCount
    test_signed_count  = $testSignedCount
    unsigned_files     = @($unsignedFiles.ToArray())
    certificates       = $certList
}

$result | ConvertTo-Json -Depth 5
