param(
  [Parameter(Mandatory = $true)][string]$FilePath,
  [string]$IncidentId = "INC-2026-104",
  [string]$CollectedBy = "SOC Analyst",
  [string]$Notes = "Chain-of-custody artifact record",
  [string]$OutJson = ".\scripts\evidence-manifest.json"
)

if (-not (Test-Path $FilePath)) {
  throw "Artifact file not found: $FilePath"
}

$hashObj = Get-FileHash -Path $FilePath -Algorithm SHA256
$fileInfo = Get-Item -Path $FilePath

$record = [pscustomobject]@{
  evidence_id   = "EVD-" + (Get-Date -Format "yyyyMMddHHmmss")
  incident_id   = $IncidentId
  file_name     = $fileInfo.Name
  full_path     = $fileInfo.FullName
  size_bytes    = $fileInfo.Length
  sha256        = $hashObj.Hash.ToLower()
  collected_by  = $CollectedBy
  collected_utc = (Get-Date).ToUniversalTime().ToString("o")
  notes         = $Notes
}

$existing = @()
if (Test-Path $OutJson) {
  try {
    $parsed = Get-Content -Path $OutJson -Raw | ConvertFrom-Json
    if ($parsed) { $existing = @($parsed) }
  } catch {
    $existing = @()
  }
}

$updated = @($existing) + $record
$updated | ConvertTo-Json -Depth 6 | Set-Content -Path $OutJson -Encoding utf8

Write-Host "[+] Recorded evidence $($record.evidence_id) ($($record.file_name))"
Write-Host "    SHA-256: $($record.sha256)"
Write-Host "    Manifest: $OutJson"
