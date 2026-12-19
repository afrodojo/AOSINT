param(
  [Parameter(Mandatory = $true)][string]$ApiKey,
  [string]$BaseUrl = "https://aosint.asaad-morman.workers.dev",
  [string]$BundlePath = ".\scripts\taxii-hunt-bundle.json",
  [string]$FallbackIncidentId = "INC-2026-104",
  [string]$CollectedBy = "Antigravity / SOC Pipeline",
  [switch]$IngestAll,
  [switch]$DryRun,
  [string]$OutReport = ".\scripts\taxii-correlation-report.json"
)

if (-not (Test-Path $BundlePath)) {
  throw "TAXII bundle not found at: $BundlePath"
}

function Get-Sha256Hex([string]$Text) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $hashBytes = $sha.ComputeHash($bytes)
    return ([System.BitConverter]::ToString($hashBytes) -replace "-", "").ToLower()
  } finally {
    $sha.Dispose()
  }
}

$headers = @{
  "X-API-Key"    = $ApiKey
  "Content-Type" = "application/json"
  "Accept"       = "application/json"
}

$bundleRaw = Get-Content -Path $BundlePath -Raw -Encoding utf8
$bundle = $bundleRaw | ConvertFrom-Json
$objects = if ($bundle.objects) { @($bundle.objects) } else { @() }

$incResp = Invoke-RestMethod -Method Get -Uri "$BaseUrl/api/v1/investigations/incidents" -Headers $headers -TimeoutSec 20
$incidents = if ($incResp.items) { @($incResp.items) } else { @() }

$matches = @()
$ingested = @()

foreach ($obj in $objects) {
  $ind = ([string]$obj.indicator_defanged).ToLower()
  $stixId = ([string]$obj.stix_id).ToLower()
  $labelsText = ((@($obj.labels) -join " ")).ToLower()

  $matchedIncidents = foreach ($inc in $incidents) {
    $incIndicators = @($inc.linkedIndicators) | ForEach-Object { ([string]$_).ToLower() }
    $aptText = ([string]$inc.aptGroup).ToLower()
    $titleText = ([string]$inc.title).ToLower()

    $hit = $false
    if ($ind) {
      foreach ($targetIoc in $incIndicators) {
        if ($targetIoc -and ($ind.Contains($targetIoc) -or $targetIoc.Contains($ind))) {
          $hit = $true
          break
        }
      }
    }
    if (-not $hit -and $aptText -and $aptText -ne "unassigned") {
      $aptTokens = ($aptText -split '[/,\s-]+') | Where-Object { $_.Length -ge 4 }
      foreach ($tok in $aptTokens) {
        if (($ind -and $ind.Contains($tok)) -or ($labelsText -and $labelsText.Contains($tok)) -or ($titleText -and $titleText.Contains($tok))) {
          $hit = $true
          break
        }
      }
    }
    if (-not $hit -and $stixId -and ($incIndicators -contains $stixId)) {
      $hit = $true
    }

    if ($hit) { $inc }
  }

  $targetIncIds = @($matchedIncidents | ForEach-Object { [string]$_.id } | Select-Object -Unique)
  if ($targetIncIds.Count -eq 0 -and $IngestAll) {
    $targetIncIds = @($FallbackIncidentId)
  }

  if ($targetIncIds.Count -gt 0) {
    $matches += [pscustomobject]@{
      stix_id            = $obj.stix_id
      stix_type          = $obj.stix_type
      provenance         = $obj.provenance
      indicator_defanged = $obj.indicator_defanged
      matched_incidents  = $targetIncIds
    }

    $canonicalJson = $obj | ConvertTo-Json -Depth 10 -Compress
    $sha256 = Get-Sha256Hex $canonicalJson
    $safeName = (($obj.stix_id -replace '[^a-zA-Z0-9._-]', '_') + ".json")

    foreach ($incId in $targetIncIds) {
      $evPayload = @{
        incidentId   = $incId
        artifactName = $safeName
        kind         = "STIX/$($obj.stix_type)"
        sha256       = $sha256
        collectedBy  = $CollectedBy
        custodyNote  = "Provenance=$($obj.provenance) | Indicator=$($obj.indicator_defanged) | Labels=$((@($obj.labels) -join ','))"
      } | ConvertTo-Json -Depth 6

      if (-not $DryRun) {
        $evRes = Invoke-RestMethod `
          -Method Post `
          -Uri "$BaseUrl/api/v1/investigations/evidence" `
          -Headers $headers `
          -Body $evPayload `
          -TimeoutSec 20
        $ingested += $evRes.item
      } else {
        $ingested += ($evPayload | ConvertFrom-Json)
      }
    }
  }
}

$report = [pscustomobject]@{
  owner           = "Emerging Defense Solutions"
  checked_utc     = (Get-Date).ToUniversalTime().ToString("o")
  bundle_path     = $BundlePath
  total_objects   = $objects.Count
  matched_count   = $matches.Count
  ingested_count  = $ingested.Count
  dry_run         = [bool]$DryRun
  matches         = $matches
  evidence_logged = $ingested
}

$report | ConvertTo-Json -Depth 8 | Set-Content -Path $OutReport -Encoding utf8
Write-Host "[+] TAXII objects: $($objects.Count) | Matched: $($matches.Count) | Evidence records: $($ingested.Count) -> $OutReport"
