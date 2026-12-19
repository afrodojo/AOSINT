param(
  [Parameter(Mandatory = $true)][string]$AosintApiKey,
  [Parameter(Mandatory = $true)][string]$TenableApiUrl,
  [Parameter(Mandatory = $true)][string]$AccessKey,
  [Parameter(Mandatory = $true)][string]$SecretKey,
  [string]$AosintBaseUrl = "https://asosint.eds-360.com",
  [int]$MinConfidence = 80,
  [string]$OutJson = ".\scripts\nessus-correlation.json"
)

$aosintResp = Invoke-RestMethod -Method Get -Uri "$AosintBaseUrl/api/v1/observables?minConfidence=$MinConfidence&limit=100&offset=0" -Headers @{ "X-API-Key" = $AosintApiKey }
$observables = if ($aosintResp.items) { @($aosintResp.items) } else { @() }

$tenableHeaders = @{
  "X-ApiKeys" = "accessKey=$AccessKey; secretKey=$SecretKey"
  "Accept"    = "application/json"
}

$tenableData = Invoke-RestMethod -Method Get -Uri $TenableApiUrl -Headers $tenableHeaders
$tenableText = ($tenableData | ConvertTo-Json -Depth 10 -Compress).ToLower()

$overlaps = foreach ($obs in $observables) {
  $ind = ([string]$obs.indicator).ToLower()
  if ($ind -and $tenableText.Contains($ind)) {
    [pscustomobject]@{
      indicator  = $obs.indicator
      type       = $obs.type
      source     = $obs.source
      confidence = $obs.confidence
      tags       = ($obs.tags -join ", ")
    }
  }
}

$result = [pscustomobject]@{
  checked_at        = (Get-Date).ToUniversalTime().ToString("o")
  observables_count = $observables.Count
  overlaps_count    = @($overlaps).Count
  overlaps          = @($overlaps)
}

$result | ConvertTo-Json -Depth 8 | Set-Content -Path $OutJson -Encoding utf8
Write-Host "[+] Checked $($observables.Count) observables against Nessus/Tenable -> $($result.overlaps_count) overlaps ($OutJson)."
