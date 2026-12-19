param(
  [Parameter(Mandatory = $true)][string]$AosintApiKey,
  [Parameter(Mandatory = $true)][string]$HecRawUrl,
  [Parameter(Mandatory = $true)][string]$HecToken,
  [string]$AosintBaseUrl = "https://asosint.eds-360.com",
  [int]$MinConfidence = 80,
  [int]$Limit = 50
)

if (-not $HecRawUrl.EndsWith("/raw")) {
  Write-Warning "HecRawUrl does not end with /raw; ensure your endpoint matches your CrowdStrike HEC connector mode."
}

$aosintHeaders = @{ "X-API-Key" = $AosintApiKey; "Accept" = "application/json" }
$uri = "$AosintBaseUrl/api/v1/observables?minConfidence=$MinConfidence&limit=$Limit&offset=0"
$resp = Invoke-RestMethod -Method Get -Uri $uri -Headers $aosintHeaders
$items = if ($resp.items) { @($resp.items) } else { @() }

if ($items.Count -eq 0) {
  Write-Host "[-] No observables returned to forward."
  exit 0
}

# Line-delimited raw JSON for CrowdStrike HEC /raw endpoint
$ndjsonBody = ($items | ForEach-Object { $_ | ConvertTo-Json -Depth 8 -Compress }) -join "`n"

$hecHeaders = @{
  "Authorization" = "Bearer $HecToken"
  "Content-Type"  = "application/json"
}

$hecRes = Invoke-WebRequest -Method Post -Uri $HecRawUrl -Headers $hecHeaders -Body $ndjsonBody -UseBasicParsing
Write-Host "[+] Sent $($items.Count) observables to CrowdStrike HEC (HTTP $($hecRes.StatusCode))."
