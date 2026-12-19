param(
  [Parameter(Mandatory = $true)][string]$AosintApiKey,
  [Parameter(Mandatory = $true)][string]$TargetUrl,
  [string]$AuthToken = "",
  [ValidateSet("None", "Splunk", "Bearer", "X-API-Key")][string]$AuthScheme = "None",
  [ValidateSet("RawJson", "SplunkHec")][string]$PayloadFormat = "RawJson",
  [string]$SourceType = "aosint:observable",
  [string]$Index = "",
  [string]$AosintBaseUrl = "https://asosint.eds-360.com",
  [int]$MinConfidence = 80,
  [int]$Limit = 50,
  [switch]$OnlyWatchlistMatches
)

$aosintHeaders = @{
  "X-API-Key" = $AosintApiKey
  "Accept"    = "application/json"
}

$uri = "$AosintBaseUrl/api/v1/observables?minConfidence=$MinConfidence&limit=$Limit&offset=0"
$resp = Invoke-RestMethod -Method Get -Uri $uri -Headers $aosintHeaders
$items = if ($resp.items) { @($resp.items) } else { @() }

if ($OnlyWatchlistMatches) {
  $items = @($items | Where-Object { $_.tags -contains "watchlist-match" })
}

if ($items.Count -eq 0) {
  Write-Host "[-] No matching observables to push."
  exit 0
}

$outHeaders = @{ "Content-Type" = "application/json" }
if ($AuthToken) {
  switch ($AuthScheme) {
    "Splunk"    { $outHeaders["Authorization"] = "Splunk $AuthToken" }
    "Bearer"    { $outHeaders["Authorization"] = "Bearer $AuthToken" }
    "X-API-Key" { $outHeaders["X-API-Key"] = $AuthToken }
  }
}

if ($PayloadFormat -eq "SplunkHec") {
  $lines = foreach ($item in $items) {
    $epoch = try { [math]::Round(([datetimeoffset]$item.last_seen).ToUnixTimeMilliseconds() / 1000.0, 3) } catch { [double][DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
    $envelope = [ordered]@{
      time       = $epoch
      host       = "aosint"
      source     = "aosint:$($item.source)"
      sourcetype = $SourceType
      event      = $item
    }
    if ($Index) { $envelope["index"] = $Index }
    $envelope | ConvertTo-Json -Depth 8 -Compress
  }
  $body = ($lines -join "`n")
} else {
  $body = ($items | ForEach-Object { $_ | ConvertTo-Json -Depth 8 -Compress }) -join "`n"
}

$res = Invoke-WebRequest -Method Post -Uri $TargetUrl -Headers $outHeaders -Body $body -UseBasicParsing
Write-Host "[+] Pushed $($items.Count) observables ($PayloadFormat) to $TargetUrl (HTTP $($res.StatusCode))."
