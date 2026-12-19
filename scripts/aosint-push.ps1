param(
  [Parameter(Mandatory = $true)][string]$AosintApiKey,
  [Parameter(Mandatory = $true)][string]$TargetUrl,
  [ValidateSet("RawJson", "Ndjson", "SplunkHec", "SentinelLogs")][string]$Mode = "Ndjson",
  [ValidateSet("None", "Splunk", "Bearer", "X-API-Key", "Basic")][string]$AuthScheme = "Bearer",
  [string]$AuthToken = "",
  [string]$BasicUser = "",
  [string]$BasicPass = "",
  # Azure Entra ID options when Mode = SentinelLogs
  [string]$TenantId = "",
  [string]$ClientId = "",
  [string]$ClientSecret = "",
  # Splunk HEC options when Mode = SplunkHec
  [string]$SplunkSourceType = "aosint:observable",
  [string]$SplunkIndex = "",
  # Optional extra headers (e.g. @{ "x-custom-key" = "123" })
  [hashtable]$ExtraHeaders = @{},
  # AOSINT pull filter options
  [string]$AosintBaseUrl = "https://asosint.eds-360.com",
  [int]$MinConfidence = 80,
  [int]$Limit = 100,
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

$reqHeaders = @{ "Content-Type" = "application/json" }
foreach ($k in $ExtraHeaders.Keys) {
  $reqHeaders[$k] = $ExtraHeaders[$k]
}

if ($Mode -eq "SentinelLogs") {
  if (-not $TenantId -or -not $ClientId -or -not $ClientSecret) {
    throw "SentinelLogs requires -TenantId, -ClientId, and -ClientSecret."
  }
  $tokenUri = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token"
  $tokenBody = @{
    client_id     = $ClientId
    client_secret = $ClientSecret
    scope         = "https://monitor.azure.com/.default"
    grant_type    = "client_credentials"
  }
  $tokenResp = Invoke-RestMethod -Method Post -Uri $tokenUri -Body $tokenBody -ContentType "application/x-www-form-urlencoded"
  $reqHeaders["Authorization"] = "Bearer $($tokenResp.access_token)"

  $sentinelRows = foreach ($item in $items) {
    $ts = if ($item.last_seen) { [string]$item.last_seen } else { (Get-Date).ToUniversalTime().ToString("o") }
    [ordered]@{
      TimeGenerated = $ts
      ObservableId  = [string]$item.id
      Indicator     = [string]$item.indicator
      Type          = [string]$item.type
      Source        = [string]$item.source
      Confidence    = [int]$item.confidence
      Actor         = [string]($item.actor ?? $item.metadata.actor ?? "")
      Sector        = [string]($item.metadata.sector ?? "")
      Tags          = ($item.tags -join ",")
      RawJson       = ($item | ConvertTo-Json -Depth 6 -Compress)
    }
  }
  $body = @($sentinelRows) | ConvertTo-Json -Depth 6
} elseif ($Mode -eq "SplunkHec") {
  if ($AuthToken) { $reqHeaders["Authorization"] = "Splunk $AuthToken" }
  $lines = foreach ($item in $items) {
    $epoch = try { [math]::Round(([datetimeoffset]$item.last_seen).ToUnixTimeMilliseconds() / 1000.0, 3) } catch { [double][DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
    $envObj = [ordered]@{
      time       = $epoch
      host       = "aosint"
      source     = "aosint:$($item.source)"
      sourcetype = $SplunkSourceType
      event      = $item
    }
    if ($SplunkIndex) { $envObj["index"] = $SplunkIndex }
    $envObj | ConvertTo-Json -Depth 8 -Compress
  }
  $body = ($lines -join "`n")
} else {
  switch ($AuthScheme) {
    "Splunk"    { if ($AuthToken) { $reqHeaders["Authorization"] = "Splunk $AuthToken" } }
    "Bearer"    { if ($AuthToken) { $reqHeaders["Authorization"] = "Bearer $AuthToken" } }
    "X-API-Key" { if ($AuthToken) { $reqHeaders["X-API-Key"] = $AuthToken } }
    "Basic"     {
      $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$BasicUser`:$BasicPass"))
      $reqHeaders["Authorization"] = "Basic $b64"
    }
    "None"      {}
  }

  if ($Mode -eq "RawJson") {
    $body = @{
      source      = "aosint"
      pushed_at   = (Get-Date).ToUniversalTime().ToString("o")
      count       = $items.Count
      observables = $items
    } | ConvertTo-Json -Depth 8
  } else {
    $body = ($items | ForEach-Object { $_ | ConvertTo-Json -Depth 8 -Compress }) -join "`n"
  }
}

$res = Invoke-WebRequest -Method Post -Uri $TargetUrl -Headers $reqHeaders -Body $body -UseBasicParsing
Write-Host "[+] Pushed $($items.Count) observables ($Mode) -> $TargetUrl (HTTP $($res.StatusCode))."
