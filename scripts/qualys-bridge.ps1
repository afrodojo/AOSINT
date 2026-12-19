param(
  [Parameter(Mandatory = $true)][ValidateSet("PullEndpoint", "PushWebhook")][string]$Mode,
  [Parameter(Mandatory = $true)][string]$TargetUrl,
  [string]$Username = "",
  [string]$Password = "",
  [string]$BearerToken = "",
  [string]$AosintApiKey = "",
  [string]$AosintBaseUrl = "https://asosint.eds-360.com",
  [int]$MinConfidence = 80,
  [int]$Limit = 50,
  [string]$OutJson = ".\scripts\qualys-response.json"
)

$headers = @{
  "Accept"       = "application/json"
  "Content-Type" = "application/json"
  "X-Requested-With" = "AOSINT-Bridge"
}

if ($BearerToken) {
  $headers["Authorization"] = "Bearer $BearerToken"
} elseif ($Username -and $Password) {
  $pair = "$Username`:$Password"
  $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pair))
  $headers["Authorization"] = "Basic $b64"
}

if ($Mode -eq "PullEndpoint") {
  $data = Invoke-RestMethod -Method Get -Uri $TargetUrl -Headers $headers
  $data | ConvertTo-Json -Depth 8 | Set-Content -Path $OutJson -Encoding utf8
  Write-Host "[+] Pulled Qualys API response -> $OutJson"
} else {
  if (-not $AosintApiKey) {
    throw "AosintApiKey is required when Mode is PushWebhook."
  }
  $aosintResp = Invoke-RestMethod -Method Get -Uri "$AosintBaseUrl/api/v1/observables?minConfidence=$MinConfidence&limit=$Limit&offset=0" -Headers @{ "X-API-Key" = $AosintApiKey }
  $items = if ($aosintResp.items) { @($aosintResp.items) } else { @() }
  $payload = @{
    source      = "aosint"
    pushed_at   = (Get-Date).ToUniversalTime().ToString("o")
    count       = $items.Count
    observables = $items
  } | ConvertTo-Json -Depth 8

  $res = Invoke-WebRequest -Method Post -Uri $TargetUrl -Headers $headers -Body $payload -UseBasicParsing
  Write-Host "[+] Pushed $($items.Count) observables to Qualys/bridge endpoint (HTTP $($res.StatusCode))."
}
