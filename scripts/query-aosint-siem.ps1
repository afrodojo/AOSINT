param(
  [Parameter(Mandatory = $true)][string]$ApiKey,
  [string]$BaseUrl = "https://asosint.eds-360.com",
  [int]$MinConfidence = 80,
  [int]$PageSize = 50,
  [int]$MaxPages = 5,
  [string]$OutJson = ".\scripts\observables-export.json"
)

$headers = @{ "X-API-Key" = $ApiKey; "Accept" = "application/json" }
$allItems = @()

for ($page = 0; $page -lt $MaxPages; $page++) {
  $offset = $page * $PageSize
  $uri = "$BaseUrl/api/v1/observables?minConfidence=$MinConfidence&limit=$PageSize&offset=$offset"
  $resp = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers
  $items = if ($resp.items) { @($resp.items) } else { @() }
  $allItems += $items
  if ($items.Count -lt $PageSize) { break }
}

$watchlistHits = @($allItems | Where-Object { $_.tags -contains "watchlist-match" })
$byType = $allItems | Group-Object -Property type | Select-Object Name, Count

$allItems | ConvertTo-Json -Depth 8 | Set-Content -Path $OutJson -Encoding utf8

Write-Host "[+] Exported $($allItems.Count) observables (minConfidence=$MinConfidence) to $OutJson"
Write-Host "[+] Watchlist matches: $($watchlistHits.Count)"
$byType | Format-Table -AutoSize
