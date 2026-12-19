param(
  [Parameter(Mandatory = $true)][string]$ApiKey,
  [string]$BaseUrl = "https://asosint.eds-360.com",
  [int]$MinConfidence = 80,
  [string]$Tag = "",
  [string]$Type = "",
  [string]$Source = "",
  [switch]$OnlyWatchlistMatches,
  [int]$PageSize = 50,
  [int]$MaxPages = 10,
  [ValidateSet("Json", "Ndjson", "Csv")][string]$Format = "Json",
  [string]$OutFile = ".\scripts\aosint-pulled.json"
)

$headers = @{
  "X-API-Key" = $ApiKey
  "Accept"    = "application/json"
}

$allItems = @()

for ($page = 0; $page -lt $MaxPages; $page++) {
  $offset = $page * $PageSize
  $qs = @("minConfidence=$MinConfidence", "limit=$PageSize", "offset=$offset")
  if ($Tag)    { $qs += "tag=$([uri]::EscapeDataString($Tag))" }
  if ($Type)   { $qs += "type=$([uri]::EscapeDataString($Type))" }
  if ($Source) { $qs += "source=$([uri]::EscapeDataString($Source))" }

  $uri = "$BaseUrl/api/v1/observables?" + ($qs -join "&")
  $resp = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers
  $items = if ($resp.items) { @($resp.items) } else { @() }
  $allItems += $items

  if ($items.Count -lt $PageSize) { break }
}

if ($OnlyWatchlistMatches) {
  $allItems = @($allItems | Where-Object { $_.tags -contains "watchlist-match" })
}

switch ($Format) {
  "Json" {
    $allItems | ConvertTo-Json -Depth 10 | Set-Content -Path $OutFile -Encoding utf8
  }
  "Ndjson" {
    ($allItems | ForEach-Object { $_ | ConvertTo-Json -Depth 10 -Compress }) | Set-Content -Path $OutFile -Encoding utf8
  }
  "Csv" {
    $allItems | Select-Object `
      id, type, source, confidence, sighting_count, first_seen, last_seen, indicator,
      @{Name="actor";Expression={$_.actor ?? $_.metadata.actor}},
      @{Name="sector";Expression={$_.metadata.sector}},
      @{Name="tags";Expression={($_.tags -join ";")}} |
      Export-Csv -Path $OutFile -NoTypeInformation -Encoding utf8
  }
}

Write-Host "[+] Pulled $($allItems.Count) observables ($Format) -> $OutFile"
