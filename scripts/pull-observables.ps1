param(
  [Parameter(Mandatory = $true)][string]$ApiKey,
  [string]$BaseUrl = "https://asosint.eds-360.com",
  [int]$MinConfidence = 80,
  [string]$Tag = "",
  [string]$Type = "",
  [int]$PageSize = 50,
  [int]$MaxPages = 10,
  [string]$OutJson = ".\scripts\aosint-pull.json",
  [string]$OutCsv = ""
)

$headers = @{
  "X-API-Key" = $ApiKey
  "Accept"    = "application/json"
}

$allItems = @()

for ($page = 0; $page -lt $MaxPages; $page++) {
  $offset = $page * $PageSize
  $qs = @("minConfidence=$MinConfidence", "limit=$PageSize", "offset=$offset")
  if ($Tag)  { $qs += "tag=$([uri]::EscapeDataString($Tag))" }
  if ($Type) { $qs += "type=$([uri]::EscapeDataString($Type))" }

  $uri = "$BaseUrl/api/v1/observables?" + ($qs -join "&")
  $resp = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers
  $items = if ($resp.items) { @($resp.items) } else { @() }
  $allItems += $items

  if ($items.Count -lt $PageSize) { break }
}

$allItems | ConvertTo-Json -Depth 8 | Set-Content -Path $OutJson -Encoding utf8
Write-Host "[+] Pulled $($allItems.Count) observables -> $OutJson"

if ($OutCsv) {
  $allItems | Select-Object `
    id, type, source, confidence, sighting_count, first_seen, last_seen, indicator,
    @{Name="actor";Expression={$_.actor ?? $_.metadata.actor}},
    @{Name="sector";Expression={$_.metadata.sector}},
    @{Name="tags";Expression={($_.tags -join ";")}} |
    Export-Csv -Path $OutCsv -NoTypeInformation -Encoding utf8
  Write-Host "[+] Exported CSV summary -> $OutCsv"
}
