param(
  [Parameter(Mandatory = $true)][string]$ApiKey,
  [Parameter(Mandatory = $true)][string]$Query,
  [string]$BaseUrl = "https://asosint.eds-360.com",
  [int]$Limit = 100
)

$headers = @{ "X-API-Key" = $ApiKey; "Accept" = "application/json" }
$uri = "$BaseUrl/api/v1/observables?limit=$Limit&offset=0"
$resp = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers
$items = if ($resp.items) { @($resp.items) } else { @() }
$needle = $Query.Trim().ToLower()

$matches = $items | Where-Object {
  $blob = ($_ | ConvertTo-Json -Depth 6 -Compress).ToLower()
  $blob.Contains($needle)
}

Write-Host "[*] Pivot query: '$Query' | Matches: $($matches.Count)"
$matches | Select-Object `
  type,
  source,
  confidence,
  sighting_count,
  last_seen,
  indicator,
  @{Name="actor";Expression={$_.actor ?? $_.metadata.actor}},
  @{Name="sector";Expression={$_.metadata.sector}},
  @{Name="tags";Expression={($_.tags -join ", ")}} | Format-Table -Wrap -AutoSize
