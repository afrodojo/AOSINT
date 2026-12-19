param(
  [string[]]$OpenFeedUrls = @(),
  [string[]]$ClosedFeedUrls = @(),
  [string]$ClosedFeedApiKey = "",
  [string]$ClosedFeedAuthHeader = "Authorization",
  [string]$ClosedFeedAuthPrefix = "Bearer ",
  [string]$AosintBaseUrl = "",
  [string]$AosintApiKey = "",
  [int]$MinConfidence = 50,
  [string]$OutJson = ".\scripts\hunt-bundle.json"
)

function Defang-Indicator([string]$val) {
  if (-not $val) { return "" }
  $out = $val -replace '^https://', 'hxxps://' -replace '^http://', 'hxxp://'
  $out = $out -replace '\.', '[.]'
  return $out
}

function Scrub-Secrets([object]$obj) {
  if ($null -eq $obj) { return $null }
  if ($obj -is [System.Collections.IDictionary]) {
    $copy = [ordered]@{}
    foreach ($k in $obj.Keys) {
      if ($k -match '(?i)(password|passwd|secret|token|api[_-]?key|authorization|hash)') {
        $copy[$k] = "[REDACTED]"
      } else {
        $copy[$k] = Scrub-Secrets $obj[$k]
      }
    }
    return $copy
  }
  if ($obj -is [System.Collections.IEnumerable] -and -not ($obj -is [string])) {
    return @($obj | ForEach-Object { Scrub-Secrets $_ })
  }
  return $obj
}

$records = @()

function Pull-FeedList([string[]]$Urls, [string]$TierLabel, [hashtable]$ExtraHeaders) {
  foreach ($u in $Urls) {
    if (-not $u) { continue }
    try {
      $resp = Invoke-RestMethod -Method Get -Uri $u -Headers $ExtraHeaders -TimeoutSec 20
      $entries = if ($resp.items) { @($resp.items) } elseif ($resp.data) { @($resp.data) } elseif ($resp -is [array]) { @($resp) } else { @($resp) }
      foreach ($e in $entries) {
        $rawInd = [string]($e.indicator ?? $e.ioc ?? $e.value ?? $e.host ?? $e.domain ?? $e.url ?? "")
        $conf = [int]($e.confidence ?? 70)
        if ($conf -lt $MinConfidence) { continue }
        $records += [pscustomobject]@{
          provenance         = $TierLabel
          source_url         = $u
          indicator_defanged = Defang-Indicator $rawInd
          type               = [string]($e.type ?? $e.ioc_type ?? "observable")
          confidence       = $conf
          apt_cluster        = [string]($e.actor ?? $e.malware ?? $e.apt ?? "unassigned")
          mitre_ttp          = @($e.ttps ?? $e.mitre ?? @())
          collected_utc      = (Get-Date).ToUniversalTime().ToString("o")
          sanitized_raw      = (Scrub-Secrets $e)
        }
      }
    } catch {
      Write-Warning "Failed pulling $TierLabel feed ($u): $($_.Exception.Message)"
    }
  }
}

Pull-FeedList -Urls $OpenFeedUrls -TierLabel "open-source" -ExtraHeaders @{ "Accept" = "application/json" }

$closedHeaders = @{ "Accept" = "application/json" }
if ($ClosedFeedApiKey) {
  $closedHeaders[$ClosedFeedAuthHeader] = "$ClosedFeedAuthPrefix$ClosedFeedApiKey"
}
Pull-FeedList -Urls $ClosedFeedUrls -TierLabel "closed-source" -ExtraHeaders $closedHeaders

if ($AosintBaseUrl -and $AosintApiKey) {
  Pull-FeedList `
    -Urls @("$AosintBaseUrl/api/v1/observables?minConfidence=$MinConfidence&limit=100&offset=0") `
    -TierLabel "aosint-platform" `
    -ExtraHeaders @{ "X-API-Key" = $AosintApiKey; "Accept" = "application/json" }
}

$bundle = [pscustomobject]@{
  owner         = "Emerging Defense Solutions"
  generated_utc = (Get-Date).ToUniversalTime().ToString("o")
  total_items   = $records.Count
  open_count    = @($records | Where-Object { $_.provenance -eq "open-source" }).Count
  closed_count  = @($records | Where-Object { $_.provenance -eq "closed-source" }).Count
  items         = $records
}

$bundle | ConvertTo-Json -Depth 8 | Set-Content -Path $OutJson -Encoding utf8
Write-Host "[+] Built threat-hunting bundle with $($bundle.total_items) items (open=$($bundle.open_count), closed=$($bundle.closed_count)) -> $OutJson"
