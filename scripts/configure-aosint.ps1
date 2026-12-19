param(
  [string]$WatchlistDomains = "meridianlogistics.example,heliosbiotech.example",
  [string]$WatchlistEmails = "ops-admin@meridianlogistics.example",
  [string]$WatchlistSectors = "transportation,healthcare",
  [string]$WatchlistActors = "lockbit3,blackcat",
  [string]$WatchlistTags = "ransomware,verified-breach",
  [string]$WatchlistStrictFilter = "false",
  [string]$ThreatFeedPollLimit = "50",
  [switch]$PushSecretVars
)

$devVarsPath = ".\.dev.vars"
$entries = [ordered]@{
  WATCHLIST_DOMAINS        = $WatchlistDomains
  WATCHLIST_EMAILS         = $WatchlistEmails
  WATCHLIST_SECTORS        = $WatchlistSectors
  WATCHLIST_ACTORS         = $WatchlistActors
  WATCHLIST_TAGS           = $WatchlistTags
  WATCHLIST_STRICT_FILTER  = $WatchlistStrictFilter
  THREAT_FEED_POLL_LIMIT   = $ThreatFeedPollLimit
}

$existingLines = if (Test-Path $devVarsPath) { Get-Content $devVarsPath } else { @() }
$managedKeys = @($entries.Keys)
$keptLines = $existingLines | Where-Object {
  $line = $_.Trim()
  if (-not $line -or $line.StartsWith("#")) { return $true }
  $eqIdx = $line.IndexOf("=")
  if ($eqIdx -lt 1) { return $true }
  $k = $line.Substring(0, $eqIdx).Trim()
  return ($managedKeys -notcontains $k)
}

$newLines = @($keptLines)
foreach ($key in $entries.Keys) {
  $newLines += "$key=$($entries[$key])"
}

$newLines | Set-Content -Path $devVarsPath -Encoding utf8
Write-Host "[+] Updated $devVarsPath with watchlist & feed settings."

if ($PushSecretVars) {
  foreach ($key in $entries.Keys) {
    $val = [string]$entries[$key]
    Write-Host "[*] Pushing $key via wrangler secret put..."
    $val | pnpm dlx wrangler secret put $key | Out-Null
  }
  Write-Host "[+] Pushed watchlist/feed bindings to Cloudflare Worker."
}
