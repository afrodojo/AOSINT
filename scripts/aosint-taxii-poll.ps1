param(
  [Parameter(Mandatory = $true)][string]$CollectionObjectsUrl,
  [ValidateSet("open-source", "closed-source")][string]$Provenance = "open-source",
  [string]$AuthHeaderName = "",
  [string]$AuthHeaderValue = "",
  [string]$AddedAfter = "",
  [int]$MaxPages = 5,
  [string]$OutJson = ".\scripts\taxii-hunt-bundle.json"
)

function Defang-Text([string]$s) {
  if (-not $s) { return "" }
  return ($s -replace '^https://', 'hxxps://' -replace '^http://', 'hxxp://' -replace '\.', '[.]')
}

function Redact-Secrets([object]$node) {
  if ($null -eq $node) { return $null }
  if ($node -is [System.Collections.IDictionary]) {
    $out = [ordered]@{}
    foreach ($k in $node.Keys) {
      if ($k -match '(?i)(password|passwd|secret|token|api[_-]?key|authorization|credential)') {
        $out[$k] = "[REDACTED]"
      } else {
        $out[$k] = Redact-Secrets $node[$k]
      }
    }
    return $out
  }
  if ($node -is [System.Collections.IEnumerable] -and -not ($node -is [string])) {
    return @($node | ForEach-Object { Redact-Secrets $_ })
  }
  return $node
}

$headers = @{
  "Accept" = "application/taxii+json;version=2.1, application/vnd.oasis.stix+json;version=2.1, application/json"
}
if ($AuthHeaderName -and $AuthHeaderValue) {
  $headers[$AuthHeaderName] = $AuthHeaderValue
}

$extracted = @()
$nextUrl = $CollectionObjectsUrl
if ($AddedAfter) {
  $sep = if ($nextUrl.Contains("?")) { "&" } else { "?" }
  $nextUrl = "$nextUrl${sep}match[spec_version]=2.1&added_after=$([uri]::EscapeDataString($AddedAfter))"
}

for ($page = 0; $page -lt $MaxPages -and $nextUrl; $page++) {
  $resp = Invoke-RestMethod -Method Get -Uri $nextUrl -Headers $headers -TimeoutSec 30
  $objs = if ($resp.objects) { @($resp.objects) } else { @() }

  foreach ($obj in $objs) {
    $stixType = [string]$obj.type
    $rawIndicator = ""
    if ($stixType -eq "indicator" -and $obj.pattern) {
      $rawIndicator = [string]$obj.pattern
    } elseif ($obj.name) {
      $rawIndicator = [string]$obj.name
    } elseif ($obj.value) {
      $rawIndicator = [string]$obj.value
    }

    $extracted += [pscustomobject]@{
      stix_id            = [string]$obj.id
      stix_type          = $stixType
      provenance         = $Provenance
      collection_url     = $CollectionObjectsUrl
      indicator_defanged = Defang-Text $rawIndicator
      confidence         = $obj.confidence
      created            = $obj.created
      modified           = $obj.modified
      labels             = @($obj.labels ?? @())
      collected_utc      = (Get-Date).ToUniversalTime().ToString("o")
      sanitized_object   = (Redact-Secrets $obj)
    }
  }

  if ($resp.more -eq $true -and $resp.next) {
    $baseSep = if ($CollectionObjectsUrl.Contains("?")) { "&" } else { "?" }
    $nextUrl = "$CollectionObjectsUrl${baseSep}next=$([uri]::EscapeDataString([string]$resp.next))"
  } else {
    $nextUrl = $null
  }
}

$bundle = [pscustomobject]@{
  owner         = "Emerging Defense Solutions"
  protocol      = "STIX/TAXII 2.1"
  generated_utc = (Get-Date).ToUniversalTime().ToString("o")
  total_objects = $extracted.Count
  objects       = $extracted
}

$bundle | ConvertTo-Json -Depth 10 | Set-Content -Path $OutJson -Encoding utf8
Write-Host "[+] Polled $($bundle.total_objects) STIX/TAXII objects ($Provenance) -> $OutJson"
