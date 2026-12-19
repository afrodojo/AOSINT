param(
  [Parameter(Mandatory = $true)][ValidateSet("TestAndBuild", "Deploy", "EvidenceHash", "PullObservables", "CorrelateTaxii", "SecurityAudit")][string]$Task,
  [string]$ArtifactPath = "",
  [string]$TaxiiBundlePath = ".\scripts\taxii-hunt-bundle.json",
  [string]$IncidentId = "INC-2026-104",
  [string]$ApiKey = "",
  [switch]$DryRun,
  [string]$LogFile = ".\scripts\antigravity-run.log"
)

Set-Location C:\Users\asaad\Downloads\AOSINT-main\AOSINT-main
$ts = (Get-Date).ToUniversalTime().ToString("o")
Add-Content -Path $LogFile -Value "[$ts] Antigravity Task Start: $Task"

switch ($Task) {
  "TestAndBuild" {
    pnpm test
    if ($LASTEXITCODE -ne 0) { throw "pnpm test failed" }
    pnpm run build
    if ($LASTEXITCODE -ne 0) { throw "pnpm run build failed" }
  }
  "Deploy" {
    pnpm test
    if ($LASTEXITCODE -ne 0) { throw "pnpm test failed" }
    pnpm run build
    if ($LASTEXITCODE -ne 0) { throw "pnpm run build failed" }
    pnpm dlx wrangler deploy
    if ($LASTEXITCODE -ne 0) { throw "wrangler deploy failed" }
  }
  "EvidenceHash" {
    if (-not $ArtifactPath) { throw "ArtifactPath is required for EvidenceHash." }
    .\scripts\dfir-evidence-and-gpo.ps1 -FilePath $ArtifactPath -IncidentId $IncidentId
  }
  "PullObservables" {
    if (-not $ApiKey) { throw "ApiKey is required for PullObservables." }
    .\scripts\aosint-pull.ps1 -ApiKey $ApiKey -MinConfidence 80 -Format Ndjson -OutFile ".\scripts\antigravity-observables.ndjson"
  }
  "CorrelateTaxii" {
    if (-not $ApiKey) { throw "ApiKey is required for CorrelateTaxii." }
    if ($DryRun) {
      .\scripts\aosint-taxii-correlate.ps1 -ApiKey $ApiKey -BundlePath $TaxiiBundlePath -FallbackIncidentId $IncidentId -DryRun
    } else {
      .\scripts\aosint-taxii-correlate.ps1 -ApiKey $ApiKey -BundlePath $TaxiiBundlePath -FallbackIncidentId $IncidentId
    }
  }
  "SecurityAudit" {
    .\scripts\security-audit.ps1 -IncludeGitHistory
    if ($LASTEXITCODE -ne 0) { throw "SecurityAudit failed" }
  }
}

$doneTs = (Get-Date).ToUniversalTime().ToString("o")
Add-Content -Path $LogFile -Value "[$doneTs] Antigravity Task Complete: $Task"
Write-Host "[+] Antigravity task '$Task' completed. Log: $LogFile"
