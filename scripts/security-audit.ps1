param(
  [switch]$IncludeGitHistory,
  [switch]$FailOnMissingScanners
)

Set-Location C:\Users\asaad\Downloads\AOSINT-main\AOSINT-main
$failures = @()

Write-Host "=== 1. Checking Tracked Sensitive Files ===" -ForegroundColor Cyan
$trackedEnv = git ls-files 2>$null | Where-Object { $_ -match '(^|[\\/])\.env($|\.)|\.dev\.vars$' }
if ($trackedEnv) {
  $failures += "Tracked environment/secret file(s) found: $($trackedEnv -join ', ')"
} else {
  Write-Host "[OK] No .env or .dev.vars files tracked in git."
}

Write-Host "=== 2. Secret Scanning (Gitleaks / TruffleHog) ===" -ForegroundColor Cyan
if (Get-Command gitleaks -ErrorAction SilentlyContinue) {
  gitleaks detect --source=. --no-banner
  if ($LASTEXITCODE -ne 0) { $failures += "Gitleaks detected potential secrets in working tree." }
  if ($IncludeGitHistory) {
    gitleaks detect --source=. --log-opts="--all" --no-banner
    if ($LASTEXITCODE -ne 0) { $failures += "Gitleaks detected potential secrets in git history." }
  }
} elseif (Get-Command trufflehog -ErrorAction SilentlyContinue) {
  trufflehog filesystem . --only-verified
  if ($LASTEXITCODE -ne 0) { $failures += "TruffleHog reported verified secrets." }
} else {
  $msg = "Neither 'gitleaks' nor 'trufflehog' is installed in PATH."
  if ($FailOnMissingScanners) { $failures += $msg } else { Write-Warning $msg }
}

Write-Host "=== 3. Static Analysis (Semgrep) ===" -ForegroundColor Cyan
if (Get-Command semgrep -ErrorAction SilentlyContinue) {
  semgrep --config=p/security-audit --config=p/typescript --error .
  if ($LASTEXITCODE -ne 0) { $failures += "Semgrep found security/code issues." }
} else {
  $msg = "'semgrep' is not installed in PATH."
  if ($FailOnMissingScanners) { $failures += $msg } else { Write-Warning $msg }
}

Write-Host "=== 4. Vulnerability / Dependency Scan (Trivy) ===" -ForegroundColor Cyan
if (Get-Command trivy -ErrorAction SilentlyContinue) {
  trivy fs . --scanners vuln,misconfig --severity HIGH,CRITICAL --exit-code 1
  if ($LASTEXITCODE -ne 0) { $failures += "Trivy found HIGH/CRITICAL vulnerabilities or misconfigurations." }
} else {
  $msg = "'trivy' is not installed in PATH."
  if ($FailOnMissingScanners) { $failures += $msg } else { Write-Warning $msg }
}

Write-Host "=== 5. Unit Tests & Monorepo Build ===" -ForegroundColor Cyan
pnpm test
if ($LASTEXITCODE -ne 0) { $failures += "pnpm test failed." }

pnpm run build
if ($LASTEXITCODE -ne 0) { $failures += "pnpm run build failed." }

if ($failures.Count -gt 0) {
  Write-Host "`n[!] Security/Build Gate FAILED:" -ForegroundColor Red
  $failures | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
  exit 1
}

Write-Host "`n[+] All security, secret, test, and build checks passed." -ForegroundColor Green
