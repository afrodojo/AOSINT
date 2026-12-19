param(
  [switch]$SkipDocker
)

$ErrorActionPreference = "Stop"
Set-Location (Resolve-Path "$PSScriptRoot\..\..")

New-Item -ItemType Directory -Force -Path .\dist-airgap | Out-Null

Write-Host "1. Building workspace artifacts (frontend + API + core packages)..." -ForegroundColor Cyan
pnpm run build
if ($LASTEXITCODE -ne 0) { throw "pnpm run build failed" }

Write-Host "2. Exporting bare-metal Linux tarball (aosint-baremetal-linux.tar.gz)..." -ForegroundColor Cyan
$bareMetalArchive = ".\dist-airgap\aosint-baremetal-linux.tar.gz"
if (Test-Path $bareMetalArchive) { Remove-Item $bareMetalArchive -Force }

$tarPaths = @(
  "package.json",
  "pnpm-workspace.yaml",
  "node_modules",
  "packages",
  "apps/api",
  "apps/web/dist",
  "deploy/onsite/aosint-onsite.service",
  "deploy/onsite/aosint.env.example",
  "deploy/onsite/install-systemd.sh",
  "deploy/onsite/backup-sqlite.sh",
  "deploy/onsite/aosint-backup.service",
  "deploy/onsite/aosint-backup.timer",
  "deploy/onsite/verify-enclave.sh"
)

foreach ($p in $tarPaths) {
  if (-not (Test-Path $p)) { throw "Required archive path missing: $p" }
}

# Windows bsdtar returns exit code 1 if it encounters a Windows-specific pnpm junction/reparse point in node_modules
# even after archiving all valid files. Run tar and verify the resulting archive is non-empty and readable.
$prevPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& tar.exe -czf $bareMetalArchive `
  --exclude="node_modules/.cache" `
  --exclude="apps/api/data" `
  --exclude="apps/api/data-smoke" `
  @tarPaths 2>$null
$tarExit = $LASTEXITCODE
$ErrorActionPreference = $prevPref

if (-not (Test-Path $bareMetalArchive) -or (Get-Item $bareMetalArchive).Length -lt 1MB) {
  throw "tar export failed: archive was not created or is empty (exit $tarExit)"
}

$dockerReady = $false
if (-not $SkipDocker) {
  $dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
  if ($dockerCmd) {
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"
    docker info *> $null
    $dockerExit = $LASTEXITCODE
    $ErrorActionPreference = $prevPref
    if ($dockerExit -eq 0) { $dockerReady = $true }
  }
}

if ($dockerReady) {
  Write-Host "3. Building aosint-onsite:latest Docker image & exporting tar..." -ForegroundColor Cyan
  docker build -f deploy/onsite/Dockerfile -t aosint-onsite:latest .
  if ($LASTEXITCODE -ne 0) { throw "docker build failed" }

  docker save -o .\dist-airgap\aosint-onsite-image.tar aosint-onsite:latest
  if ($LASTEXITCODE -ne 0) { throw "docker save failed" }

  Copy-Item .\deploy\onsite\docker-compose.yml .\dist-airgap\docker-compose.yml -Force
} else {
  Write-Host "3. Skipping Docker image export (-SkipDocker specified or Docker daemon not running)." -ForegroundColor Yellow
}

$readmeLines = @(
  "# Air-Gapped Enclave Deployment Instructions",
  "",
  "## Option A: Bare-Metal Linux Deployment (systemd, no Docker required)",
  "1. Ensure Node.js 22+ is installed on the target Linux server.",
  "2. Verify checksums:",
  "   sha256sum -c manifest.sha256",
  "3. Extract the pre-built offline archive:",
  "   mkdir -p /tmp/aosint-stage && tar -xzf aosint-baremetal-linux.tar.gz -C /tmp/aosint-stage",
  "4. Install system user, /etc/aosint/aosint.env, and systemd units:",
  "   sudo bash /tmp/aosint-stage/deploy/onsite/install-systemd.sh",
  "5. Retrieve the generated bootstrap key from /etc/aosint/aosint.env and open http://<enclave-host>:8787.",
  "",
  "## Option B: Containerized Deployment (if aosint-onsite-image.tar is included)",
  "1. Load container image offline:",
  "   docker load -i aosint-onsite-image.tar",
  "2. Start AOSINT locally on port 8787 (zero outbound internet calls):",
  "   AOSINT_BOOTSTRAP_API_KEY=`"aosint_enclave_`$(openssl rand -hex 16)`" docker compose up -d"
)
($readmeLines -join "`r`n") | Set-Content -Path .\dist-airgap\README-AIRGAP.txt -Encoding utf8

Write-Host "4. Generating SHA-256 chain-of-custody manifest..." -ForegroundColor Cyan
Get-ChildItem .\dist-airgap -File | Where-Object { $_.Name -ne "manifest.sha256" } | ForEach-Object {
  $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  "$hash  $($_.Name)"
} | Set-Content -Path .\dist-airgap\manifest.sha256 -Encoding ascii

Write-Host "Air-gap transfer bundle ready in .\dist-airgap" -ForegroundColor Green
Get-Content .\dist-airgap\manifest.sha256

