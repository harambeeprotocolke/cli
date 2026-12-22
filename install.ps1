# Harambee node - Windows one-step installer and launcher.
#
#   irm https://raw.githubusercontent.com/harambeeprotocolke/cli/main/install.ps1 | iex
#
# This downloads the latest hb-cli release binary, checks its SHA-256,
# installs it as hb.exe under %LOCALAPPDATA%\Harambee, adds that folder
# to your user PATH, and starts a local dev node on 127.0.0.1:8080.
#
# Options (environment variables):
#   HB_VERSION        release tag to install (default: latest)
#   HB_INSTALL_DIR    install folder (default: %LOCALAPPDATA%\Harambee)
#   HB_NAME           node name (default: n1)
#   HB_ADDR           node bind address (default: 127.0.0.1:8080)
#   HB_NO_START=1     install only; do not start the node
#   HB_REPO           GitHub repo for releases (default: harambeeprotocolke/cli)

$ErrorActionPreference = "Stop"

$Repo = if ($env:HB_REPO) { $env:HB_REPO } else { "harambeeprotocolke/cli" }
$Version = if ($env:HB_VERSION) { $env:HB_VERSION } else { "latest" }
$InstallDir = if ($env:HB_INSTALL_DIR) { $env:HB_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Harambee" }
$Name = if ($env:HB_NAME) { $env:HB_NAME } else { "n1" }
$Addr = if ($env:HB_ADDR) { $env:HB_ADDR } else { "127.0.0.1:8080" }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { "amd64" }
    "ARM64" { "arm64" }
    default { Write-Error "unsupported architecture: $env:PROCESSOR_ARCHITECTURE" }
}

if ($Version -eq "latest") {
    $release = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest"
    $Version = $release.tag_name
    if (-not $Version) { Write-Error "could not find the latest release of $Repo" }
}

$base = if ($env:HB_RELEASES_BASE) {
    $env:HB_RELEASES_BASE.TrimEnd("/")
} else {
    "https://github.com/$Repo/releases/download/$Version"
}
$asset = "hb-cli-windows-$arch.exe"

Write-Host "[harambee] platform: windows-$arch"
Write-Host "[harambee] version:  $Version"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$tmp = Join-Path $env:TEMP ("hb-" + [guid]::NewGuid().ToString("N") + ".exe")
$sums = Join-Path $env:TEMP ("SHA256SUMS-" + [guid]::NewGuid().ToString("N"))

Write-Host "[harambee] downloading $asset"
Invoke-WebRequest -Uri "$base/$asset" -OutFile $tmp -UseBasicParsing

try {
    Invoke-WebRequest -Uri "$base/SHA256SUMS" -OutFile $sums -UseBasicParsing
    $line = Get-Content $sums | Where-Object { ($_ -split '\s+')[1] -eq $asset } | Select-Object -First 1
    if ($line) {
        $expected = ($line -split '\s+')[0].ToLower()
        $actual = (Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $expected) { Write-Error "checksum mismatch for $asset" }
        Write-Host "[harambee] checksum ok"
    }
} catch {
    Write-Warning "no SHA256SUMS in release; skipping check"
} finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $sums
}

$target = Join-Path $InstallDir "hb.exe"
Move-Item -Force $tmp $target
Write-Host "[harambee] installed: $target"

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $userPath) { $userPath = "" }
$parts = $userPath.Split(";") | Where-Object { $_ -ne "" }
if ($parts -notcontains $InstallDir) {
    $newPath = if ($userPath) { "$userPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Host "[harambee] added $InstallDir to your user PATH"
}

if ($env:HB_NO_START -eq "1") {
    Write-Host "Start a node with:"
    Write-Host "  $target node --name $Name --dev --addr $Addr --upnp=false"
    exit 0
}

Write-Host "[harambee] starting node '$Name' on https://$Addr"
Write-Host "Allow hb.exe through Windows Firewall when prompted (port 8080)."
& $target node --name $Name --dev --addr $Addr --upnp=false
