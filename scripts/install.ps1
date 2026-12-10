# Install the Lawgiver CLI binary on Windows from GitHub Releases (defaults to latest).
# Usage:
#   irm https://github.com/supermem613/lawgiver/releases/latest/download/install.ps1 | iex
#   $env:LAWGIVER_VERSION = "v0.1.0"; .\install.ps1
[CmdletBinding()]
param(
    [string]$Version = $(if ($env:LAWGIVER_VERSION) { $env:LAWGIVER_VERSION } else { "latest" }),
    [string]$Repo = $(if ($env:LAWGIVER_REPO) { $env:LAWGIVER_REPO } else { "supermem613/lawgiver" }),
    [string]$InstallDir = $(if ($env:LAWGIVER_INSTALL_DIR) { $env:LAWGIVER_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\lawgiver\bin" })
)

$ErrorActionPreference = "Stop"

if ($Version -eq "latest") {
    $req = [System.Net.HttpWebRequest]::Create("https://github.com/$Repo/releases/latest")
    $req.AllowAutoRedirect = $true
    $req.Method = "HEAD"
    $req.UserAgent = "lawgiver-installer"
    $resp = $req.GetResponse()
    $finalUri = $resp.ResponseUri.AbsoluteUri
    $resp.Close()
    $tag = ($finalUri.TrimEnd('/') -split '/')[-1]
    if (-not $tag -or $tag -eq "latest" -or $tag -eq "releases") {
        throw "Failed to resolve latest release tag for $Repo"
    }
} else {
    $tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
}

$asset = "lawgiver-windows-x86_64.zip"
$baseUrl = "https://github.com/$Repo/releases/download/$tag"
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("lawgiver-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $tmpDir | Out-Null

try {
    $archivePath = Join-Path $tmpDir $asset
    $checksumsPath = Join-Path $tmpDir "checksums.txt"

    Invoke-WebRequest -Uri "$baseUrl/$asset" -OutFile $archivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$baseUrl/checksums.txt" -OutFile $checksumsPath -UseBasicParsing

    $expected = $null
    foreach ($line in Get-Content $checksumsPath) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $asset) {
                $expected = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $expected) {
        throw "Checksum entry for $asset not found in checksums.txt"
    }

    $actual = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for $asset (expected $expected, got $actual)"
    }

    Expand-Archive -Path $archivePath -DestinationPath $tmpDir -Force
    New-Item -ItemType Directory -Force $InstallDir | Out-Null
    Copy-Item -Path (Join-Path $tmpDir "lawgiver.exe") -Destination (Join-Path $InstallDir "lawgiver.exe") -Force

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $segments = @($userPath -split ';' | Where-Object { $_ })
    if ($segments -notcontains $InstallDir) {
        $newPath = (@($userPath, $InstallDir) | Where-Object { $_ }) -join ';'
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to user PATH."
    }

    Write-Host "Installed lawgiver $tag to $(Join-Path $InstallDir 'lawgiver.exe')"
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
}
