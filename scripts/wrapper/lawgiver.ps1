# Windows PowerShell Lawgiver bootstrap wrapper.
# Uses local `lawgiver.exe` on PATH when present; otherwise downloads and caches the GitHub Release binary (defaults to latest).
$ErrorActionPreference = "Stop"

if ($env:LAWGIVER_BIN) {
    & $env:LAWGIVER_BIN @args
    exit $LASTEXITCODE
}

if (-not $env:LAWGIVER_VERSION) {
    $cmd = Get-Command lawgiver -ErrorAction SilentlyContinue
    if ($cmd) {
        & $cmd.Source @args
        exit $LASTEXITCODE
    }
}

$repo = if ($env:LAWGIVER_REPO) { $env:LAWGIVER_REPO } else { "supermem613/lawgiver" }
$requested = $env:LAWGIVER_VERSION
if (-not $requested -and (Test-Path ".lawgiver\version")) {
    $requested = (Get-Content ".lawgiver\version" -Raw).Trim()
}
if (-not $requested) { $requested = "latest" }

$cacheRoot = Join-Path $HOME ".lawgiver\bin"
New-Item -ItemType Directory -Force $cacheRoot | Out-Null

if ($requested -eq "latest") {
    $latestFile = Join-Path $cacheRoot "latest.txt"
    $tag = $null
    if (Test-Path $latestFile) {
        $age = (Get-Date) - (Get-Item $latestFile).LastWriteTime
        if ($age.TotalHours -lt 24) {
            $tag = (Get-Content $latestFile -Raw).Trim()
        }
    }
    if (-not $tag) {
        $req = [System.Net.HttpWebRequest]::Create("https://github.com/$repo/releases/latest")
        $req.AllowAutoRedirect = $true
        $req.Method = "HEAD"
        $req.UserAgent = "lawgiver-wrapper"
        $resp = $req.GetResponse()
        $finalUri = $resp.ResponseUri.AbsoluteUri
        $resp.Close()
        $tag = ($finalUri.TrimEnd('/') -split '/')[-1]
        Set-Content -Path $latestFile -Value $tag -Encoding UTF8
    }
} else {
    $tag = if ($requested.StartsWith("v")) { $requested } else { "v$requested" }
}

$binDir = Join-Path $cacheRoot $tag
$binPath = Join-Path $binDir "lawgiver.exe"

if (-not (Test-Path $binPath)) {
    $asset = "lawgiver-windows-x86_64.zip"
    $baseUrl = "https://github.com/$repo/releases/download/$tag"
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("lawgiver-bootstrap-" + [System.Guid]::NewGuid().ToString("N"))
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
        $actual = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if (-not $expected -or $actual -ne $expected) {
            throw "SHA-256 verification failed for $asset"
        }

        New-Item -ItemType Directory -Force $binDir | Out-Null
        Expand-Archive -Path $archivePath -DestinationPath $binDir -Force
    } finally {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
    }
}

& $binPath @args
exit $LASTEXITCODE
