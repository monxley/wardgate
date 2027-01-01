# Install the Wardgate agent-security bundle: wardgate, wardmem, and skill-gate.
# Usage:
#   irm https://raw.githubusercontent.com/monxley/wardgate/main/install.ps1 | iex
#   powershell -File install.ps1 [-DryRun]
#
# Environment:
#   PREFIX              Directory that receives the binaries (default: $HOME\.local\bin)
#   WARDGATE_VERSION    Pin wardgate (default: v0.7.0). Set to "latest" to opt in to the newest release.
#   WARDMEM_VERSION     Pin wardmem (default: v0.6.1). Set to "latest" to opt in to the newest release.
#   SKILL_GATE_REV      Git commit SHA for skill-gate (default: 507e2f84189bcfaa569c7d520ce47eafbfa1855d, tag v0.5.0)
#
# TODO: after monxley publishes the PyPI distribution, add an opt-in exact pin:
#   $env:SKILL_GATE_PYPI=1; pipx install --force 'monxley-skill-gate==0.5.0'
# Do not install an unpinned PyPI name; the distribution is unpublished and could be registered by anyone.
[CmdletBinding()]
param(
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$WardgateRepo = "monxley/wardgate"
$WardmemRepo = "monxley/wardmem"
$SkillGateGit = "git+https://github.com/monxley/skill-gate"
$SkillGateTag = "v0.5.0"
$SkillGateRev = if ($env:SKILL_GATE_REV) { $env:SKILL_GATE_REV } else { "507e2f84189bcfaa569c7d520ce47eafbfa1855d" }

function Normalize-Tag([string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) { return "" }
    if ($Value.StartsWith("v")) { return $Value }
    return "v$Value"
}

function Get-PrefixDir {
    if ($env:PREFIX) { return $env:PREFIX }
    return (Join-Path $HOME ".local\bin")
}

function Get-Arch {
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    switch ($arch) {
        "x64" { return "x86_64" }
        "arm64" { return "aarch64" }
        default { throw "install.ps1: unsupported architecture: $arch" }
    }
}

function Invoke-Https([string]$Url, [string]$OutFile) {
    if (-not $Url.StartsWith("https://")) {
        throw "install.ps1: HTTPS only, refused $Url"
    }
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -MaximumRedirection 5
}

function Get-LatestTag([string]$Repo) {
    $latest = "https://github.com/$Repo/releases/latest"
    if (-not $latest.StartsWith("https://")) {
        throw "install.ps1: HTTPS only, refused $latest"
    }
    $resp = Invoke-WebRequest -Uri $latest -UseBasicParsing -MaximumRedirection 5
    $final = $null
    if ($resp.BaseResponse.PSObject.Properties.Name -contains "ResponseUri") {
        $final = $resp.BaseResponse.ResponseUri.AbsoluteUri
    } elseif ($resp.BaseResponse.RequestMessage -and $resp.BaseResponse.RequestMessage.RequestUri) {
        $final = $resp.BaseResponse.RequestMessage.RequestUri.AbsoluteUri
    } else {
        throw "install.ps1: could not read the redirected release URL for $Repo"
    }
    if (-not $final.StartsWith("https://")) {
        throw "install.ps1: latest release redirect left HTTPS: $final"
    }
    $tag = ($final.TrimEnd("/") -split "/")[-1]
    if ($tag -notmatch "^v[0-9]") {
        throw "install.ps1: could not resolve latest release tag for $Repo (got $final)"
    }
    return $tag
}

function Resolve-ReleaseTag([string]$Repo, [string]$Requested) {
    if ([string]::IsNullOrWhiteSpace($Requested) -or $Requested -eq "latest" -or $Requested -eq "LATEST") {
        if ([string]::IsNullOrWhiteSpace($Requested)) {
            if ($Repo -eq $WardmemRepo) { return "v0.6.1" }
            return "v0.7.0"
        }
        return Get-LatestTag $Repo
    }
    return Normalize-Tag $Requested
}

function Get-Sha256SumsMap([string]$Path) {
    $map = @{}
    Get-Content -Path $Path | ForEach-Object {
        $line = $_.Trim()
        if (-not $line) { return }
        $parts = $line -split "\s+"
        if ($parts.Count -ge 2) {
            $digest = $parts[0].ToLowerInvariant()
            if ($digest -notmatch "^[0-9a-f]{64}$") {
                throw "install.ps1: SHA256SUMS entry is not a SHA-256 hex digest"
            }
            $name = $parts[1].TrimStart("*")
            $map[$name] = $digest
        }
    }
    return $map
}

function Select-Asset($Map, [string[]]$Candidates) {
    foreach ($name in $Candidates) {
        if ($Map.ContainsKey($name)) { return $name }
    }
    throw "install.ps1: no matching asset in SHA256SUMS. Looked for: $($Candidates -join ', ')."
}

function Assert-Sha256([string]$File, [string]$Expected, [string]$Asset) {
    if ($Expected -notmatch "^[0-9a-fA-F]{64}$") {
        throw "install.ps1: SHA256SUMS entry for $Asset is not a SHA-256 hex digest"
    }
    $actual = (Get-FileHash -Algorithm SHA256 -Path $File).Hash.ToLowerInvariant()
    if ($actual -ne $Expected.ToLowerInvariant()) {
        throw "install.ps1: SHA-256 mismatch for $Asset`n  expected $Expected`n  actual   $actual"
    }
}

if ($SkillGateRev -notmatch "^[0-9a-f]{40}$") {
    throw "install.ps1: SKILL_GATE_REV must be a full 40-character commit SHA"
}

$prefix = Get-PrefixDir
$arch = Get-Arch
$wardgateReq = if ($env:WARDGATE_VERSION) { $env:WARDGATE_VERSION } else { "v0.7.0" }
$wardmemReq = if ($env:WARDMEM_VERSION) { $env:WARDMEM_VERSION } else { "v0.6.1" }

Write-Output "Bundle install plan"
Write-Output "  os/arch:     windows/$arch"
Write-Output "  prefix:      $prefix"
Write-Output "  wardgate:    $wardgateReq ($WardgateRepo)"
Write-Output "  wardmem:     $wardmemReq ($WardmemRepo)"
Write-Output "  skill-gate:  $SkillGateGit@$SkillGateRev ($SkillGateTag)"

if ($DryRun) {
    Write-Output "dry-run: no downloads, no writes"
    exit 0
}

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "install.ps1: git is required to install skill-gate from the pinned commit"
}
$script:SkillGateInstaller = $null
if (Get-Command pipx -ErrorAction SilentlyContinue) {
    $script:SkillGateInstaller = "pipx"
} else {
    $py = Get-Command python3 -ErrorAction SilentlyContinue
    if (-not $py) { $py = Get-Command python -ErrorAction SilentlyContinue }
    if ($py) {
        & $py.Source -c "import ensurepip, venv" 2>$null
        if ($LASTEXITCODE -eq 0) { $script:SkillGateInstaller = "venv" }
    }
}
if (-not $script:SkillGateInstaller) {
    throw "install.ps1: skill-gate needs pipx or Python with venv/ensurepip. Refusing to download wardgate or wardmem until skill-gate can be installed."
}

$wardgateTag = Resolve-ReleaseTag $WardgateRepo $wardgateReq
$wardmemTag = Resolve-ReleaseTag $WardmemRepo $wardmemReq

if ($arch -eq "x86_64") {
    $wgCandidates = @("wardgate-windows-x86_64.exe")
    $wmCandidates = @("wardmem-windows-x86_64.exe")
} else {
    throw "install.ps1: Windows release binaries are published for x86_64 only"
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("wardgate-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    function Install-ReleaseBinary([string]$Repo, [string]$Tag, [string[]]$Candidates, [string]$DestName) {
        $sumsPath = Join-Path $tmp "$DestName.SHA256SUMS"
        Invoke-Https "https://github.com/$Repo/releases/download/$Tag/SHA256SUMS" $sumsPath
        $map = Get-Sha256SumsMap $sumsPath
        $asset = Select-Asset $map $Candidates
        $file = Join-Path $tmp $asset
        Invoke-Https "https://github.com/$Repo/releases/download/$Tag/$asset" $file
        if (-not $map.ContainsKey($asset)) {
            throw "install.ps1: SHA256SUMS has no entry for $asset"
        }
        Assert-Sha256 $file $map[$asset] $asset
        Write-Output "verified $DestName $Tag $asset"
        New-Item -ItemType Directory -Path $prefix -Force | Out-Null
        $dest = Join-Path $prefix $DestName
        $staging = Join-Path $prefix (".$DestName.tmp.$PID")
        Copy-Item -Path $file -Destination $staging -Force
        Move-Item -Path $staging -Destination $dest -Force
    }

    Install-ReleaseBinary $WardgateRepo $wardgateTag $wgCandidates "wardgate.exe"
    Install-ReleaseBinary $WardmemRepo $wardmemTag $wmCandidates "wardmem.exe"

    Write-Output "installing skill-gate from $SkillGateGit@$SkillGateRev ($SkillGateTag) via $script:SkillGateInstaller"
    if ($script:SkillGateInstaller -eq "pipx") {
        $env:PIPX_BIN_DIR = $prefix
        & pipx install --force "$SkillGateGit@$SkillGateRev"
    } else {
        $venv = if ($env:SKILL_GATE_VENV) { $env:SKILL_GATE_VENV } else { Join-Path $HOME ".local\share\skill-gate-venv" }
        $py = Get-Command python3 -ErrorAction SilentlyContinue
        if (-not $py) { $py = Get-Command python -ErrorAction SilentlyContinue }
        & $py.Source -m venv $venv
        $pip = Join-Path $venv "Scripts\pip.exe"
        if (-not (Test-Path $pip)) { $pip = Join-Path $venv "bin/pip" }
        & $pip install --upgrade "$SkillGateGit@$SkillGateRev"
        $sg = Join-Path $venv "Scripts\skill-gate.exe"
        if (-not (Test-Path $sg)) { $sg = Join-Path $venv "bin/skill-gate" }
        New-Item -ItemType Directory -Path $prefix -Force | Out-Null
        Copy-Item -Path $sg -Destination (Join-Path $prefix (Split-Path $sg -Leaf)) -Force
    }

    Write-Output ""
    Write-Output "Installed versions"
    & (Join-Path $prefix "wardgate.exe") --version
    & (Join-Path $prefix "wardmem.exe") --version
    $skillGateBin = Join-Path $prefix "skill-gate.exe"
    if (-not (Test-Path $skillGateBin)) {
        $skillGateBin = Join-Path $prefix "skill-gate"
    }
    if (Test-Path $skillGateBin) {
        & $skillGateBin --version
    } elseif (Get-Command skill-gate -ErrorAction SilentlyContinue) {
        skill-gate --version
    } else {
        throw "install.ps1: skill-gate was installed but is not on PATH"
    }
} finally {
    if (Test-Path $tmp) {
        Remove-Item -Recurse -Force $tmp
    }
}
