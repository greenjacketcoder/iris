<#
.SYNOPSIS
Builds Iris and packages dist\Iris-Setup-<version>.exe, dist\Iris-<version>-portable.zip
and dist\SHA256SUMS.txt.

.PARAMETER Version
Expected version. Defaults to the workspace version in Cargo.toml; when given it must
match it, since the app and engine report the Cargo version.

.PARAMETER StageOnly
Build, stage, zip and checksum, but skip the Inno Setup compile.
#>
param(
    [string]$Version,
    [switch]$StageOnly
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$dist = Join-Path $root 'dist'

function Invoke-Native([string]$What, [scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$What failed with exit code $LASTEXITCODE" }
}

# look for ISCC before the long build so a missing tool fails fast
$iscc = $null
if (-not $StageOnly) {
    $iscc = @(
        (Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source),
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    if (-not $iscc) {
        throw "Inno Setup 6 (ISCC.exe) was not found. Install it with 'winget install JRSoftware.InnoSetup' and run this again, or pass -StageOnly to skip the setup."
    }
}

$cargoToml = Get-Content -Raw -LiteralPath (Join-Path $root 'Cargo.toml')
if ($cargoToml -notmatch '(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"') {
    throw 'no [workspace.package] version in Cargo.toml'
}
$cargoVersion = $Matches[1]
if (-not $Version) { $Version = $cargoVersion }
if ($Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$') { throw "'$Version' is not a version like 0.4.0" }
if ($Version -ne $cargoVersion) { throw "version $Version does not match Cargo.toml ($cargoVersion); bump the workspace version first" }

# fail fast when a dependency changed without regenerating the shipped license notices
& (Join-Path $PSScriptRoot 'third-party-notices.ps1') -Check

# the release iris.exe compiles app\dist in, so the pages are built first
Push-Location (Join-Path $root 'app')
try {
    if (Get-Command pnpm -ErrorAction SilentlyContinue) { $pnpm = @('pnpm') } else { $pnpm = @('npx', '-y', 'pnpm@9') }
    $pnpmArgs = @($pnpm | Select-Object -Skip 1)
    Invoke-Native 'pnpm install' { & $pnpm[0] @pnpmArgs install --frozen-lockfile }
    Invoke-Native 'pnpm build' { & $pnpm[0] @pnpmArgs build }
} finally {
    Pop-Location
}

Push-Location $root
try {
    Invoke-Native 'cargo build' { cargo build --locked --release --workspace }
} finally {
    Pop-Location
}

$stage = Join-Path ([IO.Path]::GetTempPath()) "iris-stage-$Version"
if (Test-Path -LiteralPath $stage) { Remove-Item -Recurse -Force -LiteralPath $stage }
New-Item -ItemType Directory -Force (Join-Path $stage 'engine') | Out-Null
$release = Join-Path $root 'target\release'
$windivert = Join-Path $root 'vendor\windivert'
Copy-Item -LiteralPath (Join-Path $release 'iris.exe') -Destination $stage
foreach ($file in 'LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.md') {
    Copy-Item -LiteralPath (Join-Path $root $file) -Destination $stage
}
$engine = Join-Path $stage 'engine'
Copy-Item -LiteralPath (Join-Path $release 'iris-engine.exe') -Destination $engine
Copy-Item -LiteralPath (Join-Path $windivert 'WinDivert.dll'), (Join-Path $windivert 'WinDivert64.sys') -Destination $engine
Copy-Item -LiteralPath (Join-Path $windivert 'LICENSE') -Destination (Join-Path $engine 'WinDivert-LICENSE.txt')

New-Item -ItemType Directory -Force $dist | Out-Null
$setup = Join-Path $dist "Iris-Setup-$Version.exe"
$zip = Join-Path $dist "Iris-$Version-portable.zip"
$sums = Join-Path $dist 'SHA256SUMS.txt'
Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $setup, $zip, $sums

Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip

$outputs = @($zip)
if (-not $StageOnly) {
    Invoke-Native 'ISCC' {
        & $iscc /Qp "/DAppVersion=$Version" "/DStageDir=$stage" "/O$dist" "/FIris-Setup-$Version" (Join-Path $PSScriptRoot 'iris.iss')
    }
    $outputs = @($setup) + $outputs
}

# sha256sum format, so `sha256sum -c SHA256SUMS.txt` works
$lines = foreach ($file in $outputs) {
    '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant(), (Split-Path $file -Leaf)
}
[IO.File]::WriteAllLines($sums, [string[]]$lines)

Write-Host "staged layout: $stage"
foreach ($file in $outputs + $sums) { Write-Host "built: $file" }
