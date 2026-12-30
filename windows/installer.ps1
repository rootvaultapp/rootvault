<#
.SYNOPSIS
    Pack the built app into an installer: windows/out/installer/rootvault-setup-<version>.exe.
.DESCRIPTION
    Build first: windows/build.ps1. This script builds nothing, it takes the app as it is. Next to
    the installer it writes its SHA-256, in the format of sha256sum.
    Needs Inno Setup 6.7 or newer, see README.md.
#>
[CmdletBinding()]
param(
    # ISCC.exe, the compiler of Inno Setup. Default: the one on PATH or where Inno Setup installs itself.
    [string]$Iscc,
    # The folder with the built app; default: windows/out/app.
    [string]$App,
    # Folder for the installer; default: windows/out/installer.
    [string]$Output
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
if (-not $App) { $App = Join-Path $PSScriptRoot 'out\app' }
if (-not $Output) { $Output = Join-Path $PSScriptRoot 'out\installer' }

if (-not $Iscc) {
    $places = @(Get-Command ISCC.exe -ErrorAction Ignore | ForEach-Object Source) + "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" + "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    $Iscc = $places | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $Iscc) { throw 'Inno Setup is missing. Pass the path of its compiler with -Iscc.' }
}
if (-not (Test-Path $Iscc)) { throw "$Iscc is missing" }

# build.ps1 -UpdateTest gives the app of the test another name.
$App = (Resolve-Path $App).ProviderPath.TrimEnd('\')
$test = Test-Path (Join-Path $App 'rootvault-windows-test.exe')
$exe = if ($test) { 'rootvault-windows-test.exe' } else { 'rootvault-windows.exe' }
foreach ($file in $exe, 'rootvault_ffi.dll', 'rootvault-native-host.exe', 'licenses') {
    if (-not (Test-Path (Join-Path $App $file))) { throw "$App is not a finished build: $file is missing" }
}
$full = (Get-Item (Join-Path $App $exe)).VersionInfo.ProductVersion
if ($full -notmatch '^(0\.1\.[1-9]\d*)(\+|$)') { throw "the app has no build number (version $full), so no update could replace it" }
$version = $Matches[1]

$Output = (New-Item -ItemType Directory -Force $Output).FullName
$name = "rootvault-setup-$version.exe"
$result = Join-Path $Output $name
$list = Join-Path $Output 'installed-files.txt'
Remove-Item $result, "$result.sha256" -ErrorAction Ignore
try {
    # What belongs to this version: the next one replaces these files, and uninstalling removes
    # them. Whatever else is in the folder by then stays.
    $files = @(Get-ChildItem $App -Recurse -File -Force | ForEach-Object { $_.FullName.Substring($App.Length + 1) })
    if ($files -match '\.\.' -or $files -match '[^\x20-\x7e]') { throw 'a name the installer cannot handle' }
    [IO.File]::WriteAllLines($list, [string[]]($files + 'installed-files.txt'), (New-Object Text.ASCIIEncoding))

    $arguments = @('/Q', "/DVersion=$version", "/DAppDir=$App", "/DListFile=$list", "/DOutputDir=$Output")
    if ($test) { $arguments += '/DTest' }
    & $Iscc @arguments (Join-Path $PSScriptRoot 'installer.iss')
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed (exit code $LASTEXITCODE)" }
} finally {
    Remove-Item $list -ErrorAction Ignore
}
$hash = (Get-FileHash -Algorithm SHA256 $result).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$result.sha256", "$hash  $name`n", (New-Object Text.ASCIIEncoding))
Write-Host ("Built $result ({0:0.0} MB)" -f ((Get-Item $result).Length / 1e6))
Write-Host "SHA-256 $hash"
