<#
.SYNOPSIS
    Collect the licenses of everything in the finished app, from the packages it was built from.
.DESCRIPTION
    Runs at the end of build.ps1. The app's About page opens these files by name.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Output)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
$root = Split-Path $PSScriptRoot -Parent
New-Item -ItemType Directory -Force $Output | Out-Null
Copy-Item (Join-Path $root 'LICENSE') (Join-Path $Output 'Rootvault.txt')

function Get-LicenseFiles([string]$Folder) {
    Get-ChildItem $Folder -File | Where-Object Name -match '^(licen[sc]e|notice|copying|copyright|unlicense|third-party-notices)' | Sort-Object Name
}
# Many packages share a text; write each only once, below the names of all that use it.
function Write-Licenses([string]$File, [string]$Intro, $Packages) {
    $texts = [ordered]@{}
    foreach ($package in $Packages) {
        foreach ($license in Get-LicenseFiles $package.Folder) {
            $text = [IO.File]::ReadAllText($license.FullName).Replace("`r`n", "`n").Trim()
            if (-not $texts.Contains($text)) { $texts[$text] = New-Object Collections.Generic.List[string] }
            $texts[$text].Add($package.Name)
        }
    }
    $line = '=' * 78
    $out = New-Object Text.StringBuilder
    [void]$out.Append("$Intro`n`n")
    foreach ($package in $Packages) { [void]$out.Append("$($package.Name): $($package.License)`n    $($package.Source)`n") }
    foreach ($text in $texts.Keys) { [void]$out.Append("`n$line`n$(@($texts[$text] | Select-Object -Unique) -join ', ')`n$line`n`n$text`n") }
    [IO.File]::WriteAllText((Join-Path $Output $File), $out.ToString().Replace("`n", "`r`n"))
}

# ---- Rust: what the DLL and the connector for browsers link, without what only runs during the build
Push-Location $root
try {
    $tree = & cargo tree --locked -p rootvault-ffi -p rootvault-native-host --target x86_64-pc-windows-msvc -e 'normal,no-proc-macro' --prefix none --format '{p}'
    if ($LASTEXITCODE -ne 0) { throw 'cargo tree failed' }
    $metadata = (& cargo metadata --locked --format-version 1) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
    $sysroot = & rustc --print sysroot
} finally {
    Pop-Location
}
$linked = @{}
foreach ($line in $tree) { if ($line -match '^(\S+) v(\S+)') { $linked["$($Matches[1]) $($Matches[2])"] = $true } }
$crates = $metadata.packages | Where-Object { $_.source -and $linked["$($_.name) $($_.version)"] } | Sort-Object name, version | ForEach-Object {
    @{ Name = "$($_.name) $($_.version)"; License = $_.license; Source = "https://crates.io/crates/$($_.name)/$($_.version)"; Folder = Split-Path $_.manifest_path }
}
Write-Licenses 'Rust libraries.txt' 'The Rust libraries in rootvault_ffi.dll and rootvault-native-host.exe, their licenses, and where to get their source code. The license texts follow the list; a library without a text here brought none in its package. The bindings in rootvault-windows.exe contain code of uniffi-bindgen-cs (MPL-2.0, https://github.com/NordSecurity/uniffi-bindgen-cs). For the standard library see "Rust standard library.html".' $crates
Copy-Item (Join-Path $sysroot 'share\doc\rust\COPYRIGHT-library.html') (Join-Path $Output 'Rust standard library.html')

# ---- NuGet: what lies next to the program or is compiled into it
$assets = Get-Content (Join-Path $PSScriptRoot 'App\obj\project.assets.json') -Raw | ConvertFrom-Json
$names = @($assets.libraries.PSObject.Properties.Name)
$names += $assets.project.frameworks.PSObject.Properties.Value.downloadDependencies | ForEach-Object { "$($_.name)/$(($_.version -split '[\[, ]+')[1])" }
$folder = @($assets.packageFolders.PSObject.Properties.Name)[0]
$shipped = '^(Microsoft\.WindowsAppSDK\..*|Microsoft\.Web\.WebView2|Microsoft\.NETCore\.App\.Runtime\.NativeAOT\.win-x64|Microsoft\.Windows\.SDK\.NET\.Ref)/'
$packages = $names | Where-Object { $_ -match $shipped } | Sort-Object -Unique | ForEach-Object {
    $path = Join-Path $folder $_.ToLowerInvariant()
    $spec = ([xml](Get-Content (Get-ChildItem $path -Filter *.nuspec).FullName -Raw)).package.metadata
    $license = $spec.SelectSingleNode('*[local-name()="license"]')
    $url = $spec.SelectSingleNode('*[local-name()="licenseUrl"]')
    $terms = if (-not $license) { $url.InnerText } elseif ($license.type -eq 'expression') { $license.InnerText } else { 'see below' }
    @{ Name = $_.Replace('/', ' '); License = $terms; Source = "https://www.nuget.org/packages/$_"; Folder = $path }
}
if (@($packages).Count -lt 7) { throw "expected the Windows App SDK, WebView2, .NET and the Windows SDK, found: $(@($packages | ForEach-Object Name) -join ', ')" }
Write-Licenses 'Windows App SDK and .NET.txt' 'The parts of the Windows App SDK, .NET and the Windows SDK in this folder and in rootvault-windows.exe. Their license texts follow the list.' $packages
