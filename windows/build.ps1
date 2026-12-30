<#
.SYNOPSIS
    Build the Windows app: the Rust core as a DLL, its C# bindings, the app itself, and the connector for browsers.
.DESCRIPTION
    Output: windows/out/app/rootvault-windows.exe with everything it needs next to it.
    Needs Rust (MSVC, with the Visual Studio Build Tools), the .NET 10 SDK and uniffi-bindgen-cs
    (see README.md).
#>
[CmdletBinding()]
param(
    # Folder for the finished app; default: windows/out/app.
    [string]$Output,
    # The bindings generator; default: $env:UNIFFI_BINDGEN_CS, else the one on PATH.
    [string]$Generator = $env:UNIFFI_BINDGEN_CS,
    # Also build bridge-check.exe into windows/out/bridge-check.
    [switch]$Checks,
    # For ui-test.ps1 -Crash: an app that crashes on purpose, into windows/out/crash-test.
    [switch]$CrashTest,
    # For installer-test.ps1: an app with a name of its own that takes updates only from this
    # computer, signed with a key made for the test. The folder holds that key.
    [string]$UpdateTest,
    # Another build number than the one of the commit, for that test only.
    [int]$TestBuild
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
if ($TestBuild -and -not $UpdateTest) { throw '-TestBuild needs -UpdateTest' }
if ($UpdateTest -and -not $Output) { throw '-UpdateTest needs -Output' }
$exe = if ($UpdateTest) { 'rootvault-windows-test.exe' } else { 'rootvault-windows.exe' }
if (-not $Output) { $Output = Join-Path $PSScriptRoot 'out\app' }

# Must fit the uniffi version in Cargo.lock: the tag of uniffi-bindgen-cs names both.
$generatorTag = 'v0.12.1+v0.32.2'

$root = Split-Path $PSScriptRoot -Parent
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
# Native AOT looks for the linker with vswhere, which Visual Studio does not put on PATH.
$env:PATH = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer;$env:PATH"

function Invoke-Tool([string]$Name, [string[]]$Arguments) {
    & $Name @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Name failed (exit code $LASTEXITCODE)" }
}

if (-not $Generator) {
    $found = Get-Command uniffi-bindgen-cs -ErrorAction Ignore
    if (-not $found) {
        throw "uniffi-bindgen-cs is missing. Install it with: cargo install uniffi-bindgen-cs --git https://github.com/NordSecurity/uniffi-bindgen-cs --tag $generatorTag --locked"
    }
    $Generator = $found.Source
}
$version = (& $Generator --version) -join ' '
if ($version -notlike "*$($generatorTag.TrimStart('v'))") { throw "uniffi-bindgen-cs $generatorTag is needed, but this is $version" }

Push-Location $root
try {
    # Its own folder: other flags than the normal build, which would otherwise be rebuilt each time.
    $metadata = (& cargo metadata --format-version 1 --no-deps) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
    # Counts up with every commit, so that an update is always the higher number. Git runs the
    # script, because it brings a shell.
    $build = if ($TestBuild) { $TestBuild } else { & git -c 'alias.build-number=!./tools/release/build-number.sh' build-number }
    if (-not $TestBuild -and $LASTEXITCODE -ne 0) {
        Write-Warning 'No build number: this needs Git and the whole history. The app gets the version 0.1.0 and looks for no updates.'
        $build = 0
    }
    $appVersion = "0.1.$build"
    $target = Join-Path $metadata.target_directory 'windows'
    # Without crt-static the DLL needs the Visual C++ runtime, which not every computer has. The
    # remaps keep home directories out of the DLL, where panic messages name source files.
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
    $flags = $env:CARGO_ENCODED_RUSTFLAGS
    try {
        $env:CARGO_ENCODED_RUSTFLAGS = @('-Ctarget-feature=+crt-static', "--remap-path-prefix=$cargoHome=cargo", "--remap-path-prefix=$root=rootvault") -join [char]0x1f
        $features = @()
        if ($UpdateTest) {
            Invoke-Tool cargo @('build', '--release', '--locked', '-p', 'rootvault-core', '--example', 'update_sign', '--target-dir', $target)
            $UpdateTest = (New-Item -ItemType Directory -Force $UpdateTest).FullName
            Copy-Item (Join-Path $target 'release\examples\update_sign.exe') $UpdateTest
            $key = Join-Path $UpdateTest 'key'
            $public = & (Join-Path $UpdateTest 'update_sign.exe') $(if (Test-Path $key) { 'public' } else { 'keygen' }) $key
            if ($LASTEXITCODE -ne 0) { throw 'no key for the test' }
            $env:ROOTVAULT_UPDATE_TEST_KEYS = $public -join ''
            $env:ROOTVAULT_UPDATE_TEST_SERVER = 'http://localhost:47653/'
            $features = @('--features', 'rootvault-ffi/update-test')
        }
        Invoke-Tool cargo (@('build', '--release', '--locked', '-p', 'rootvault-ffi', '-p', 'rootvault-native-host', '--target-dir', $target) + $features)
    } finally {
        $env:CARGO_ENCODED_RUSTFLAGS = $flags
        Remove-Item Env:ROOTVAULT_UPDATE_TEST_KEYS, Env:ROOTVAULT_UPDATE_TEST_SERVER -ErrorAction Ignore
    }
    $library = Join-Path $target 'release\rootvault_ffi.dll'

    $generated = Join-Path $PSScriptRoot 'Core\Generated'
    New-Item -ItemType Directory -Force $generated | Out-Null
    $fresh = Join-Path $generated 'new'
    Invoke-Tool $Generator @('--library', $library, '--config', 'crates\rootvault-ffi\uniffi.toml', '--out-dir', $fresh, '--no-format')
    # Replace only what changed, so the next steps have nothing to do after a change in the app alone.
    foreach ($file in @((Get-ChildItem $fresh -Filter *.cs).FullName) + $library) {
        $to = Join-Path $generated (Split-Path $file -Leaf)
        if (-not (Test-Path $to) -or (Get-FileHash $file).Hash -ne (Get-FileHash $to).Hash) { Copy-Item $file $to }
    }
    Remove-Item -Recurse -Force $fresh
    & (Join-Path $PSScriptRoot 'make-icon.ps1') -Svg 'packaging\icons\hicolor\scalable\apps\io.github.rootvaultapp.Rootvault.svg' -Output (Join-Path $PSScriptRoot 'App\rootvault.ico')

    # Old files must not stay in the finished folder, but never empty a folder that is something else.
    if (Test-Path $Output) {
        if ((Get-ChildItem -Force $Output) -and -not (Test-Path (Join-Path $Output $exe))) { throw "$Output is not empty and holds no earlier build" }
        Remove-Item -Recurse -Force $Output
    }
    $app = @('publish', (Join-Path $PSScriptRoot 'App\App.csproj'), '-c', 'Release', "-p:Version=$appVersion")
    if ($UpdateTest) { $app += '-p:UpdateTest=true' }
    if ($CrashTest) { Invoke-Tool dotnet ($app + @('-p:CrashTest=true', '-o', (Join-Path $PSScriptRoot 'out\crash-test'))) }
    Invoke-Tool dotnet ($app + @('-o', $Output))
    # The browsers start it for the extension; the app registers the one in its own folder.
    Copy-Item (Join-Path $target 'release\rootvault-native-host.exe') $Output
    & (Join-Path $PSScriptRoot 'licenses.ps1') -Output (Join-Path $Output 'licenses')
    if ($Checks) {
        Invoke-Tool dotnet @('publish', (Join-Path $PSScriptRoot 'BridgeCheck\BridgeCheck.csproj'), '-c', 'Release', '-o', (Join-Path $PSScriptRoot 'out\bridge-check'))
    }
} finally {
    Pop-Location
}
Write-Host "Built $(Join-Path $Output $exe), version $appVersion"
