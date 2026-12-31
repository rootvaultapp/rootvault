<#
.SYNOPSIS
    Try the installer and an update from beginning to end, with a build made for this.
.DESCRIPTION
    The app of the test has a name, a folder and an entry among the installed apps of its own, and
    takes updates only from this computer, signed with a key made here. An installed Rootvault, its
    vaults and its connection to the browsers stay as they are. Everything goes again at the end.
    Needs a desktop that is not locked; leave mouse and keyboard alone while it runs. It stops when
    somebody uses them.
    Before: windows/build.ps1 -Checks, for bridge-check.
#>
[CmdletBinding()]
param(
    # ISCC.exe, see installer.ps1.
    [string]$Iscc,
    # Save pictures here.
    [string]$Shots,
    # Take them in dark too. That switches this user's Windows for a moment.
    [switch]$Looks,
    # Use the installers of the last run.
    [switch]$NoBuild,
    # Only build.
    [switch]$BuildOnly
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
$work = Join-Path $PSScriptRoot 'out\update-test'
$sign = Join-Path $work 'update_sign.exe'
$key = Join-Path $work 'key'
$first, $second = 60001, 60002
if (-not $NoBuild) {
    foreach ($number in $first, $second) {
        $folder = Join-Path $work 'app'
        & (Join-Path $PSScriptRoot 'build.ps1') -UpdateTest $work -TestBuild $number -Output $folder
        & (Join-Path $PSScriptRoot 'installer.ps1') -Iscc $Iscc -App $folder -Output $work
        Remove-Item -Recurse $folder
    }
}
if ($BuildOnly) { return }

$ClipboardText = ''
. (Join-Path $PSScriptRoot 'ui-common.ps1')
Add-Type -Namespace Test -Name Box -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string type, string title);
[DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
[DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
[DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr window);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr window, System.Text.StringBuilder text, int size);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr window, System.Text.StringBuilder text, int size);
[DllImport("user32.dll")] static extern bool PostMessageW(IntPtr window, uint message, IntPtr what, IntPtr data);
delegate bool Each(IntPtr window, IntPtr data);
[DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr window, Each each, IntPtr data);
public static string Text(IntPtr w) { var t = new System.Text.StringBuilder(2000); GetWindowTextW(w, t, 2000); return t.ToString(); }
// A visible window of one of these processes, by its class.
public static IntPtr Find(string type, int[] processes) {
    for (IntPtr w = FindWindowExW(IntPtr.Zero, IntPtr.Zero, type, null); w != IntPtr.Zero; w = FindWindowExW(IntPtr.Zero, w, type, null)) {
        uint owner; GetWindowThreadProcessId(w, out owner);
        if (IsWindowVisible(w) && System.Array.IndexOf(processes, (int)owner) >= 0) return w;
    }
    return IntPtr.Zero;
}
public static System.Collections.Generic.List<string> Texts(IntPtr window) {
    var all = new System.Collections.Generic.List<string>();
    EnumChildWindows(window, delegate(IntPtr w, IntPtr d) { if (IsWindowVisible(w)) { string t = Text(w); if (t.Length > 0) all.Add(t.Replace("&", "").Trim()); } return true; }, IntPtr.Zero);
    return all;
}
// Answers a message box. Windows writes its buttons in the user's language, so by their number.
public static void Answer(IntPtr box, int button) { PostMessageW(box, 0x111, (IntPtr)button, IntPtr.Zero); }
// Presses a button by its text, without the focus or the mouse.
public static bool Press(IntPtr window, string text) {
    bool done = false;
    EnumChildWindows(window, delegate(IntPtr w, IntPtr d) {
        var type = new System.Text.StringBuilder(100); GetClassNameW(w, type, 100);
        if (done || !IsWindowVisible(w) || !IsWindowEnabled(w) || !type.ToString().Contains("Button") || Text(w).Replace("&", "").Trim() != text) return true;
        done = PostMessageW(w, 0xF5, IntPtr.Zero, IntPtr.Zero); // BM_CLICK
        return false;
    }, IntPtr.Zero);
    return done;
}
'@

$name = 'Rootvault (installer test)'
$exe = 'rootvault-windows-test.exe'
$target = Join-Path $env:LOCALAPPDATA "Programs\$name"
$installed = Join-Path $target $exe
$entry = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{BC9B9EB1-3493-4A7A-AA32-8E2CBEF9EFF9}_is1'
$menu = Join-Path ([Environment]::GetFolderPath('Programs')) "$name.lnk"
$desktop = Join-Path ([Environment]::GetFolderPath('Desktop')) "$name.lnk"
$reports = 'HKCU:\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications'
$theme = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
$bridgeCheck = Join-Path $PSScriptRoot 'out\bridge-check\bridge-check.exe'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('rootvault-installer-test-' + [Guid]::NewGuid().ToString('N'))
$served = Join-Path $temp 'server'
$testHome = Join-Path $temp 'home'
$password = 'test master'
$old = Join-Path $work "rootvault-setup-0.1.$first.exe"
$new = Join-Path $work "rootvault-setup-0.1.$second.exe"
$quiet = '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART'
foreach ($file in $bridgeCheck, $sign, $old, $new) { if (-not (Test-Path $file)) { throw "$file is missing" } }
if ((Test-Path $entry) -or (Test-Path $target)) { throw 'something of an earlier test is still installed' }

# What must be the same afterwards: the browsers' connection, and what else is in these places.
function Get-Others {
    $all = @($hostKeys | Where-Object { Test-Path $_ } | ForEach-Object { "$_ $((Get-Item $_).GetValue(''))" })
    if (Test-Path $hostFiles) { $all += Get-ChildItem $hostFiles -File | ForEach-Object { "$($_.Name) $((Get-FileHash $_.FullName).Hash)" } }
    if (Test-Path $reports) { $all += (Get-Item $reports).Property | Sort-Object }
    $all -join "`n"
}
function Get-Installed { @(Get-ChildItem $target -Recurse -File -Force | Where-Object { $_.Name -notlike 'unins*' } | ForEach-Object { "$($_.FullName.Substring($target.Length + 1)) $((Get-FileHash $_.FullName).Hash)" }) -join "`n" }
function Get-Version { (Get-Item $installed).VersionInfo.ProductVersion -replace '\+.*' }
# Setup unpacks itself and goes on as another process; both lie in folders of the test or of Setup.
function Get-SetupIds { @(Get-CimInstance Win32_Process -Filter "Name like 'rootvault-setup-0.1.6000%' or Name like 'unins%' or Name like '_unins%' or Name like '_iu14D2N%'" | Where-Object { "$($_.CommandLine)" -match 'rootvault' } | ForEach-Object ProcessId) }
function Start-Setup([string]$File, [string[]]$Arguments) {
    $script:setup = if ($Arguments) { Start-Process $File $Arguments -PassThru } else { Start-Process $File -PassThru }
    [void]$setup.Handle
}
function Wait-Setup([int]$Seconds = 90) { [void](Wait-For { $setup.HasExited } 'the end of the installer' $Seconds); $setup.ExitCode }
function Wait-Box([string]$Type, [string]$What) { Wait-For { $w = [Test.Box]::Find($Type, @(Get-SetupIds)); if ($w -ne [IntPtr]::Zero) { $w } } $What 30 }
function Push-Button($Box, [string]$Text) { [void](Wait-For { [Test.Box]::Press($Box, $Text) } "the button $Text" 60) }
$ok, $cancel, $yes = 2, 2, 6 # A box with OK alone counts it as Cancel.
function Close-Box($Box, [int]$Button) {
    [Test.Box]::Answer($Box, $Button)
    [void](Wait-For { [Test.Box]::Find('#32770', @(Get-SetupIds)) -ne $Box } 'the end of the message' 10)
}
function Save-Box($Box, [string]$Name) {
    if (-not $Shots) { return }
    Start-Sleep -Milliseconds 700
    $app = $window
    $script:window = $Box
    try { Save-Window (Join-Path $Shots "$Name.png") } finally { $script:window = $app }
}
# The app that Setup started.
function Use-App([string]$Ready = 'Password') {
    $script:process = Wait-For { Get-Process ([IO.Path]::GetFileNameWithoutExtension($exe)) -ErrorAction Ignore | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1 } 'the app' 60
    [void]$process.Handle
    $script:window = $process.MainWindowHandle
    $script:root = $automation::FromHandle($window)
    [void](Wait-For { Find-Id $Ready } 'the first page')
}
function Start-Connector {
    $start = New-Object Diagnostics.ProcessStartInfo (Join-Path $target 'rootvault-native-host.exe')
    ($start.UseShellExecute, $start.RedirectStandardInput, $start.RedirectStandardOutput, $start.CreateNoWindow) = $false, $true, $true, $true
    $script:connector = [Diagnostics.Process]::Start($start)
}
function Publish([string]$Setup, [string[]]$Changes, [string]$With = $key) {
    $list = Join-Path $temp 'changes.txt'
    [IO.File]::WriteAllLines($list, $Changes)
    $manifest = (& $sign manifest $Setup $list) -join "`n"
    [IO.File]::WriteAllText((Join-Path $temp 'manifest.json'), $manifest)
    & $sign sign (Join-Path $temp 'manifest.json') (Join-Path $served 'latest.json') $With | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'could not sign' }
}
function Start-Server([int]$Speed) {
    Stop-Server
    $start = New-Object Diagnostics.ProcessStartInfo $bridgeCheck, "files `"$served`" 47653 $Speed"
    ($start.UseShellExecute, $start.RedirectStandardInput, $start.RedirectStandardOutput, $start.CreateNoWindow) = $false, $true, $true, $true
    $script:server = [Diagnostics.Process]::Start($start)
    if ($server.StandardOutput.ReadLine() -ne 'listens') { throw 'the server did not start' }
}
function Stop-Server { if ($script:server) { $server.StandardInput.Close(); [void]$server.WaitForExit(5000); $script:server = $null } }
function Get-Requests { $log = Join-Path $served 'requests.log'; if (Test-Path $log) { @([IO.File]::ReadAllLines($log)) } else { @() } }
function Get-Update { [IO.File]::ReadAllText((Join-Path $testHome 'updates.json')) | ConvertFrom-Json }
function Show-Updates { Go-To 'SettingsItem'; Show-Element 'AutomaticUpdates' }
function Check-Now([string]$Answer, [string]$What) {
    Press 'CheckUpdates'
    Check ([bool](Wait-For { $t = Get-Name 'UpdateStatus'; $t -like $Answer } "the answer $Answer" 30)) $What
}
function Set-Dark([bool]$On) { Set-ItemProperty $theme AppsUseLightTheme $(if ($On) { 0 } else { $light }); Send-ThemeChange; Start-Sleep -Milliseconds 800 }

$light = (Get-ItemProperty $theme).AppsUseLightTheme
$setup = $process = $server = $connector = $held = $null
$window = [IntPtr]::Zero
$stopped = $false
$oldHome = $env:ROOTVAULT_HOME
$others = Get-Others
if ($Shots) {
    New-Item -ItemType Directory -Force $Shots | Out-Null
    [Test.Win]::mouse_event(1, 1, 0, 0, [IntPtr]::Zero); [Test.Win]::mouse_event(1, -1, 0, 0, [IntPtr]::Zero)
    Set-OwnInput
    [void][Test.Win]::SetThreadExecutionState([uint32]2147483650)
    Start-Sleep -Seconds 3
}
try {
    New-Item -ItemType Directory $temp, $served | Out-Null
    & $bridgeCheck demo $temp $password | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'could not make the test vault' }
    [IO.File]::WriteAllText((Join-Path $testHome 'gui.json'), '{"browser_extension": false, "hello_asked": true, "width": 900, "height": 700}')
    $env:ROOTVAULT_HOME = $testHome
    Use-StandIns

    Write-Host 'install'
    if ($Looks) {
        Set-Dark $true
        Start-Setup $old
        $box = Wait-Box 'TWizardForm' 'the installer'
        Save-Box $box 'setup-dark'
        Push-Button $box 'Cancel'
        Push-Button (Wait-Box 'TTaskDialogForm' 'the question') 'Yes' # Its own window in dark.
        Check ((Wait-Setup) -ne 0 -and -not (Test-Path $target)) 'cancelled on the first page, it leaves nothing'
        Set-Dark $false
    }
    Start-Setup $old
    $box = Wait-Box 'TWizardForm' 'the installer'
    $texts = [Test.Box]::Texts($box)
    Check ([bool]($texts -match 'no human has reviewed it') -and [bool]($texts -match "0\.1\.$first, for your account only")) 'the first page says what it is and for whom'
    Save-Box $box 'setup-light'
    Push-Button $box 'Install'
    $box = Wait-For { $w = [Test.Box]::Find('TWizardForm', @(Get-SetupIds)); if ($w -ne [IntPtr]::Zero -and ([Test.Box]::Texts($w) -match 'is installed$')) { $w } } 'the last page' 90
    Save-Box $box 'setup-done-light'
    Push-Button $box 'Finish'
    Check ((Wait-Setup) -eq 0) 'one click installs it, one more ends the installer'
    Use-App
    Check ($process.Path -eq $installed) 'and starts the app'
    $value = Get-ItemProperty $entry
    Check ($value.DisplayName -eq $name -and $value.DisplayVersion -eq "0.1.$first" -and $value.InstallLocation.TrimEnd('\') -eq $target) 'Windows lists it among the apps of this account'
    Check ((Test-Path $menu) -and -not (Test-Path $desktop)) 'it is in the Start menu, and not on the desktop'
    $listed = @([IO.File]::ReadAllLines((Join-Path $target 'installed-files.txt')) | Sort-Object)
    $there = @(Get-ChildItem $target -Recurse -File -Force | ForEach-Object { $_.FullName.Substring($target.Length + 1) } | Where-Object { $_ -notlike 'unins000.*' } | Sort-Object)
    Check (($listed -join '|') -eq ($there -join '|')) "the folder holds the $($listed.Count) files of the app and nothing else"
    Check ((Get-Others) -eq (@($others -split "`n") + $exe -join "`n").Trim() -or (Get-Others) -like "*$exe*") 'the app keeps itself out of the error reports of Windows'

    Write-Host 'looking for updates'
    Open-Vault
    if (Test-Tpm) { Close-Offer }
    Show-Updates
    Check ([bool](Find-Name "Version 0.1.$first") -and (Get-Name 'UpdateStatus') -eq 'Not checked yet.') 'the settings show the version'
    Check-Now '*did not answer*' 'without the server, it says so'
    Start-Server 100
    Check-Now 'There is no update information on the server yet.' 'and when the server has nothing yet'
    & $sign keygen (Join-Path $temp 'other-key') | Out-Null
    Publish $new 'Not from Rootvault' (Join-Path $temp 'other-key')
    Check-Now '*not signed by Rootvault*' 'a version signed with another key is none'
    Save-Shot 'update-wrong-key-light'
    Publish $old 'The same version'
    Check-Now 'This is the newest version. Last checked*' 'the version that runs is no update'
    Save-Shot 'updates-light'
    Check (-not (Find-Id 'GetUpdate')) 'and nothing is offered'
    Check (Test-On (Find-Id 'AutomaticUpdates')) 'looking once a day is on'
    Switch-Element (Find-Id 'AutomaticUpdates')
    Check ([bool](Wait-For { -not (Get-Update).automatic } 'the file' 5)) 'and can be switched off'
    Switch-Element (Find-Id 'AutomaticUpdates')
    [void](Wait-For { (Get-Update).automatic } 'the file' 5)
    $line = (Get-Requests)[-1]
    Check ($line -match '^GET /latest\.json ' -and $line -notmatch "0\.1\.|$first|Cookie" -and $line -match 'User-Agent: rootvault(;|$)') "a request says nothing about this computer ($($line -replace '^\S+ \S+ '))"
    Check (Close-App) 'the app closes'

    Write-Host 'the offer'
    Publish $new 'Searching finds notes too', 'The lock is faster with large vaults', 'Fixes the size of the window on a second screen'
    # A day later, for the app.
    $state = Get-Update; $state.checked = $state.checked - 86400000 * 1.1
    [IO.File]::WriteAllText((Join-Path $testHome 'updates.json'), ($state | ConvertTo-Json))
    $before = (Get-Requests).Count
    Start-App $installed
    [void](Wait-For { (Get-Requests).Count -gt $before } 'the question to the server' 60)
    Start-Sleep -Seconds 1
    Check (-not (Find-Id 'OfferButton')) 'after a day it asks by itself, and says nothing while it is locked'
    Open-Vault
    [void](Wait-For { Find-Id 'OfferButton' } 'the offer' 15)
    Check ([bool](Find-Name "Rootvault 0.1.$second is available") -and [bool]((Get-Texts) -match 'Searching finds notes too')) 'after unlocking it offers the new version, with the changes'
    Save-Shot 'update-offer-light'
    if ($Looks) { Set-Dark $true; Save-Shot 'update-offer-dark'; Set-Dark $false }
    Close-Offer
    Lock-App
    Open-Vault
    Start-Sleep -Seconds 12
    Check (-not (Find-Id 'OfferButton')) 'closed, it does not come back'
    Show-Updates
    Check ([bool](Find-Id 'GetUpdate') -and (Get-Name 'UpdateVersion') -eq "Rootvault 0.1.$second") 'in the settings it is still there'
    Save-Shot 'update-known-light'
    if ($Looks) { Set-Dark $true; Save-Shot 'update-known-dark'; Set-Dark $false }
    Check (Close-App) 'the app closes'

    Write-Host 'downloading'
    Copy-Item $new $served
    $file = Join-Path $served (Split-Path $new -Leaf)
    # As if it had not been offered yet.
    $state = Get-Update; $state.offered = 0
    [IO.File]::WriteAllText((Join-Path $testHome 'updates.json'), ($state | ConvertTo-Json))
    Start-App $installed
    Open-Vault
    Press 'OfferButton'
    [void](Wait-For { (Get-Name 'UpdateReceived') -match '^[1-9]\d* of \d+ MB$' } 'the progress' 30)
    Start-Sleep -Milliseconds 500
    Check (-not (Find-Id 'OfferButton') -and -not (Find-Id 'UpdateProgress').Current.IsOffscreen) 'the button of the offer leads to the settings, where the download runs'
    Save-Shot 'update-download-light'
    if ($Looks) { Set-Dark $true; Save-Shot 'update-download-dark'; Set-Dark $false }
    Press 'StopUpdate'
    [void](Wait-For { Find-Id 'GetUpdate' } 'the end of the download' 10)
    Check (@(Get-ChildItem (Join-Path $testHome 'updates') -Recurse -File -ErrorAction Ignore).Count -eq 0) 'a download can be stopped, and leaves nothing'
    Start-Server 20000
    $bytes = [IO.File]::ReadAllBytes($file); $bytes[1000000] = $bytes[1000000] -bxor 1
    [IO.File]::WriteAllBytes($file, $bytes)
    Press 'GetUpdate'
    Check ([bool](Wait-For { (Get-Name 'UpdateStatus') -like '*not the file Rootvault signed*' } 'the message' 60)) 'a changed installer is not started'
    Show-Element 'AutomaticUpdates'
    Check (@(Get-ChildItem (Join-Path $testHome 'updates') -Recurse -File -ErrorAction Ignore).Count -eq 0 -and (Get-Version) -eq "0.1.$first") 'but deleted'
    Save-Shot 'update-changed-light'
    Copy-Item $new $served -Force
    Publish $old 'An old version'
    Check-Now '*older version than before*' 'the server cannot go back to an old version'
    Publish $new 'Searching finds notes too', 'The lock is faster with large vaults', 'Fixes the size of the window on a second screen'

    Write-Host 'the update'
    Start-Connector
    $app = $process
    Press 'GetUpdate'
    if ($Shots) { try { Save-Box (Wait-Box 'TWizardForm' 'the installer at work') 'update-installing-light' } catch { if ("$_" -eq $leave) { throw } } }
    [void](Wait-For { $app.HasExited } 'the end of the old version' 60)
    Use-App
    Check ((Get-Version) -eq "0.1.$second" -and [bool](Find-Name "Rootvault is up to date now: version 0.1.$second.")) 'the new version starts and says so'
    Check (Test-Locked) 'it is locked'
    Save-Shot 'updated-light'
    Check (-not $connector.HasExited -and (Test-Path (Join-Path $target '.rootvault-old\*\rootvault-native-host.exe'))) 'the connector a browser had started runs on'
    Check (-not (Test-Path (Join-Path $target '.rootvault-new'))) 'the new files are in place'
    Check ((Get-ItemProperty $entry).DisplayVersion -eq "0.1.$second") 'Windows lists the new version'
    Open-Vault
    Show-Updates
    Check (-not (Find-Id 'GetUpdate')) 'nothing is newer now'
    $connector.StandardInput.Close(); [void]$connector.WaitForExit(5000)
    [void](Wait-For { -not (Test-Path (Join-Path $target '.rootvault-old')) -and -not (Test-Path (Join-Path $testHome 'updates')) } 'the app to clean up' 90)
    Check $true 'after a minute the app removes the old files and the download'

    Write-Host 'installing over it'
    Go-To 'ItemsItem'
    Press 'NewButton'; Press-Name 'Login'
    Set-Text (Wait-For { Find-Id 'ItemName' } 'the form') 'Not saved yet'
    Start-Setup $new
    Push-Button (Wait-Box 'TWizardForm' 'the installer') 'Install'
    [void](Wait-For { Find-Id 'Question' } 'the question about the form' 15)
    Save-Shot 'close-question-light'
    $box = Wait-Box '#32770' 'the message of the installer'
    Check ([bool]([Test.Box]::Texts($box) -match 'still open')) 'the installer waits for unsaved changes'
    Save-Box $box 'setup-open-light'
    Answer 'Cancel'
    Check ((Get-Value (Find-Id 'ItemName')) -eq 'Not saved yet') 'the form is still there'
    Close-Box $box $cancel
    Push-Button (Wait-Box 'TWizardForm' 'the installer') 'Cancel'
    Check ((Wait-Setup) -ne 0 -and -not $process.HasExited) 'and the installation can be given up'
    Start-Setup $new $quiet
    [void](Wait-For { Find-Id 'Question' } 'the question about the form' 15)
    Check ((Wait-Setup) -ne 0 -and -not $process.HasExited) 'without a window it gives up by itself'
    Answer "Don't save"
    Start-Connector
    $files = Get-Installed
    Start-Setup $new $quiet
    Check ((Wait-Setup) -eq 0 -and $process.HasExited -and $process.ExitCode -eq 0) 'with nothing to lose, the app closes for the installer'
    Check ((@(Get-Installed) -split "`n" | Where-Object { $_ -notlike '.rootvault-old*' }) -join "`n" -eq $files) 'the same version over itself changes nothing'

    Write-Host 'when it fails'
    $files = Get-Installed
    $held = [IO.File]::Open((Join-Path $target 'zh-TW\Microsoft.ui.xaml.dll.mui'), 'Open', 'Read', 'None')
    Start-Setup $old ($quiet + '/UPDATE=1')
    Check ((Wait-Setup) -ne 0) 'a file that cannot be replaced ends the installation'
    $held.Close(); $held = $null
    Use-App
    Check ((Get-Installed) -eq $files -and (Get-ItemProperty $entry).DisplayVersion -eq "0.1.$second") 'everything is as before'
    Check ([bool]((Get-Texts) -match 'could not be installed')) 'the version that was there starts and says so'
    Save-Shot 'update-failed-light'
    Check (Close-App) 'and works'
    Start-Setup $old $quiet
    [void](Wait-For { @(Get-ChildItem (Join-Path $target '.rootvault-new') -Recurse -File -ErrorAction Ignore).Count -gt 20 } 'half of the files' 60)
    Get-SetupIds | ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction Ignore }
    [void](Wait-Setup)
    Check ((Get-Version) -eq "0.1.$second" -and (Test-Path (Join-Path $target '.rootvault-new'))) 'the installer dies in the middle'
    Start-App $installed
    Check (Close-App) 'and the version that was there still works'
    Start-Setup $new ($quiet + '/TASKS=desktop')
    Check ((Wait-Setup) -eq 0 -and -not (Test-Path (Join-Path $target '.rootvault-new')) -and (Test-Path $desktop)) 'installing it again puts that right, this time with an icon on the desktop'

    Write-Host 'uninstall'
    [IO.File]::WriteAllText((Join-Path $target 'of the user.txt'), 'stays')
    Start-App $installed
    $homeBefore = @(Get-ChildItem $testHome -Recurse -File | ForEach-Object { $_.FullName }) -join '|'
    $remove = (Get-ItemProperty $entry).UninstallString.Trim('"')
    Start-Setup $remove
    $box = Wait-Box '#32770' 'the question'
    Check ([bool]([Test.Box]::Texts($box) -match 'Your vaults stay')) 'it says that the vaults stay'
    Save-Box $box 'uninstall-question-light'
    Close-Box $box $yes
    $box = Wait-For { $w = [Test.Box]::Find('#32770', @(Get-SetupIds)); if ($w -ne [IntPtr]::Zero -and ([Test.Box]::Texts($w) -match 'was removed')) { $w } } 'the last message' 60
    Check ([bool]([Test.Box]::Texts($box) -match '%LOCALAPPDATA%\\rootvault')) 'and where they are'
    Save-Box $box 'uninstall-done-light'
    Close-Box $box $ok
    [void](Wait-Setup)
    Check ($process.HasExited -and $connector.HasExited) 'the app and the connector have ended'
    [void](Wait-For { -not @(Get-SetupIds).Count } 'the end of the uninstaller' 20)
    # The uninstaller removes itself last.
    $left = { @(Get-ChildItem $target -Recurse -Force | ForEach-Object Name) -join '|' }
    for ($i = 0; (& $left) -ne 'of the user.txt' -and $i -lt 50; $i++) { Start-Sleep -Milliseconds 200 }
    Check ((& $left) -eq 'of the user.txt') "only a file of the user is left in the folder ($(& $left))"
    Remove-Item -Recurse $target
    Check (-not (Test-Path $entry) -and -not (Test-Path $menu) -and -not (Test-Path $desktop)) 'the entry and the icons are gone'
    Check ((@(Get-ChildItem $testHome -Recurse -File | ForEach-Object { $_.FullName }) -join '|') -eq $homeBefore) 'the vaults are still there'
    Check ((Get-Others) -eq $others) 'the browsers and the other programs are as they were'
} catch {
    $ending = $true
    if ($_.Exception.Message -eq $leave) { $stopped = $true }
    $failures++
    Write-Host "  FAIL $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    if ($process -and -not $process.HasExited) { try { Save-Shot 'failure' } catch { } }
    foreach ($type in 'TWizardForm', '#32770') {
        $box = [Test.Box]::Find($type, @(Get-SetupIds))
        if ($box -ne [IntPtr]::Zero) { Write-Host "       the installer shows: $([Test.Box]::Texts($box) -join ' | ')"; Save-Box $box 'failure-setup' }
    }
} finally {
    $ending = $true
    if ($held) { $held.Close() }
    Set-ItemProperty $theme AppsUseLightTheme $light; Send-ThemeChange
    Get-SetupIds | ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction Ignore }
    foreach ($one in $process, $connector) { if ($one -and -not $one.HasExited) { $one.Kill(); $one.WaitForExit() } }
    Stop-Server
    if (Test-Path $entry) {
        $remove = (Get-ItemProperty $entry).UninstallString.Trim('"')
        if (Test-Path $remove) { Start-Process $remove $quiet -Wait }
        for ($i = 0; (Test-Path $entry) -and $i -lt 40; $i++) { Microsoft.PowerShell.Utility\Start-Sleep -Milliseconds 500 }
        if (Test-Path $entry) { Remove-Item -Recurse $entry }
    }
    foreach ($one in $target, $menu, $desktop) { if (Test-Path $one) { Remove-Item -Recurse -Force $one } }
    if (Test-Path $reports) { Remove-ItemProperty $reports $exe -ErrorAction Ignore }
    $env:ROOTVAULT_HOME = $oldHome
    Remove-StandIns
    Remove-Item -Recurse -Force $temp -ErrorAction SilentlyContinue
}
if ($stopped) { Write-Host $leave; exit 3 }
if ($failures) { Write-Host "$failures check(s) failed"; exit 1 }
Write-Host 'all checks passed'
