<#
.SYNOPSIS
    Drive the built app through Windows UI Automation, with a made-up vault in a temporary folder.
.DESCRIPTION
    Build first: windows/build.ps1 -Checks -CrashTest. Needs a desktop that is not locked; leave
    mouse and keyboard alone while it runs. The clipboard part is skipped when something is in the
    clipboard: the test neither reads nor replaces it, see -ClipboardText for the exception.
#>
[CmdletBinding()]
param(
    # Default: the one build.ps1 made.
    [string]$App,
    # Save pictures of the app's own window here.
    [string]$Shots,
    # The test may also replace what is in the clipboard if that is exactly this text.
    [string]$ClipboardText,
    # Also switch this user's Windows to dark, high contrast and 150 % text for a moment, to see
    # the app follow. Put back at the end.
    [switch]$Looks,
    # Leave out the four minutes of waiting for the idle lock.
    [switch]$NoIdle
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
if (-not $App) { $App = Join-Path $PSScriptRoot 'out\app\rootvault-windows.exe' }
. (Join-Path $PSScriptRoot 'ui-common.ps1')

# One picture of each page, with the vault open before and after.
function Save-Pages([string]$Look) {
    Search-Items ('m' + [char]0xFC + 'ller')
    Select-Element (Wait-For { $r = @(Get-Rows 'Items'); if ($r.Count -eq 1) { $r[0] } } 'one search result')
    [void](Wait-For { Find-Name 'Show Password' } 'the item')
    Search-Items ''
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 5 } 'all items')
    Save-Shot "item-$Look"
    # Example <Mail> has a tag, an earlier password and a one-time code.
    Set-Filter 'Work'
    Save-Shot "filters-$Look"
    Close-Filter
    Select-Element (Wait-For { $r = @(Get-Rows 'Items'); if ($r.Count -le 3 -and $r.Count -gt 0) { $r | Where-Object { $_.Current.Name -like 'Example*' } } } 'the filtered list')
    Press-Name 'Show One-time code'
    [void](Wait-For { (Get-Texts) -match '^\d{6}$' } 'the code')
    Save-Shot "list-$Look"
    Press 'EditButton'; [void](Wait-For { Find-Id 'ItemName' } 'the form')
    Save-Shot "edit-$Look"
    (Find-Id 'TagName').SetFocus()
    Save-Shot "edit-tags-$Look"
    Press 'CancelButton'
    Press 'HistoryButton'; [void](Wait-For { Find-Id 'Groups'; Find-Id 'BackButton' } 'the history')
    Save-Shot "history-$Look"
    Press 'BackButton'
    Press 'ClearFilter'
    Set-Filter 'Active', 'Trash'
    Close-Filter
    Select-Element (Wait-For { @(Get-Rows 'Items') | Where-Object { $_.Current.Name -like 'Forum*' } | Select-Object -First 1 } 'the trash')
    [void](Wait-For { Find-Id 'PurgeButton' } 'the item in the trash')
    Save-Shot "trash-$Look"
    Press 'PurgeButton'; [void](Wait-For { Find-Id 'Question' } 'the question')
    Save-Shot "question-$Look"
    Answer 'Cancel'
    Press 'ClearFilter'
    [void](Wait-For { -not (Find-Id 'ClearFilter') } 'the end of the filter')
    # This one has a date.
    Open-Item 'Passport'
    Save-Shot "date-item-$Look"
    Press 'EditButton'; Press-Name 'Pick Valid until from a calendar'
    [void](Wait-For { Find-Id 'Calendar' } 'the calendar')
    Save-Shot "date-$Look"
    Send-Keys '{ESC}'; [void](Wait-For { -not (Find-Id 'Calendar') } 'the end of the calendar' 5)
    Press 'CancelButton'; [void](Wait-For { Find-Id 'EditButton' } 'the item')
    Search-Items ''
    Press 'NewButton'
    [void](Wait-For { Find-Name 'Credit Card' } 'the types' 5)
    Save-Shot "types-$Look"
    Press-Name 'Login'
    [void](Wait-For { Find-Id 'ItemName' } 'the form')
    Save-Shot "new-$Look"
    Press-Name 'Generate Password'
    [void](Wait-For { Find-Id 'UseButton' } 'the generator in the form')
    Save-Shot "new-generator-$Look"
    Press 'BackButton'
    Press 'CancelButton'
    [void](Wait-For { Find-Id 'Items' } 'the list')
    Go-To 'GeneratorItem'; [void](Wait-For { $o = Find-Id 'Output'; $o -and (Get-Value $o) } 'the generator')
    Save-Shot "generator-$Look"
    Press 'HistoryButton'; [void](Wait-For { Find-Id 'ClearButton' } 'the generated values')
    Save-Shot "generated-$Look"
    Go-To 'ItemsItem'; [void](Wait-For { Find-Id 'SyncButton' } 'the list')
    Rename-Item $store "$store away"
    Press 'SyncButton'; [void](Wait-For { (Get-Name 'SyncText') -like 'Offline*' } 'the failed sync')
    Save-Shot "offline-$Look"
    Rename-Item "$store away" $store
    Press 'SyncButton'; Wait-Synced 'the sync after that'
    Go-To 'TagsItem'; [void](Wait-For { Find-Name 'Edit the tag Work' } 'the tags')
    Save-Shot "tags-$Look"
    Press-Name 'Edit the tag Work'; [void](Wait-For { Find-Id 'TagNameBox' } 'the form of the tag')
    Save-Shot "tag-$Look"
    Answer 'Cancel'
    Go-To 'WatchtowerItem'; [void](Wait-For { (Get-Name 'WatchtowerSummary') -like '*checked on*' } 'the findings')
    Save-Shot "watchtower-$Look"
    Press 'CheckBreaches'; [void](Wait-For { Find-Id 'Question' } 'the question')
    Save-Shot "breaches-$Look"
    Answer 'Cancel'
    Go-To 'TypesItem'; [void](Wait-For { Find-Id 'NewType' } 'the item types')
    Save-Shot "item-types-$Look"
    Press 'NewType'; [void](Wait-For { Find-Id 'TypeName' } 'the form of the type')
    Save-Shot "type-form-$Look"
    Press 'CancelType'
    Go-To 'DevicesItem'; [void](Wait-For { $b = Find-Id 'ScanDevice'; $b -and $b.Current.IsEnabled } 'the devices')
    Save-Shot "devices-$Look"
    [void](& $bridgeCheck draw-qr $camera 'https://example.org')
    Press 'ScanDevice'; [void](Wait-For { (Get-Name 'ScanProblem') -like '?*' } 'the message about another code' 10)
    Save-Shot "scan-$Look"
    Answer 'Cancel'
    Clear-Camera
    Press 'MakePaper'; [void](Wait-For { $n = Find-Id 'PaperName'; $n -and (Get-Value $n) } 'the form of the paper backup')
    Save-Shot "paper-$Look"
    (Find-Id 'CreatePaper').GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView()
    Save-Shot "paper-end-$Look"
    Press 'CancelPaper'
    Go-To 'VaultItem'
    (Wait-For { Find-Id 'WifiSync' } 'the switch for the networks').GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView()
    Save-Shot "wifi-$Look"
    (Wait-For { Find-Id 'Travel' } 'Travel Mode').GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView()
    Save-Shot "vault-end-$Look"
    Press 'Travel'; [void](Wait-For { Find-Id 'Question' } 'the list for the trip')
    Save-Shot "travel-$Look"
    Answer 'Continue'; [void](Wait-For { Find-Id 'Secret1' } 'the question')
    Save-Shot "travel-secrets-$Look"
    Answer 'Cancel'
    Go-To 'SettingsItem'; [void](Wait-For { Find-Id 'Idle' } 'the settings')
    Save-Shot "settings-$Look"
    (Find-Id 'Tray').GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView()
    Save-Shot "settings-tray-$Look"
    (Find-Id 'OtherBrowsers').GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Expand()
    (Wait-For { Find-Id 'BrowserKey' } 'the box for the key' 5).SetFocus()
    Save-Shot "browsers-$Look"
    Show-Element 'UpdateStatus'
    Save-Shot "updates-$Look"
    Go-To 'SecurityItem'
    (Wait-For { Find-Id 'UseHello' } 'the switch for Windows Hello').GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView()
    Save-Shot "security-$Look"
    Go-To 'VaultsItem'; Press 'AddButton'
    Select-Element (Wait-For { Find-Name 'Join a vault with QR codes or files' } 'the ways to a vault')
    Press 'Go'; [void](Wait-For { Find-Id 'QrCode' } 'the QR code' 20)
    Save-Shot "join-qr-$Look"
    Press 'CancelJoin'; Answer 'Cancel the request'
    Invoke-Element (Wait-For { Get-Rows 'List' | Where-Object { $_.Current.Name -like 'Personal*' } } 'the list of vaults')
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 5 } 'the items')
    Go-To 'AboutItem'; [void](Wait-For { Find-Name 'Licenses of the Rust libraries' } 'the about page')
    Save-Shot "about-$Look"
    Lock-App
    Save-Shot "unlock-$Look"
    Open-Vault
}

# Both offers as they look now; the vault was just opened, and is open again after it.
function Reset-Offers {
    $file = Join-Path $testHome 'settings.json'
    [IO.File]::WriteAllText($file, [IO.File]::ReadAllText($file).Replace('"tpm_bind_asked":true,', ''))
}
function Save-Offers([string]$Look) {
    foreach ($kind in 'tpm', 'hello') {
        if ($kind -eq 'tpm' -and -not (Test-Tpm)) { continue }
        try { [void](Wait-For { Find-Id 'OfferButton' } 'the offer' 5) } catch { if ("$_" -eq $leave -or $kind -eq 'tpm') { throw }; return }
        Check (-not (Find-Id 'OfferButton').Current.IsOffscreen) "the offer ($kind, $Look) can be reached"
        Save-Shot "offer-$kind-$Look"
        Close-Offer
        Lock-App
        Open-Vault
    }
}

# What the taskbar sends when somebody uses the icon: NIN_SELECT for a click, WM_CONTEXTMENU for
# the menu. The letter picks an entry of the menu.
function Use-TrayIcon([string]$Letter) {
    $owner = [Test.Win]::TrayWindow($process.Id)
    $message = [Test.Win]::RegisterWindowMessageW('RootvaultTrayIcon')
    if (-not $Letter) { [void][Test.Win]::PostMessageW($owner, $message, [IntPtr]::Zero, [IntPtr]0x400); return }
    [void][Test.Win]::PostMessageW($owner, $message, [IntPtr]((300 -shl 16) + 300), [IntPtr]0x7B)
    [void](Wait-For { [Test.Win]::HasMenu($process.Id) } 'the menu of the icon' 5)
    Start-Sleep -Milliseconds 300
    [void][Test.Win]::PostMessageW($owner, 0x102, [IntPtr][int][char]$Letter, [IntPtr]::Zero) # WM_CHAR
    [void](Wait-For { $process.HasExited -or -not [Test.Win]::HasMenu($process.Id) } 'the end of the menu' 5)
}
function Close-Window { $script:root.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close() }
function Wait-Window([bool]$Visible) { [bool](Wait-For { [Test.Win]::IsWindowVisible($window) -eq $Visible } "the window (visible: $Visible)" 5) }

$bridgeCheck = Join-Path $PSScriptRoot 'out\bridge-check\bridge-check.exe'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('rootvault-ui-test-' + [Guid]::NewGuid().ToString('N'))
$password = 'test ' + [char]0xE4 + [char]0xDF + ' master'
$theme = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
$access = 'HKCU:\Software\Microsoft\Accessibility'
$reports = 'HKCU:\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications'
$light = $null
$contrast = $null
$textScale = $null
$store = $null
$process = $null
$stopped = $false
$oldHome = $env:ROOTVAULT_HOME
if ($Shots) {
    New-Item -ItemType Directory -Force $Shots | Out-Null
    # The app draws nothing while the display is off. Move the mouse by a dot and back to wake it,
    # and keep it on until this process ends (ES_CONTINUOUS, ES_DISPLAY_REQUIRED).
    [Test.Win]::mouse_event(1, 1, 0, 0, [IntPtr]::Zero); [Test.Win]::mouse_event(1, -1, 0, 0, [IntPtr]::Zero)
    Set-OwnInput
    [void][Test.Win]::SetThreadExecutionState([uint32]2147483650)
    Start-Sleep -Seconds 3
}
Save-Host
$entry = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{E745790E-351A-4583-A638-AEE1F4A5D918}_is1'
$isInstalled = (Test-Path $entry) -and (Get-ItemProperty $entry).InstallLocation.TrimEnd('\') -eq (Split-Path (Resolve-Path $App))
# The app is in use in this account: its entry in the registry has to stay.
$inUse = (Test-Path $reports) -and (Get-Item $reports).Property -contains 'rootvault-windows.exe'
try {
    New-Item -ItemType Directory $temp | Out-Null
    & $bridgeCheck demo $temp $password | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'could not make the test vault' }
    $testHome = Join-Path $temp 'home'
    [IO.File]::WriteAllText((Join-Path $testHome 'gui.json'), ('{"clipboard_seconds": 3, "browser_extension": ' + (-not $hostInUse).ToString().ToLowerInvariant() + ', "width": 900, "height": 640}'))
    $store = Join-Path $temp 'store-Personal'
    $env:ROOTVAULT_HOME = $testHome
    Use-StandIns

    Write-Host 'start'
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Start-App
    Write-Host ("       the unlock screen is there after {0:0} ms" -f $clock.Elapsed.TotalMilliseconds)
    Check ((Wait-For { $n = (Find-Id 'Password').Current.Name; if ($n -eq 'Master password') { $n } } 'the label') -ne $null) 'the password box is called "Master password"'
    Check (-not (Find-Id 'UnlockButton').Current.IsEnabled) 'Unlock is off while the box is empty'
    Check ((Get-Size) -eq '900x640') "the window has the saved size ($(Get-Size))"
    $box = (Find-Id 'Password').Current.BoundingRectangle; $page = (Find-Id 'UnlockButton').Current.BoundingRectangle
    Check ([Math]::Abs($box.Left - $page.Left) -le 1 -and [Math]::Abs($box.Right - $page.Right) -le 1) 'the form is lined up'
    Check ((Find-Id 'UnlockItem') -and (Find-Id 'SettingsItem') -and (Find-Id 'AboutItem') -and -not (Find-Id 'ItemsItem') -and -not (Find-Id 'VaultsItem') -and -not (Find-Id 'LockItem')) 'while locked, the pane offers only what works then'
    Check ((Get-Item $reports).Property -contains 'rootvault-windows.exe') 'Windows Error Reporting is told to leave the app out'
    Save-Shot 'unlock-light'

    Write-Host 'unlock'
    Enter-Password 'wrong'
    $clock.Restart(); $slowest = 0; $probes = 0
    while (-not (Find-Name 'Wrong master password.')) {
        $x = [IntPtr]::Zero; $probe = [Diagnostics.Stopwatch]::StartNew()
        [void][Test.Win]::SendMessageTimeoutW($window, 0, [IntPtr]::Zero, $null, 2, 5000, [ref]$x)
        $slowest = [Math]::Max($slowest, $probe.ElapsedMilliseconds); $probes++
        if ($clock.Elapsed.TotalSeconds -gt 60) { throw 'no message for the wrong password' }
    }
    Check $true ("a wrong password gives a message (after {0:0} ms)" -f $clock.Elapsed.TotalMilliseconds)
    Check ($slowest -lt 200) "the window answers during the key derivation (slowest of $probes answers: $slowest ms)"
    Check (Test-Locked) 'and the vault stays locked'
    Save-Shot 'wrong-password-light'
    $clock.Restart()
    Open-Vault
    Write-Host ("       unlocked and opened after {0:0} ms" -f $clock.Elapsed.TotalMilliseconds)
    Check (-not (Find-Id 'List')) 'the right password opens the vault used last, without the list of vaults'

    Write-Host 'offers'
    # Never accepted here: the TPM and Windows Hello of this computer are not for this test.
    if (Test-Tpm) {
        [void](Wait-For { Find-Id 'OfferButton' } 'the offer of the TPM' 10)
        Check ([bool]((Get-Texts) -match '^Protect Rootvault with this computer.s TPM') -and [bool]((Get-Texts) -match 'pair it again from another device, or use a paper backup')) 'the TPM is offered, with the way back if it breaks'
        Save-Shot 'offer-tpm-light'
        Lock-App
        Check (-not (Find-Id 'OfferButton')) 'a lock takes the offer away'
        Open-Vault
        Close-Offer
        Lock-App
        Open-Vault
        Start-Sleep -Seconds 2
        Check (-not ((Get-Texts) -match '^Protect Rootvault with this computer.s TPM')) 'closed, it does not come back'
    } else { Write-Host '  SKIP the TPM: there is none' }
    Start-Sleep -Seconds 2
    $offered = [bool](Find-Id 'OfferButton')
    if ($offered) { Check ([bool]((Get-Texts) -match 'Anyone who knows the Windows PIN can open it too')) 'Windows Hello is offered, with what it means'; Save-Shot 'offer-hello-light' }
    Go-To 'SecurityItem'
    $switch = Wait-For { Find-Id 'UseHello' } 'the switch for Windows Hello'
    Check ($switch.Current.IsEnabled -eq $offered -and -not (Test-On $switch)) "the switch under Security is off, and can be used if Windows Hello is set up ($offered)"
    Check ([bool](Find-Id 'BindTpm') -eq (Test-Tpm) -and -not (Find-Id 'ReleaseTpm')) 'and the TPM can be used there later'
    if ($offered) {
        Lock-App
        Open-Vault
        Check ([bool](Wait-For { Find-Id 'OfferButton' } 'the offer' 10) -and -not (Get-Settings).PSObject.Properties['hello_asked']) 'the offer comes back after a lock, until the user decides'
        Go-To 'SettingsItem'
        Check ([bool](Find-Id 'OfferButton')) 'and stays on every page'
        Close-Offer
        Check ([bool](Wait-For { $s = (Get-Settings).PSObject.Properties['hello_asked']; $s -and $s.Value } 'the file' 5)) 'closing it is a no'
        Lock-App
        Open-Vault
        Start-Sleep -Seconds 3
        Check (-not (Find-Id 'OfferButton')) 'and then it does not come back'
    }

    Write-Host 'the vault used last'
    Go-To 'VaultsItem'
    $row = Wait-For { Get-Rows 'List' | Where-Object { $_.Current.Name -like 'Travel*' } } 'the list of vaults'
    $row.SetFocus()
    Send-Keys '~'
    [void](Wait-For { @(Get-Rows 'Items' | Where-Object { $_.Current.Name -like 'Hotel*' }).Count -eq 1 } 'the other vault')
    Lock-App
    Enter-Password $password
    Check ([bool](Wait-For { @(Get-Rows 'Items' | Where-Object { $_.Current.Name -like 'Hotel*' }).Count -eq 1 } 'the other vault')) 'the list leads to another vault, and that one opens after the next unlock'
    Lock-App
    $boxes = Join-Path $testHome 'vaults'
    Rename-Item $boxes 'vaults away'
    Enter-Password $password
    Check ([bool](Wait-For { @(Get-Rows 'List' | Where-Object { $_.Current.Name -like 'unreadable vault*' }).Count -eq 2 } 'the list of vaults')) 'if its file cannot be read, the list appears and says so'
    Save-Shot 'vault-failed-light'
    Lock-App
    if (Test-Path $boxes) { Remove-Item -Recurse $boxes }
    Rename-Item "$boxes away" 'vaults'
    Enter-Password $password
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 0 } 'the items')
    Go-To 'VaultsItem'
    Invoke-Element (Wait-For { Get-Rows 'List' | Where-Object { $_.Current.Name -like 'Personal*' } } 'the list of vaults')
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 5 } 'the items')

    Write-Host 'items'
    Search-Items ('m' + [char]0xFC + 'ller')
    $row = Wait-For { $r = @(Get-Rows 'Items'); if ($r.Count -eq 1) { $r[0] } } 'one search result'
    Check ($row.Current.Name -like ('M' + [char]0xFC + 'ller & S' + [char]0xF6 + 'hne*, j' + [char]0xFC + 'rgen.*')) 'search finds the item with umlauts; screen readers get title and user name'
    Select-Element $row
    $secret = 'P' + [char]0xE4 + 'ssw' + [char]0xF6 + 'rt-' + [char]::ConvertFromUtf32(0x1F511) + '-' + [char]0xDF
    $show = Wait-For { Find-Name 'Show Password' } 'the item'
    Check (-not ((Get-Texts) -match [regex]::Escape($secret)) -and [bool](Find-Name 'Password, hidden')) 'the password is hidden, also for screen readers'
    Invoke-Element $show
    Check ([bool](Wait-For { Find-Name $secret } 'the password')) 'Show shows it, with umlauts and emoji'
    Save-Shot 'item-light'
    Invoke-Element (Find-Name 'Hide Password')
    Check ([bool](Wait-For { Find-Name 'Password, hidden' } 'the dots') -and -not (Find-Name $secret)) 'Hide hides it'
    Search-Items 'newsletter'
    Check ([bool](Wait-For { Find-Name 'Nothing found here, but 1 in the archive.' } 'the hint')) 'a search without results names the archive'
    Check (-not (Find-Name 'Copy Password')) 'and the details of the item that is no longer listed are gone'
    Search-Items 'Example <Mail>'
    Select-Element (Wait-For { $r = @(Get-Rows 'Items'); if ($r.Count -eq 1) { $r[0] } } 'the mail login')
    Invoke-Element (Wait-For { @('Show One-time code', 'Show TOTP', 'Show One-time password') | ForEach-Object { Find-Name $_ } | Select-Object -First 1 } 'the one-time code')
    Check ([bool](Wait-For { (Get-Texts) -match '^\d{6}$' } 'the code')) 'a one-time password shows its code'

    Write-Host 'clipboard'
    $mayCopy = Test-MayCopy
    if (-not $mayCopy) {
        Write-Host '  SKIP there is something in the clipboard; it stays untouched'
    } else {
        Invoke-Element (Find-Name 'Copy Password')
        [void](Wait-For { [Test.Win]::GetClipboardOwner() -eq $window } 'the copy')
        [void](Wait-For { [Test.Win]::OpenClipboard([IntPtr]::Zero) } 'the clipboard')
        try {
            $text = [Test.Win]::ReadText()
            $marks = @('CanIncludeInClipboardHistory', 'CanUploadToCloudClipboard', 'ExcludeClipboardContentFromMonitorProcessing') | ForEach-Object { [Test.Win]::ReadNumber([Test.Win]::RegisterClipboardFormatW($_)) }
        } finally { [void][Test.Win]::CloseClipboard() }
        Check ($text -ceq 'correct horse battery staple') 'Copy puts the password into the clipboard'
        Check (($marks -join ',') -eq '0,0,0') 'marked: not for the history, the cloud and clipboard managers'
        Check ([bool](Find-Name 'Password copied. The clipboard is cleared in 3 s.')) 'and says when it is cleared'
        Save-Shot 'copied-light'
        [void](Wait-For { [Test.Win]::CountClipboardFormats() -eq 0 } 'the clipboard to be cleared' 6)
        Check $true 'the clipboard is empty after the set time'
        Invoke-Element (Find-Name 'Copy Password')
        [void](Wait-For { [Test.Win]::GetClipboardOwner() -eq $window } 'the second copy')
        Copy-Other 'copied by another program'
        Start-Sleep -Seconds 4
        Check (Test-Other 'copied by another program') 'what another program copied meanwhile stays'
        Lock-App
        Check (Test-Other 'copied by another program') 'also when the app locks'
        [Test.Win]::ClearClipboard() # Clipboard.Clear of .NET leaves an empty object there.
        Open-Vault
    }

    Write-Host 'one app'
    [void][Test.Win]::ShowWindow($window, 6)
    [void](Wait-For { [Test.Win]::IsIconic($window) } 'the minimized window')
    $second = Start-Process $App -PassThru
    [void]$second.Handle
    Check ($second.WaitForExit(10000) -and $second.ExitCode -eq 0) 'a second start ends by itself'
    [void](Wait-For { -not [Test.Win]::IsIconic($window) } 'the window to come back')
    Check ([bool](Wait-For { [Test.Win]::GetForegroundWindow() -eq $window } 'the foreground' 5)) 'and brings the first window to the front'

    Write-Host 'keyboard'
    Send-Keys '^l'
    [void](Wait-For { Test-Locked } 'the lock' 5)
    Check $true 'Ctrl+L locks'
    [void](Wait-For { (Find-Id 'Password').Current.HasKeyboardFocus } 'the focus in the password box' 5)
    Send-Keys "$password~"
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 0 } 'the items')
    Check $true 'password and Enter open the vault; the focus is always in the right place'
    Send-Keys 'router'
    [void](Wait-For { @(Get-Rows 'Items').Count -eq 1 } 'one search result')
    Send-Keys '{DOWN}'
    [void](Wait-For { Find-Name 'Show Password' } 'the item')
    $reached = $null
    for ($i = 0; $i -lt 12 -and $reached -ne 'Show Password'; $i++) { Send-Keys '{TAB}'; Start-Sleep -Milliseconds 150; $reached = $automation::FocusedElement.Current.Name }
    Send-Keys ' '
    Check ([bool](Wait-For { Find-Name '0O1lI|5S8B' } 'the password' 5)) 'typing searches at once, Down opens the item, Tab and Space show the password'
    Send-Keys '^f'
    Send-Keys '{ESC}'
    Check ([bool](Wait-For { @(Get-Rows 'Items').Count -gt 5 } 'all items' 5)) 'Ctrl+F goes to the search and Esc empties it'
    $reached = $null
    for ($i = 0; $i -lt 30 -and $reached -ne 'Settings'; $i++) {
        Send-Keys $(if ($reached -in 'Lock', 'Items', 'Vaults') { '{DOWN}' } else { '{TAB}' })
        Start-Sleep -Milliseconds 120
        $reached = $automation::FocusedElement.Current.Name
    }
    Send-Keys '~'
    Check ([bool](Wait-For { Find-Id 'Idle' } 'the settings' 5)) 'Tab, arrow keys and Enter lead to the settings'

    Write-Host 'new item'
    Copy-Item -Recurse $store "$store old" # for the warning near the end
    Go-To 'ItemsItem'
    Wait-Synced 'the sync before'
    Search-Items ''
    Send-Keys '^n'
    [void](Wait-For { $n = Find-Id 'ItemName'; $n -and $n.Current.HasKeyboardFocus } 'the form for a login' 5)
    Send-Keys 'Fresh login{TAB}'
    Send-Keys 'alice{+}new'
    Check ((Get-Value (Find-Box 'Username')) -eq 'alice+new') 'Ctrl+N opens the form, and Tab leads from the title to the first field'
    Press-Name 'Generate Password'
    [void](Wait-For { $o = Find-Id 'Output'; $o -and (Get-Value $o) } 'the generated password')
    Set-Number 'Length' '1024'
    Check ([bool](Wait-For { (Get-Value (Find-Id 'Output')).Length -eq 1024 } '1024 characters' 5)) 'the generator in the form makes up to 1024 characters'
    Set-Number 'Length' '33'
    $made = Wait-For { $v = Get-Value (Find-Id 'Output'); if ($v.Length -eq 33) { $v } } '33 characters' 5
    Press 'UseButton'
    [void](Wait-For { Find-Box 'Password' } 'the form')
    Check (-not (Find-Name $made)) 'the password goes into the form, and stays hidden there'
    Set-Text (Wait-For { Find-Id 'FieldName' } 'FieldName' 5) 'PIN'
    Select-Choice 'FieldKind' 'Secret'
    Press 'AddField'
    Set-Text (Wait-For { Find-Box 'PIN' } 'the new field' 5) '1234'
    Set-Text (Wait-For { Find-Id 'TagName' } 'TagName' 5) 'Travel & more'
    Press 'AddTag'
    [void](Wait-For { $t = Find-Name 'Travel & more'; $t -and (Test-On $t) } 'the new tag' 5)
    Set-Text (Find-Id 'TagName') 'Club'
    Press 'NewTagColor'
    Select-Element (Wait-For { Find-Name 'Pink' } 'the colors' 5)
    [void](Wait-For { (Find-Id 'NewTagColor').Current.Name -eq 'Color of the new tag: Pink' } 'the color' 5)
    Save-Shot 'new-tag-color'
    Send-Keys '{ESC}'
    [void](Wait-For { -not (Find-Id 'TagColors') } 'the end of the colors' 5)
    Press 'AddTag'
    [void](Wait-For { $t = Find-Name 'Club'; $t -and (Test-On $t) } 'the second tag' 5)
    (Wait-For { Find-Id 'ItemName' } 'ItemName' 5).SetFocus()
    Send-Keys '^s'
    [void](Wait-For { (Get-Name 'ItemTitle') -eq 'Fresh login' } 'the new item' 10)
    Check ([bool](Find-Name 'PIN, hidden')) 'Ctrl+S saves it, with a field of its own'
    Check ((Get-Tags 'ItemTags') -match '^Club dc8add, Travel & more [0-9a-f]{6}$') "new tags are chips below the title, in the picked color or one that is free ($(Get-Tags 'ItemTags'))"
    $row = @(Get-Rows 'Items' | Where-Object { $_.Current.Name -like 'Fresh login*' })[0]
    Check ($row.Current.Name -like '*, tags: Club, Travel & more' -and (Get-Tags 'Items') -like '*Club dc8add*') 'the list shows them too, and screen readers say them'
    Press-Name 'Show Password'
    Check ([bool](Wait-For { Find-Name $made } 'the password' 5)) 'and with the generated password'
    Wait-Synced 'the sync'
    Check ($true) 'the change is synced by itself'

    Write-Host 'tags'
    Go-To 'TagsItem'
    Press-Name 'Edit the tag Travel & more'
    Set-Text (Wait-For { Find-Id 'TagNameBox' } 'the form of the tag' 5) 'club'
    Press 'PrimaryButton'
    Check ([bool](Wait-For { (Get-Name 'DialogProblem') -like '*already a tag*' } 'the message' 5)) 'two tags cannot have the same name, and the form says so'
    Set-Text (Find-Id 'TagNameBox') 'Journeys'
    Select-Element (Find-Name 'Custom color')
    $hex = Wait-For { Find-Id 'HexTextBox' } 'the box for the color' 5
    Set-Text $hex '#FFE4B5'
    $hex.SetFocus()
    Send-Keys '{TAB}'
    [void](Wait-For { (Get-Tags 'Question') -eq 'Journeys ffe4b5' } 'the preview' 5)
    Save-Shot 'tag-dialog-light'
    Press 'PrimaryButton'
    [void](Wait-For { -not (Find-Id 'Question') } 'the end of the form' 5)
    Check ([bool](Wait-For { (Get-Texts) -contains 'Tag: Journeys' } 'the new name' 5)) 'a tag gets another name and a color of its own'
    Check ([bool](Wait-For { $automation::FocusedElement.Current.Name -eq 'Edit the tag Journeys' } 'the focus' 5)) 'and the keyboard goes on from there'
    Press 'NewTag'
    Set-Text (Wait-For { Find-Id 'TagNameBox' } 'the form of the tag' 5) 'Unused'
    Select-Element (Find-Name 'Gray')
    Press 'PrimaryButton'
    [void](Wait-For { Find-Name 'Delete the tag Unused' } 'the new tag' 5)
    Save-Shot 'tags-light'
    Press-Name 'Delete the tag Unused'
    [void](Wait-For { Find-Id 'Question' } 'the question' 5)
    Start-Sleep -Milliseconds 500
    Send-Keys '~'
    [void](Wait-For { -not (Find-Id 'Question') } 'the end of the question' 5)
    Check ([bool](Find-Name 'Delete the tag Unused')) 'deleting a tag asks, and Enter alone does not delete'
    Press-Name 'Delete the tag Unused'
    Answer 'Delete'
    Check ([bool](Wait-For { -not (Find-Name 'Delete the tag Unused') } 'the end of the tag' 5)) 'then it is gone'
    Press-Name 'Show the items with the tag Journeys'
    [void](Wait-For { @(Get-Rows 'Items').Count -eq 1 } 'the items of the tag' 5)
    Check ((Get-Tags 'FilterTags') -eq 'Journeys ffe4b5' -and (Get-Name 'FilterText') -like '*, with the tag') 'a tag leads to its items; the filter shows it as a chip'
    Check ([bool](Wait-For { (Get-Tags 'Items') -eq 'Club dc8add, Journeys ffe4b5' } 'the tags' 5)) 'the list has the new name and color'
    Press 'ClearFilter'
    Open-Item 'Fresh login'
    Check ([bool](Wait-For { (Get-Tags 'ItemTags') -eq 'Club dc8add, Journeys ffe4b5' } 'the tags' 5)) 'and so has the item'
    & $bridgeCheck tag $temp $password 'Journeys' 'Trips' 'purple' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'the second device could not change the tag' }
    Send-Keys '{F5}'
    Check ([bool](Wait-For { (Get-Tags 'ItemTags') -eq 'Club dc8add, Trips 9141ac' } 'the tags' 15) -and (Wait-For { (Get-Tags 'Items') -eq 'Club dc8add, Trips 9141ac' } 'the tags in the list' 5)) 'what another device does to a tag shows after the sync, in the item and in the list'
    Press 'EditButton'
    Press-Name 'Edit the tag Trips'
    Set-Text (Wait-For { Find-Id 'TagNameBox' } 'the form of the tag' 5) 'Travel & more'
    Press 'PrimaryButton'
    [void](Wait-For { -not (Find-Id 'Question') } 'the end of the form' 5)
    Press 'CancelButton'
    Check ([bool](Wait-For { (Get-Tags 'ItemTags') -eq 'Club dc8add, Travel & more 9141ac' } 'the tags' 5)) 'a tag can be changed from the form of an item too'
    Wait-Synced 'the sync'

    Write-Host 'second device'
    Set-Elsewhere 'Fresh login' 'username' 'from the laptop'
    Send-Keys '{F5}'
    Check ([bool](Wait-For { Find-Name 'from the laptop' } 'the change of the other device' 15)) 'F5 brings the change of another device, also into the item on screen'
    Rename-Item $store "$store away"
    Press 'SyncButton'
    [void](Wait-For { (Get-Name 'SyncText') -like 'Offline*' } 'the message' 15)
    Check ((Get-Name 'SyncText') -like '*You see the copy on this computer.') 'without the store the page says so'
    Send-Keys '^e'
    Set-Text (Wait-For { Find-Box 'Username' } 'the form' 5) 'written offline'
    Press 'SaveButton'
    Check ([bool](Wait-For { (Get-Name 'SyncText') -like 'Offline*wait for the upload.' -and (Find-Name 'written offline') } 'the saved change' 15)) 'and an item can be changed all the same'
    Rename-Item "$store away" $store
    Set-Elsewhere 'Fresh login' 'username' 'written later'
    Press 'SyncButton'
    Check ([bool](Wait-For { (Find-Name 'written later') -and (Find-Id 'ConflictSeen') } 'the note' 20)) 'back again, the later value of both devices counts, and the item says that there was another one'
    Press 'ConflictSeen'
    Check ([bool](Wait-For { -not (Find-Id 'ConflictSeen') } 'the end of the note' 5)) 'until the user has seen it'
    Wait-Synced 'the sync'

    Write-Host 'unsaved changes'
    Press 'EditButton'
    Set-Text (Wait-For { Find-Box 'Password' } 'the form') 'a new password'
    (Wait-For { Find-Id 'ItemName' } 'ItemName' 5).SetFocus()
    Send-Keys '{ESC}'
    Answer 'Cancel'
    Check ([bool](Find-Id 'ItemName')) 'Esc in a changed form asks; Cancel stays'
    Go-To 'SettingsItem'
    Answer 'Cancel'
    Check ([bool](Find-Id 'ItemName') -and -not (Find-Id 'Idle')) 'so does another page'
    Close-Window
    Answer 'Cancel'
    Check (-not $process.HasExited -and [bool](Find-Id 'ItemName')) 'and closing the window'
    Go-To 'GeneratorItem'
    Answer "Don't save"
    [void](Wait-For { Find-Id 'Output' } 'the generator' 5)
    Go-To 'ItemsItem'
    Press-Name 'Show Password'
    Check ([bool](Wait-For { Find-Name $made } 'the password' 5)) "Don't save leaves the item as it was"
    Press 'EditButton'
    Set-Text (Wait-For { Find-Box 'Password' } 'the form') 'a new password'
    Go-To 'SettingsItem'
    Answer 'Save'
    [void](Wait-For { Find-Id 'Idle' } 'the settings' 10)
    Go-To 'ItemsItem'
    Press-Name 'Show Password'
    Check ([bool](Wait-For { Find-Name 'a new password' } 'the password' 5)) 'Save saves it and goes on'
    Press 'EditButton'
    Set-Text (Wait-For { Find-Box 'Username' } 'the form') 'never saved'
    (Wait-For { Find-Id 'ItemName' } 'ItemName' 5).SetFocus()
    Send-Keys '{ESC}'
    [void](Wait-For { Find-Id 'Question' } 'the question' 5)
    Start-Sleep -Milliseconds 500
    Send-Keys '^l'
    [void](Wait-For { Test-Locked } 'the lock' 5)
    Check (-not (Find-Id 'Question') -and -not ((Get-Texts) -match 'never saved|Fresh')) 'the lock takes the form and the question away, without saving'
    Open-Vault
    Open-Item 'Fresh login'
    Check ([bool](Find-Name 'written later')) 'as in the other desktop apps'

    Write-Host 'history'
    Send-Keys '^h'
    [void](Wait-For { Find-Id 'BackButton' } 'the history' 5)
    $old = Wait-For { $script:root.FindAll($scope, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.Name -like 'Show Password from *' } | Select-Object -Last 1 } 'the old password' 5
    Check (-not (Find-Name $made)) 'old passwords are hidden in the history'
    $when = $old.Current.Name -replace '^Show '
    Invoke-Element $old
    Check ([bool](Wait-For { Find-Name $made } 'the old password' 5)) 'and can be shown'
    $again = @($script:root.FindAll($scope, (New-Object System.Windows.Automation.PropertyCondition($automation::NameProperty, "Use again $when"))))
    Invoke-Element $again[-1]
    [void](Wait-For { Find-Name 'Password: the earlier value is back.' } 'the message' 5)
    Press-Name 'Show Password'
    Check ([bool](Wait-For { Find-Name $made } 'the password' 5)) 'Use again brings it back'

    Write-Host 'archive, filters and trash'
    Press 'ArchiveButton'
    [void](Wait-For { Find-Name 'Nothing found here, but 1 in the archive.' } 'the hint' 5)
    Press 'ShowElsewhere'
    $row = Wait-For { $r = @(Get-Rows 'Items'); if ($r.Count -eq 1) { $r[0] } } 'the archived item' 5
    Check ($row.Current.Name -like '* in the archive, tags: Club, Travel & more' -and (Get-Name 'FilterText') -eq 'Showing: Active, Archive') 'an archived item is found with the filter, and the list says what it shows'
    Select-Element $row
    Press 'ArchiveButton'
    [void](Wait-For { @(Get-Rows 'Items' | Where-Object { $_.Current.Name -notlike '*in the archive*' }).Count -eq 1 } 'the item out of the archive' 5)
    Press 'ClearFilter'
    Search-Items ''
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 5 } 'all items' 5)
    (Wait-For { Find-Id 'FilterButton' } 'FilterButton' 5).SetFocus()
    Send-Keys '^+f'
    Switch-Element (Wait-For { Find-Name 'Travel & more' } 'the tags' 5)
    Close-Filter
    Check ([bool](Wait-For { @(Get-Rows 'Items').Count -eq 1 } 'one item' 5) -and (Get-Name 'FilterText') -eq 'Showing: Active, with the tag' -and (Get-Tags 'FilterTags') -eq 'Travel & more 9141ac') 'a tag filters the list'
    $row = @(Get-Rows 'Items')[0]
    Select-Element $row
    [void](Wait-For { (Get-Name 'ItemTitle') -eq 'Fresh login' } 'the item' 5)
    $row.SetFocus()
    Send-Keys '{DEL}'
    [void](Wait-For { -not (Find-Id 'TrashButton') } 'the item to go' 5)
    Set-Filter 'Active', 'Trash'
    Close-Filter
    Select-Element (Wait-For { $r = @(Get-Rows 'Items'); if ($r.Count -eq 1) { $r[0] } } 'the trash' 5)
    Check ([bool](Wait-For { (Get-Name 'ItemKind') -like '*in the trash, deleted for good in 30 days*' } 'the note' 5) -and -not (Find-Id 'EditButton')) 'Del in the list moves an item to the trash, which says for how long'
    Press 'RestoreButton'
    [void](Wait-For { @(Get-Rows 'Items').Count -eq 0 } 'the empty trash' 5)
    Press 'ClearFilter'
    Open-Item 'Fresh login'
    Check ([bool](Find-Id 'EditButton')) 'Restore brings it back'
    Press 'TrashButton'
    [void](Wait-For { -not (Find-Id 'TrashButton') } 'the item to go' 5)
    Press 'ShowElsewhere'
    Select-Element (Wait-For { $r = @(Get-Rows 'Items'); if ($r.Count -eq 1) { $r[0] } } 'the trash' 5)
    Press 'PurgeButton'
    [void](Wait-For { Find-Id 'Question' } 'the question' 5)
    Start-Sleep -Milliseconds 500
    Send-Keys '~'
    [void](Wait-For { -not (Find-Id 'Question') } 'the end of the question' 5)
    Check (@(Get-Rows 'Items').Count -eq 1) 'deleting for good asks, and Enter alone does not delete'
    Press 'PurgeButton'
    Answer 'Delete'
    [void](Wait-For { @(Get-Rows 'Items').Count -eq 0 } 'the end of the item' 5)
    Check ([bool](Wait-For { Find-Name 'Nothing found.' } 'the hint' 5)) 'then it is gone'
    if (Find-Id 'ClearFilter') { Press 'ClearFilter' }
    # For the pictures: something with a history, something in the trash, a one-time code.
    Open-Item 'Example <Mail> & Co'
    Press-Name 'Show One-time code'
    Check ([bool](Wait-For { (Get-Texts) -match '^Changes in \d+ s$' } 'the time' 5)) 'a one-time code counts down'
    $code = @((Get-Texts) -match '^\d{6}$')[0]
    [void](Wait-For { $c = @((Get-Texts) -match '^\d{6}$'); $c.Count -eq 1 -and $c[0] -ne $code } 'the next code' 35)
    Check $true 'and the next one follows by itself'
    Press 'EditButton'
    Set-Text (Wait-For { Find-Box 'Password' } 'the form') 'correct horse battery staple 2'
    Press 'SaveButton'
    Open-Item 'Forum 40'
    Press 'TrashButton'
    [void](Wait-For { -not (Find-Id 'TrashButton') } 'the item to go' 5)
    Search-Items ''

    Write-Host 'generator'
    Send-Keys '^g'
    [void](Wait-For { $o = Find-Id 'Output'; $o -and (Get-Value $o) } 'the generator' 5)
    Select-Choice 'Kind' 'Passphrase'
    Set-Number 'Words' '64'
    Check ([bool](Wait-For { (Get-Value (Find-Id 'Output')).Split('-').Count -ge 64 } '64 words' 5)) 'Ctrl+G opens the generator; a passphrase can have 64 words'
    Set-Text (Wait-For { Find-Id 'PresetName' } 'PresetName' 5) 'Long one'
    Press 'SavePreset'
    [void](Wait-For { Find-Name 'Load the preset: Long one' } 'the preset' 5)
    Select-Choice 'Kind' 'Password'
    [void](Wait-For { Find-Id 'Length' } 'the options' 5)
    Press-Name 'Load the preset: Long one'
    Check ([bool](Wait-For { (Find-Id 'Words') -and (Get-Value (Find-Id 'Output')).Split('-').Count -ge 64 } 'the options of the preset' 5)) 'a preset keeps the options'
    Select-Choice 'Kind' 'User name'
    [void](Wait-For { Find-Id 'NameStyle' } 'the options' 5)
    Select-Choice 'Kind' 'Email address'
    Set-Text (Wait-For { Find-Id 'Addresses' } 'the addresses' 5) 'alice@example.org'
    Press 'SaveAddresses'
    Set-Text (Wait-For { Find-Id 'SiteName' } 'SiteName' 5) 'shop'
    Check ([bool](Wait-For { (Get-Value (Find-Id 'Output')) -eq 'alice+shop@example.org' } 'the address' 5)) 'an address for a site comes from the saved one'
    Press 'HistoryButton'
    [void](Wait-For { Find-Id 'ClearButton' } 'the generated values' 5)
    Check (-not (Find-Name $made) -and @((Get-Texts) -like 'Show password from *').Count -ge 1) 'the password that was used is in the list of generated values, hidden'
    Go-To 'ItemsItem'
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 5 } 'all items' 5)

    Write-Host 'watchtower and web addresses'
    Open-Item 'Router'
    Check ([bool](Find-Name 'Open Website')) 'a web address has a button that opens it'
    Go-To 'WatchtowerItem'
    [void](Wait-For { (Get-Name 'WatchtowerSummary') -like '*checked on this computer.*' } 'the findings' 15)
    $finding = Wait-For { $script:root.FindAll($scope, (New-Object System.Windows.Automation.PropertyCondition($automation::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button))) | Where-Object { $_.Current.Name -like 'Forum 01, *' } | Select-Object -First 1 } 'the weak password'
    Check $true 'Watchtower lists the weak passwords, and screen readers get the item with the reason'
    Save-Shot 'watchtower-light'
    Press 'CheckBreaches'
    [void](Wait-For { Find-Id 'Question' } 'the question' 5)
    Check ([bool]((Get-Texts) -like '*Have I Been Pwned about*first 5 characters*')) 'the check for data breaches says what it sends, and asks first'
    # Never confirmed here: the test asks no server.
    Answer 'Cancel'
    # The page can be used again once the question has faded out.
    [void](Wait-For { $b = Find-Id 'CheckBreaches'; $b -and $b.Current.IsEnabled } 'the button' 5)
    $state = Wait-For { Get-Name 'BreachState' } 'the state' 5
    Check ($state -like 'Online, with*' -and -not ((Get-Texts) -match 'known breaches|breaches failed')) "without a yes nothing is asked ($state)"
    Invoke-Element $finding
    Check ([bool](Wait-For { (Get-Name 'ItemTitle') -eq 'Forum 01' } 'the item' 5)) 'a finding leads to its item'

    Write-Host 'item types'
    $newType = 'New item type' + [char]0x2026
    # How long Windows shows notifications, in seconds; the user can change it.
    [void][Windows.UI.ViewManagement.UISettings, Windows.UI.ViewManagement, ContentType = WindowsRuntime]
    $stay = [int](New-Object Windows.UI.ViewManagement.UISettings).MessageDuration
    Go-To 'TypesItem'
    Press 'NewType'
    Press 'SaveType'
    Check ([bool](Wait-For { (Get-Texts) -contains 'Enter a name for the item type.' } 'the message' 5)) 'an item type needs a name'
    Set-Text (Find-Id 'TypeName') 'Door <b>code</b>'
    Set-Text (Find-Id 'TypeFieldName') 'Code'
    Select-Choice 'TypeFieldKind' 'Secret'
    Go-To 'ItemsItem'
    Answer 'Cancel'
    Check ((Get-Value (Find-Id 'TypeName')) -eq 'Door <b>code</b>') 'leaving the form asks first'
    Press 'AddTypeField'
    $boxes = $script:root.FindAll($scope, (New-Object System.Windows.Automation.PropertyCondition($automation::AutomationIdProperty, 'TypeFieldName')))
    Set-Text $boxes[1] 'Building'
    Save-Shot 'type-form-light'
    Press-Name 'Move up: Building'
    Press 'SaveType'
    $use = Wait-For { Find-Name 'New item of the type Door <b>code</b>' } 'the new type' 10
    Check ([bool](Wait-For { $use.Current.HasKeyboardFocus } 'the focus' 5)) 'after saving, one press makes an item of it'
    Check ([bool](Find-Name 'Building, Code')) 'an item type gets its fields in the order of the form'
    Save-Shot 'item-types-light'
    Go-To 'ItemsItem'
    Press 'NewButton'
    Press-Name 'Door <b>code</b>'
    [void](Wait-For { Find-Id 'ItemName' } 'the form' 5)
    Check ([bool](Find-Box 'Building') -and [bool](Find-Name 'Code')) 'and is there for new items'
    Press 'CancelButton'
    Go-To 'TypesItem'
    Press-Name 'Delete the item type Door <b>code</b>'
    Answer 'Delete'
    Check ([bool](Wait-For { -not (Find-Name 'Edit the item type Door <b>code</b>') } 'the end of the type' 10)) 'deleting it asks first'
    Go-To 'ItemsItem'
    Press 'NewButton'
    Press-Name $newType
    [void](Wait-For { $b = Find-Id 'TypeName'; $b -and $b.Current.HasKeyboardFocus } 'the form of the type' 5)
    Press 'CancelType'
    Check ([bool](Wait-For { Find-Id 'NewButton' } 'the list' 5)) 'the menu of the list leads to a new type, and cancelling back'
    Press 'NewButton'
    Press-Name $newType
    Set-Text (Wait-For { Find-Id 'TypeName' } 'the form of the type' 5) 'Document'
    Set-Text (Find-Id 'TypeFieldName') 'Valid until'
    Select-Choice 'TypeFieldKind' 'Date'
    Press 'SaveType'
    Set-Text (Wait-For { Find-Id 'ItemName' } 'the form' 20) 'Passport'
    Check $true 'a type made from there leads right to the form for its first item'

    Write-Host 'dates'
    $short = Get-DatePattern
    $label = "Valid until ($($short.ToUpperInvariant()))"
    $box = Wait-For { Find-Box $label } "the box $label" 5
    Set-Text $box 'soon'
    $box.SetFocus()
    Send-Keys '{TAB}'
    Check ([bool](Wait-For { (Get-Texts) -like 'Not a date like *' } 'the remark' 5)) "the box asks for a date as Windows writes it ($short), and remarks what is none"
    Press 'SaveButton'
    [void](Wait-For { (Get-Name 'ItemTitle') -eq 'Passport' } 'the item' 20)
    Check ([bool](Wait-For { Find-Name 'soon' } 'the text in the item' 5)) 'and keeps it all the same'
    Press 'EditButton'
    [void](Wait-For { Find-Box $label } 'the form' 5)
    Press 'CancelButton'
    Check ([bool](Wait-For { if (Find-Id 'Question') { throw 'the app asks' }; Find-Id 'EditButton' } 'the item' 5)) 'untouched, it counts as unchanged'
    Press 'EditButton'
    $box = Wait-For { Find-Box $label } 'the form' 5
    Set-Text $box ((Show-Date '2020-05-07') -replace '2020', '20')
    [void](Wait-For { -not ((Get-Texts) -like 'Not a date like *') } 'the end of the remark' 5)
    $box.SetFocus()
    Send-Keys '{TAB}'
    Check ([bool](Wait-For { (Get-Value $box) -eq (Show-Date '2020-05-07') } 'the whole date' 5)) 'a year of two digits is written out'
    Set-Text $box '2020-05-09'
    Press-Name 'Pick Valid until from a calendar'
    $calendar = Wait-For { Find-Id 'Calendar' } 'the calendar' 5
    $days = Wait-For { $d = @($calendar.FindAll($scope, (New-Object System.Windows.Automation.PropertyCondition($automation::ControlTypeProperty, [System.Windows.Automation.ControlType]::DataItem)))); if ($d.Count -gt 27) { $d } } 'the days' 5
    $chosen = @($days | Where-Object { $_.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Current.IsSelected })
    Check ($chosen.Count -eq 1 -and $chosen[0].Current.Name -match '\b9\b' -and [bool]((Get-Texts) -match 'May.*2020')) 'the calendar opens at the date in the box, typed as YYYY-MM-DD'
    Check ([bool](Wait-For { $chosen[0].Current.HasKeyboardFocus } 'the focus' 5)) 'with the focus on that day'
    Save-Shot 'date-light'
    Select-Element (@($days | Where-Object { $_.Current.Name -match '\b12\b' })[0])
    Check ([bool](Wait-For { -not (Find-Id 'Calendar') -and (Get-Value (Find-Box $label)) -eq (Show-Date '2020-05-12') } 'the picked day' 5) -and (Find-Box $label).Current.HasKeyboardFocus) "a picked day goes into the box ($(Show-Date '2020-05-12')), and the focus too"
    Press 'SaveButton'
    Check ([bool](Wait-For { Find-Name (Show-Date '2020-05-12') } 'the date' 20)) 'the item shows it in the same format'
    Save-Shot 'date-item-light'

    Write-Host 'messages'
    [void](Wait-For { Find-Name 'Saved.' } 'the message' 10)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    [void](Wait-For { -not (Find-Name 'Saved.') } 'the end of the message' ($stay + 10))
    Check ($clock.Elapsed.TotalSeconds -gt $stay - 2) ("good news goes by itself (after about {0:0} s)" -f $clock.Elapsed.TotalSeconds)
    Press 'EditButton'; [void](Wait-For { Find-Box $label } 'the form' 5)
    Press 'SaveButton'
    $message = Wait-For { Find-Name 'Saved.' } 'the message' 10
    Use-MouseOn $message { Start-Sleep -Seconds ($stay + 4) }
    Check ([bool](Find-Name 'Saved.')) 'but not while the pointer is on it'
    Use-MouseOn (Find-Name 'Saved.') { Click-Right }
    Check ([bool](Wait-For { -not (Find-Name 'Saved.') } 'the end of the message' 2)) 'a right click closes it at once'
    Go-To 'TypesItem'
    Press 'NewType'
    Press 'SaveType'
    [void](Wait-For { Find-Name 'Enter a name for the item type.' } 'the message' 5)
    Start-Sleep -Seconds ($stay + 4)
    $message = Find-Name 'Enter a name for the item type.'
    Check ([bool]$message) 'an error stays'
    Use-MouseOn $message { Click-Right }
    Check ([bool](Wait-For { -not (Find-Name 'Enter a name for the item type.') } 'the end of the message' 2)) 'until somebody closes it'
    Press 'CancelType'
    Go-To 'WatchtowerItem'
    [void](Wait-For { (Get-Name 'WatchtowerSummary') -like '*checked on this computer.*' } 'the findings' 15)
    # Only what is on screen is there, and the weak passwords come first.
    $pageScroll = Wait-For { $script:root.FindAll($scope, (New-Object System.Windows.Automation.PropertyCondition($automation::IsScrollPatternAvailableProperty, $true))) | ForEach-Object { $_.GetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern) } | Where-Object { $_.Current.VerticallyScrollable } | Select-Object -First 1 } 'the page to scroll' 5
    $said = @()
    for ($percent = 0; $percent -le 100 -and -not $said.Count; $percent += 5) {
        $pageScroll.SetScrollPercent(-1, $percent)
        Start-Sleep -Milliseconds 300
        $said = @((Get-Texts) -like 'Passport, Valid until*')
    }
    # It could not read a date in any other form than the stored one.
    Check ($said.Count -gt 0 -and $said[0] -like "Passport, Valid until $(Show-Date '2020-05-12') (* ago).") 'the Watchtower knows the date, so it is stored as all apps store it'
    Go-To 'ItemsItem'
    Open-Item 'Passport'
    Press 'HistoryButton'
    Check ([bool](Wait-For { (Find-Name (Show-Date '2020-05-12')) -and (Find-Name 'soon') } 'the history' 10)) 'the history shows dates in that format too'
    Press 'BackButton'
    Search-Items ''
    Wait-Synced 'the sync'

    Write-Host 'Wi-Fi'
    $wifiCode = 'WIFI:T:WPA;S:Test caf' + [char]0xE9 + ';P:made up & 1;H:true;;'
    Press 'NewButton'
    Press-Name 'Wi-Fi Network'
    [void](Wait-For { Find-Id 'WifiCode' } 'the form' 5)
    function Use-WifiCode([string]$From) {
        (Find-Id 'WifiCode').GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Expand()
        Press $From
    }
    if ($mayCopy -and (Test-MayCopy)) {
        [Test.Win]::ClearClipboard()
        Use-WifiCode 'WifiClipboard'
        Check ([bool](Wait-For { (Get-Texts) -match 'There is no picture on the clipboard' } 'the message' 10)) 'without a picture on the clipboard the form says so'
    }
    & $bridgeCheck draw-qr $camera 'WIFI:T:WPA2-EAP;S:Office;;' | Out-Null
    Use-WifiCode 'WifiCamera'
    Check ([bool](Wait-For { (Get-Name 'ScanProblem') -like '?*' } 'the message' 10)) 'a code of a kind the app cannot use is explained'
    & $bridgeCheck draw-qr $camera $wifiCode | Out-Null
    [void](Wait-For { -not (Find-Id 'Question') } 'the end of the scan' 20)
    # The form is filled in after the scan is gone.
    Check ([bool](Wait-For { (Get-Value (Find-Id 'ItemName')) -eq ('Test caf' + [char]0xE9) -and (Get-Value (Find-Box 'Security')) -eq 'WPA/WPA2 Personal' -and (Find-Switch 'Hidden network' $true) } 'the network in the form' 5)) 'the camera fills in the form: name, security and that it is hidden'
    Check (-not ((Get-Texts) -match 'made up')) 'the password stays hidden'
    Save-Shot 'wifi-form-light'
    if ($mayCopy -and (Test-MayCopy)) {
        Set-Text (Find-Id 'ItemName') ''
        $data = New-Object System.Windows.Forms.DataObject
        foreach ($mark in 'ExcludeClipboardContentFromMonitorProcessing', 'CanIncludeInClipboardHistory') { $data.SetData($mark, (New-Object IO.MemoryStream(, [byte[]](0, 0, 0, 0)))) }
        $copied = [System.Drawing.Image]::FromFile((Join-Path $camera '00.png'))
        $data.SetImage($copied)
        [System.Windows.Forms.Clipboard]::SetDataObject($data, $true, 10, 50)
        $copied.Dispose()
        Use-WifiCode 'WifiClipboard'
        Check ([bool](Wait-For { (Get-Value (Find-Id 'ItemName')) -eq ('Test caf' + [char]0xE9) } 'the name' 10)) 'and so does a copied picture'
        if ($ClipboardText) { Copy-Other $ClipboardText } else { [Test.Win]::ClearClipboard() }
    } else { Write-Host '  SKIP there is something in the clipboard; it stays untouched' }
    Clear-Camera
    Press 'SaveButton'
    [void](Wait-For { (Get-Name 'ItemTitle') -eq ('Test caf' + [char]0xE9) } 'the network' 20)
    Go-To 'VaultItem'
    $switch = Wait-For { $s = Find-Id 'WifiSync'; if ($s -and $s.Current.IsEnabled) { $s } } 'the switch for the networks'
    Check (-not (Test-On $switch) -and (Wait-For { (Get-Name 'WifiState') -eq 'Off for this vault.' } 'the state' 5)) 'networks stay out of Windows until somebody wants them there'
    Switch-Element $switch
    Check ([bool](Wait-For { (Get-Name 'WifiState') -like '*no Wi-Fi adapter*' } 'the message' 10)) 'a computer without Wi-Fi says so'
    [IO.File]::WriteAllText($networks, '')
    Press 'WifiNow'
    [void](Wait-For { (Get-Item $networks).Length -gt 0 } 'the network in the list' 10)
    $saved = [IO.File]::ReadAllText($networks)
    Check ($saved -match "^own\tTest caf$([char]0xE9)\t" -and $saved -match '<nonBroadcast>true<' -and $saved -notmatch 'made up') 'then the network is saved, for this user only'
    Save-Shot 'wifi-on-light'
    Go-To 'ItemsItem'
    Open-Item ('Test caf' + [char]0xE9)
    Press 'TrashButton'
    [void](Wait-For { (Get-Item $networks).Length -eq 0 } 'the end of the network' 20)
    Check $true 'deleted in the vault, it goes from Windows by itself'
    Search-Items ''

    Write-Host 'ssh keys'
    Press 'NewButton'
    Press-Name 'SSH Key'
    Set-Text (Wait-For { Find-Id 'ItemName' } 'the form' 5) 'Server key'
    Press 'NewKey'
    [void](Wait-For { (Get-Value (Find-Box 'Public key')) -like 'ssh-ed25519 * Server key' } 'the key' 10)
    Set-Text (Find-Box 'Passphrase') 'never asked for'
    Press 'SaveButton'
    Check ([bool](Wait-For { (Find-Id 'Question') -and (Find-Name 'This key has no passphrase') } 'the question' 10)) 'a passphrase for a key that is not encrypted: the app asks before it saves'
    Save-Shot 'ssh-not-encrypted'
    Answer 'Cancel'
    Check ([bool](Wait-For { (Find-Id 'SaveButton').Current.IsEnabled -and (Find-Box 'Passphrase').Current.HasKeyboardFocus } 'the form' 5) -and (Get-Value (Find-Id 'ItemName')) -eq 'Server key') 'Cancel leads back to the form, to the passphrase'
    $public = Get-Value (Find-Box 'Public key')
    Set-Text (Find-Box 'Passphrase') 'the right one'
    Press 'NewKey'
    Answer 'Replace'
    [void](Wait-For { $v = Get-Value (Find-Box 'Public key'); $v -and $v -ne $public } 'another key' 10)
    Check ([bool](Wait-For { Get-Texts | Where-Object { $_ -like 'Private key: Hidden (* lines)' } } 'the private key' 5)) 'the form says that there is a private key now, without showing it'
    $public = Get-Value (Find-Box 'Public key')
    Save-Shot 'ssh-form'
    Press 'SaveButton'
    Check ([bool](Wait-For { if (Find-Id 'Question') { throw 'the app asks' }; (Get-Name 'ItemTitle') -eq 'Server key' } 'the item' 10)) 'a key made with the passphrase in the form is saved without a question'
    Press-Name 'Show Private key'
    $private = @(Wait-For { (Get-Texts) -like '-----BEGIN OPENSSH PRIVATE KEY-----*' } 'the private key' 5)[0]
    $keyFile = Join-Path $temp 'key'
    [IO.File]::WriteAllText($keyFile, ($private -replace "\r\n?", "`n").TrimEnd() + "`n")
    $right = cmd /c "ssh-keygen -y -P ""the right one"" -f ""$keyFile"" 2>nul"
    $wrong = cmd /c "ssh-keygen -y -P ""a wrong one"" -f ""$keyFile"" 2>nul"
    Check ($right -and $public.StartsWith((($right -split ' ')[0..1]) -join ' ') -and -not $wrong) 'ssh-keygen opens it with that passphrase and with no other'
    Press 'EditButton'
    Set-Text (Wait-For { Find-Box 'Passphrase' } 'the form' 5) 'a wrong one'
    Press 'SaveButton'
    Check ([bool](Wait-For { (Find-Id 'Question') -and (Find-Name 'The passphrase does not fit the key') } 'the question' 10)) 'a wrong passphrase is noticed'
    Save-Shot 'ssh-wrong'
    Answer 'Cancel'
    Set-Text (Wait-For { $b = Find-Box 'Passphrase'; if ($b.Current.IsEnabled) { $b } } 'the form' 5) ''
    Press 'SaveButton'
    Check ([bool](Wait-For { (Find-Id 'Question') -and (Find-Name 'The passphrase is missing') } 'the question' 10)) 'and a missing one'
    Save-Shot 'ssh-missing'
    Send-Keys '^l'
    [void](Wait-For { Test-Locked } 'the lock' 5)
    Open-Vault
    Open-Item 'Server key'
    Press-Name 'Show Passphrase'
    Check ([bool](Wait-For { Find-Name 'the right one' } 'the passphrase' 5)) 'a lock during the question saves nothing'
    Press 'EditButton'
    Set-Text (Wait-For { Find-Box 'Passphrase' } 'the form' 5) 'a wrong one'
    Press 'SaveButton'
    Answer 'Save anyway' 10
    [void](Wait-For { Find-Id 'EditButton' } 'the item' 5)
    Press-Name 'Show Passphrase'
    Check ([bool](Wait-For { Find-Name 'a wrong one' } 'the passphrase' 5)) 'Save anyway saves it'
    Press 'EditButton'
    Set-Text (Wait-For { Find-Id 'ItemName' } 'the form' 5) 'Old server key'
    Press 'SaveButton'
    Check ([bool](Wait-For { if (Find-Id 'Question') { throw 'the app asks' }; (Get-Name 'ItemTitle') -eq 'Old server key' } 'the item' 10)) 'a change of something else does not ask again'
    Search-Items ''
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 5 } 'all items' 5)

    Write-Host 'slow store'
    # A sync needs the lock of the home folder. While the test holds it, the sync waits like for a slow store.
    Wait-Synced 'the sync before'
    $held = [IO.File]::Open((Join-Path $testHome 'lock'), 'Open', 'ReadWrite', 'ReadWrite')
    try {
        $held.Lock(0, [long]::MaxValue)
        Press 'SyncButton'
        [void](Wait-For { (Get-Name 'SyncText') -like 'Syncing*' } 'the sync' 5)
        Open-Item 'Router'
        Press-Name 'Show Password'
        Check ([bool](Wait-For { Find-Name '0O1lI|5S8B' } 'the password' 5) -and (Get-Name 'SyncText') -like 'Syncing*') 'the vault can be used during a slow sync'
        $clock.Restart()
        Lock-App
        Check ($clock.Elapsed.TotalSeconds -lt 3) ("it locks at once ({0:0} ms)" -f $clock.Elapsed.TotalMilliseconds)
        $held.Unlock(0, [long]::MaxValue)
    } finally { $held.Dispose() }
    Start-Sleep -Seconds 2
    Check (Test-Locked) 'and stays locked when the sync ends'
    Open-Vault
    Wait-Synced 'the sync after unlocking'

    if ($Shots) { Write-Host 'pictures'; Save-Pages 'light' }

    Write-Host 'settings'
    Go-To 'SettingsItem'
    [void](Wait-For { Find-Id 'Idle' } 'the settings' 5)
    Check ((Find-Id 'Idle').Current.Name -eq 'Lock after no input for (minutes)' -and (Find-Id 'Screen').Current.Name -eq 'Lock when Windows is locked') 'screen readers get the names of the settings'
    Check ((Find-Id 'Idle').Current.HelpText -like 'Typing, clicking or scrolling*') 'and the explanation'
    if ($isInstalled) {
        Check ((Find-Id 'CheckUpdates') -and (Test-On (Find-Id 'AutomaticUpdates'))) 'an installed copy looks for updates'
        # The real server. It has nothing yet, this version or a newer one.
        Press 'CheckUpdates'
        Start-Sleep -Milliseconds 300
        $answer = Wait-For { $b = Find-Id 'CheckUpdates'; $t = Get-Name 'UpdateStatus'; if ($b -and $b.Current.IsEnabled -and $t -notlike 'Asking*' -and $t -ne 'Not checked yet.') { $t } } 'the answer of the server' 60
        Check ($answer -eq 'There is no update information on the server yet.' -or $answer -match '^(This is the newest version\. )?Last checked .+\.$') "and shows what the server says: $answer"
        Show-Element 'AutomaticUpdates'
        Save-Shot 'updates-answer-light'
    } else {
        Check ((Get-Name 'UpdateStatus') -like 'This copy was not put here by the installer*' -and -not (Find-Id 'CheckUpdates') -and -not (Find-Id 'AutomaticUpdates')) 'a copy that was not installed looks for no updates, and says so'
    }
    Set-Number 'Idle' '4294967295'
    Check ([bool](Wait-For { (Get-Settings).idle_lock_minutes -eq 4294967295 } 'the file' 5)) 'a time can be as long as the file can hold'
    Set-Number 'Idle' '0'
    Check ([bool](Wait-For { Find-Name 'Never locks on its own: while Rootvault runs unlocked, anyone at this computer can open the vault' } 'the note' 5) -and (Get-Settings).idle_lock_minutes -eq 0) '0 means never, and the page says what that risks'
    Set-Number 'Seconds' '7'
    Check ([bool](Wait-For { (Get-Settings).clipboard_seconds -eq 7 } 'the file' 5)) 'the time for the clipboard is saved'
    foreach ($nonsense in '', 'soon') { Set-Number 'Seconds' $nonsense; Start-Sleep -Milliseconds 300 }
    Check ((Get-Settings).clipboard_seconds -eq 7) 'an empty box or something that is no number changes nothing'
    $toggle = (Find-Id 'Screen').GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
    $toggle.Toggle()
    Check ([bool](Wait-For { -not (Get-Settings).lock_on_screen_lock } 'the file' 5)) 'the lock with Windows can be switched off'
    $saved = Get-Settings
    Check ($saved.clipboard_seconds -eq 7 -and $saved.width -eq 900) 'and the rest of the file stays'
    Save-Shot 'settings-light'
    if ($hostInUse) {
        Write-Host '  SKIP the browser extension is in use here; its registration stays'
    } else {
        Check ((Get-Name 'BrowserStatus') -like 'On.*' -and @($hostKeys | Where-Object { Test-Path $_ }).Count -eq 4) 'with the browser extension on, the browsers know the connector'
        $hostFile = Get-Content (Join-Path $hostFiles 'chromium.json') -Raw | ConvertFrom-Json
        Check ($hostFile.path -eq (Join-Path (Split-Path (Resolve-Path $App)) 'rootvault-native-host.exe')) 'the one next to the app'
        Switch-Element (Find-Id 'BrowserExtension')
        Check ([bool](Wait-For { -not (Get-Settings).browser_extension -and @($hostKeys | Where-Object { Test-Path $_ }).Count -eq 0 } 'the end of the registration' 5)) 'switched off, it is registered no more'
        $start = New-Object Diagnostics.ProcessStartInfo($bridgeCheck, "browsers ""$testHome""")
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $start.RedirectStandardInput = $start.RedirectStandardOutput = $true
        $other = [Diagnostics.Process]::Start($start)
        try {
            if ($other.StandardOutput.ReadLine() -ne 'listens') { throw 'the other app could not serve the browsers' }
            Switch-Element (Find-Id 'BrowserExtension')
            Check ([bool](Wait-For { (Get-Name 'BrowserStatus') -like 'Another Rootvault app*' } 'the status' 5)) 'while another Rootvault app serves the browsers, the page says so'
            $other.StandardInput.Close()
            [void]$other.WaitForExit(5000)
            Check ([bool](Wait-For { (Get-Name 'BrowserStatus') -like 'On.*' } 'the status' 10)) 'and this one takes over when that one ends'
        } finally { if (-not $other.HasExited) { $other.Kill() } }
        Switch-Element (Find-Id 'BrowserExtension')
        [void](Wait-For { @($hostKeys | Where-Object { Test-Path $_ }).Count -eq 0 } 'the end of the registration' 5)
    }
    # What Windows sends when the user locks the computer (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK).
    [void][Test.Win]::PostMessageW($window, 0x2B1, [IntPtr]7, [IntPtr]::Zero)
    Start-Sleep -Seconds 1
    Check (-not (Test-Locked)) 'then it stays open when Windows is locked'
    $toggle.Toggle()
    Go-To 'AboutItem'
    Check ([bool](Wait-For { (Get-Texts) -match '^Version \d+\.\d+\.\d+ \([0-9a-f]{7}\)$' } 'the version')) 'About shows the version and the commit'
    Check ([bool]((Get-Texts) -match 'No human has reviewed the code')) 'and says that no human has reviewed the code'
    $licenses = Join-Path (Split-Path $App) 'licenses'
    Check (@('Rootvault.txt', 'Rust libraries.txt', 'Rust standard library.html', 'Windows App SDK and .NET.txt' | Where-Object { -not (Test-Path (Join-Path $licenses $_)) }).Count -eq 0) 'the license files are there'
    Save-Shot 'about-light'
    Go-To 'ItemsItem'
    Check ([bool](Wait-For { @(Get-Rows 'Items').Count -gt 5 } 'the items' 5)) 'Items brings the open vault back'

    Write-Host 'lock'
    $copied = $mayCopy -and (Test-MayCopy)
    if ($copied) {
        Open-Item 'Router'
        Send-Keys '^+c'
        [void](Wait-For { [Test.Win]::GetClipboardOwner() -eq $window } 'the copy' 5)
    }
    Lock-App
    Check $true 'Lock shows the unlock screen'
    Check (-not ((Get-Texts) -match 'horse|alice|Example|Personal')) 'and nothing of the vault is left in the window'
    if ($copied) { Check ([Test.Win]::CountClipboardFormats() -eq 0) 'and the copied password is gone from the clipboard' }
    Open-Vault
    Go-To 'SettingsItem'
    [void][Test.Win]::PostMessageW($window, 0x2B1, [IntPtr]7, [IntPtr]::Zero)
    Check ([bool](Wait-For { Test-Locked } 'the lock' 5)) 'the message of the Windows lock locks it, also on the settings page'
    Enter-Password $password
    [void][Test.Win]::PostMessageW($window, 0x2B1, [IntPtr]7, [IntPtr]::Zero)
    Start-Sleep -Seconds 6
    Check (Test-Locked) 'a lock during the key derivation wins'
    # A few times first: what is loaded once stays.
    foreach ($i in 1..5) { Open-Vault; Lock-App }
    Start-Sleep -Seconds 1
    $process.Refresh(); $few = $process.PrivateMemorySize64 / 1MB
    foreach ($i in 1..20) { Open-Vault; Lock-App }
    Start-Sleep -Seconds 1
    $process.Refresh(); $many = $process.PrivateMemorySize64 / 1MB
    Check ($many - $few -lt 15) ('20 more unlocks and locks leave no pages behind ({0:0} MiB, then {1:0})' -f $few, $many)

    if (-not $NoIdle) {
        Write-Host 'idle lock (takes four minutes)'
        Open-Vault
        Go-To 'SettingsItem'
        Set-Number 'Idle' '1'
        Start-Sleep -Seconds 40
        Send-Keys '{TAB}'
        $clock.Restart()
        Start-Sleep -Seconds 35
        Check (-not (Test-Locked)) 'a key press starts the minute again'
        Use-Mouse { [Test.Win]::mouse_event(0x800, 0, 0, [uint32]120, [IntPtr]::Zero) }
        Start-Sleep -Seconds 35
        Check (-not (Test-Locked)) 'so does the mouse wheel'
        Use-Mouse { [Test.Win]::mouse_event(2, 0, 0, 0, [IntPtr]::Zero); [Test.Win]::mouse_event(4, 0, 0, 0, [IntPtr]::Zero) }
        $clock.Restart()
        Start-Sleep -Seconds 35
        Check (-not (Test-Locked)) 'and a click'
        [void][Test.Win]::ShowWindow($window, 6)
        [void](Wait-For { [Test.Win]::IsIconic($window) } 'the minimized window')
        # The memory of the vault goes with the lock, which cannot be seen from outside while the window is minimized.
        Start-Sleep -Seconds ([Math]::Max(0, 72 - $clock.Elapsed.TotalSeconds))
        [void][Test.Win]::ShowWindow($window, 9)
        Check ([bool](Wait-For { Find-Name 'Locked after 1 minute without input.' } 'the message' 2)) 'after a minute without input it locks, also while minimized, and says why'
        Save-Shot 'idle-light'
    }

    Write-Host 'memory'
    # Real keys: text that comes through UI Automation leaves copies that a person's typing does not.
    $second = Start-Process $App -PassThru # brings the window to the front
    [void](Wait-For { [Test.Win]::GetForegroundWindow() -eq $window } 'the foreground' 10)
    (Wait-For { Find-Id 'Password' } 'Password' 5).SetFocus()
    Start-Sleep -Milliseconds 300
    Send-Keys "$password~"
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 0 } 'the items')
    Search-Items 'router'
    Select-Element (Wait-For { $r = @(Get-Rows 'Items'); if ($r.Count -eq 1) { $r[0] } } 'one search result')
    Invoke-Element (Wait-For { Find-Name 'Show Password' } 'the item')
    [void](Wait-For { Find-Name '0O1lI|5S8B' } 'the password')
    $open = "$(Measure-Copies $password), $(Measure-Copies '0O1lI|5S8B'), $(Measure-Copies 'forum password 17')"
    Lock-App
    Start-Sleep -Seconds 2
    Write-Host "       copies of the master password, the shown password and one never shown: $open while open, $(Measure-Copies $password), $(Measure-Copies '0O1lI|5S8B'), $(Measure-Copies 'forum password 17') after the lock"
    Check ((Measure-Copies 'forum password 17') -eq 0) 'passwords that were not shown are gone after the lock'

    Write-Host 'quit'
    $scale = [Test.Win]::GetDpiForWindow($window) / 96
    [void][Test.Win]::SetWindowPos($window, [IntPtr]::Zero, 0, 0, [int](860 * $scale), [int](600 * $scale), 6)
    [void][Test.Win]::ShowWindow($window, 3)
    Start-Sleep -Milliseconds 500
    $copied = $mayCopy -and (Test-MayCopy)
    if ($copied) {
        Open-Vault
        Open-Item 'Router'
        Press-Name 'Copy Password'
        [void](Wait-For { [Test.Win]::GetClipboardOwner() -eq $window } 'the copy' 5)
    }
    Check (Close-App) 'closing the window ends the app'
    if ($copied) { Check ([Test.Win]::CountClipboardFormats() -eq 0) 'and clears the copied password' }
    Check ((Get-Settings).width -eq 860 -and (Get-Settings).height -eq 600) 'the size before maximizing is saved'

    Write-Host 'icon in the taskbar'
    Start-App
    Check (-not [Test.Win]::HasTrayIcon($process.Id)) 'without the setting there is no icon'
    Open-Vault
    Go-To 'SettingsItem'
    Switch-Element (Wait-For { Find-Id 'Tray' } 'the switch' 5)
    Check ([bool](Wait-For { (Get-Settings).tray -and [Test.Win]::HasTrayIcon($process.Id) } 'the icon' 10)) 'switched on, Windows shows it'
    Go-To 'ItemsItem'
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 5 } 'the items' 5)
    Close-Window
    Check ((Wait-Window $false) -and -not $process.HasExited) 'closing the window hides it, and the app goes on'
    Start-Sleep -Seconds 2
    Check ((Measure-Copies 'forum password 17') -eq 0) 'without the passwords of the vault in memory'
    Use-TrayIcon
    Check ((Wait-Window $true) -and (Wait-For { Test-Locked } 'the unlock screen' 5) -and -not ((Get-Texts) -match 'forum|Personal')) 'a click on the icon shows it again, locked'
    Open-Vault
    Use-TrayIcon 'l'
    Check ([bool](Wait-For { Test-Locked } 'the lock' 5)) 'Lock in its menu locks'
    Open-Vault
    Send-Keys '^n'
    Set-Text (Wait-For { Find-Id 'ItemName' } 'the form' 5) 'never saved'
    Close-Window
    Answer 'Cancel'
    Check ([Test.Win]::IsWindowVisible($window) -and [bool](Find-Id 'ItemName')) 'a form with changes asks first'
    Close-Window
    Answer "Don't save"
    [void](Wait-Window $false)
    $second = Start-Process $App -PassThru
    [void]$second.Handle
    Check ($second.WaitForExit(10000) -and (Wait-Window $true) -and (Test-Locked)) 'starting the app again shows the hidden window too'
    Close-Window
    [void](Wait-Window $false)
    Use-TrayIcon 'q'
    Check ($process.WaitForExit(10000) -and $process.ExitCode -eq 0) 'Quit in the menu ends the app'
    Start-App
    Check ([Test.Win]::HasTrayIcon($process.Id)) 'after the next start the icon is there'
    Go-To 'SettingsItem'
    Switch-Element (Wait-For { Find-Id 'Tray' } 'the switch' 5)
    Check ([bool](Wait-For { -not (Get-Settings).tray -and -not [Test.Win]::HasTrayIcon($process.Id) } 'the end of the icon' 5)) 'switched off, it goes'
    # Its window opens over the app; nothing in it is touched.
    $settingsWindow = New-Object System.Windows.Automation.PropertyCondition($automation::ClassNameProperty, 'ApplicationFrameWindow')
    $open = @($automation::RootElement.FindAll('Children', $settingsWindow)).Count
    if ($open) { Write-Host '  SKIP the taskbar settings: a window of that kind is open already' }
    else {
        Press 'OpenTaskbar'
        $opened = Wait-For { $automation::RootElement.FindFirst('Children', $settingsWindow) } 'the settings of Windows' 20
        # Only the ids: the window also names the account of whoever runs this.
        Check ([bool](Wait-For { $opened.FindAll($scope, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.AutomationId -like 'SystemSettings_DesktopTaskbar_*' } | Select-Object -First 1 } 'the page' 15)) 'the button opens the taskbar settings of Windows'
        $opened.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close()
    }
    Check (Close-App) 'and closing the window ends the app again'

    if ($Looks) {
        $light = (Get-ItemProperty $theme).AppsUseLightTheme
        $contrast = [Test.Win]::Contrast($null)
        $textScale = (Get-ItemProperty $access -ErrorAction Ignore).PSObject.Properties['TextScaleFactor']
        $textScale = if ($textScale) { $textScale.Value } else { 100 }
        [IO.File]::WriteAllText((Join-Path $testHome 'gui.json'), '{}')

        Write-Host 'dark'
        Reset-Offers
        Start-App
        Open-Vault
        Set-ItemProperty $theme AppsUseLightTheme 0
        Send-ThemeChange
        Save-Offers 'dark'
        $buttons = Get-CaptionContrast
        Check ($buttons.Minimum -lt 80 -and $buttons.Maximum -gt 100) "the buttons of the window are bright on dark ($($buttons.Minimum) to $($buttons.Maximum))"
        Save-Pages 'dark'
        # The title bar once painted these buttons on another thread, and the app crashed now and then.
        foreach ($i in 1..20) { foreach ($value in 1, 0) { Set-ItemProperty $theme AppsUseLightTheme $value; Send-ThemeChange; Start-Sleep -Milliseconds 700; if ($process.HasExited) { throw "the app ended after about $(2 * $i) changes between light and dark" } } }
        Check (-not $process.HasExited) 'the app survives 40 changes between light and dark'
        Set-ItemProperty $theme AppsUseLightTheme 1
        Send-ThemeChange
        Start-Sleep -Seconds 1
        $buttons = Get-CaptionContrast
        Check ($buttons.Minimum -lt 170 -and $buttons.Maximum -gt 200) "the buttons of the window are dark on light ($($buttons.Minimum) to $($buttons.Maximum))"
        Set-ItemProperty $theme AppsUseLightTheme $light
        Send-ThemeChange

        Write-Host 'high contrast'
        [void][Test.Win]::Contrast($true)
        Start-Sleep -Seconds 4
        Save-Pages 'contrast'
        [void][Test.Win]::Contrast($contrast)
        Start-Sleep -Seconds 4
        Check (Close-App) 'the app survives the changes'

        Write-Host 'large text'
        if (-not (Test-Path $access)) { New-Item $access | Out-Null }
        Set-ItemProperty $access TextScaleFactor 150 -Type DWord
        [IO.File]::WriteAllText((Join-Path $testHome 'gui.json'), '{"width": 640, "height": 440}')
        Reset-Offers
        Start-App
        Open-Vault
        Save-Offers 'large-text'
        Save-Pages 'large-text'
        Check (Close-App) 'everything can be reached with 150 % text in the smallest window'
        Set-ItemProperty $access TextScaleFactor $textScale -Type DWord
        [IO.File]::WriteAllText((Join-Path $testHome 'gui.json'), '{}')
    }

    # After the pictures: the warning stays until somebody dismisses it.
    Write-Host 'warning'
    Start-App
    Open-Vault
    Wait-Synced 'the sync'
    Rename-Item $store "$store good"
    Rename-Item "$store old" $store
    Press 'SyncButton'
    [void](Wait-For { (Get-Texts) -match 'disappeared from the store' } 'the warning' 15)
    Check ([bool]((Get-Texts) -match 'read-only until this is settled under Security') -and -not (Find-Id 'NewButton').Current.IsEnabled) 'an old copy in place of the store gives a warning, and nothing can be changed'
    Save-Shot 'warning-light'
    Rename-Item $store "$store old"
    Rename-Item "$store good" $store
    Go-To 'SecurityItem'
    Press 'DismissAlert'
    [void](Wait-For { Find-Id 'Question' } 'the question')
    Answer 'Dismiss'
    [void](Wait-For { (Get-Texts) -like 'No security alerts.*' } 'the end of the alert')
    Go-To 'ItemsItem'
    Check ((Wait-For { Find-Id 'NewButton' } 'the list').Current.IsEnabled) 'once it is dismissed, the vault can be changed again'
    Check (Close-App) 'the app ends'

    $crashing = Join-Path $PSScriptRoot 'out\crash-test\rootvault-windows.exe'
    if (Test-Path $crashing) {
        Write-Host 'crash'
        $begin = Get-Date
        foreach ($kind in 'exception', 'failfast', 'native', 'access-violation') {
            $env:ROOTVAULT_CRASH = $kind
            # When secrets can be there: the error mode Windows lost during the start is set again by then.
            $env:ROOTVAULT_CRASH_AFTER = 12000
            $process = Start-Process $crashing -PassThru
            [void]$process.Handle
            Check ($process.WaitForExit(40000) -and $process.ExitCode -ne 0) ("the test build crashes ($kind, code {0:x8})" -f $process.ExitCode)
        }
        $env:ROOTVAULT_CRASH = 'in-window'
        Start-App $crashing
        Check ([bool](Wait-For { Find-Name 'Rootvault locked itself after an internal error (InvalidOperationException).' } 'the message' 30)) 'an unexpected exception in the window locks the app instead of ending it'
        Check (Close-App) 'and it goes on until it is closed'
        $env:ROOTVAULT_CRASH = $env:ROOTVAULT_CRASH_AFTER = $null
        # Windows writes its events and dumps a moment later.
        Start-Sleep -Seconds 8
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $begin; ProviderName = 'Application Error', 'Windows Error Reporting', '.NET Runtime' } -ErrorAction Ignore | Where-Object { $_.Message -match 'rootvault-windows' })
        # Known: .NET itself writes event 1025 for a FailFast, with the text that was passed to it. The
        # app passes none; "crash test" is that of the test build. Nothing else may be in there.
        $known = @($events | Where-Object { $_.Id -eq 1025 })
        $events = @($events | Where-Object { $_.Id -ne 1025 })
        $strange = @($known | ForEach-Object { ($_.Message -split "`r?`n") } | Where-Object { $_ -and $_ -notmatch "^(Application: rootvault-windows\.exe|CoreCLR Version: [\d.]+|\.NET Version: [\d.]+|Description: The application requested process termination through System\.Environment\.FailFast\.|Message: crash test|Stack:|\s+at .+)$" })
        Check ($known.Count -le 1 -and $strange.Count -eq 0) "the event of .NET for a FailFast holds the names of methods, but nothing from memory ($($known.Count) event, $($strange.Count) other lines)"
        Check ($events.Count -eq 0) "Windows reports none of it (events: $(@($events | ForEach-Object Id) -join ', '))"
        $dumps = @(Get-ChildItem (Join-Path $env:LOCALAPPDATA 'CrashDumps') -Filter 'rootvault-windows.exe*' -ErrorAction Ignore | Where-Object LastWriteTime -ge $begin)
        Check ($dumps.Count -eq 0) 'and saves no dump in this account'
    } else {
        Write-Host 'crash: SKIP, there is no test build (build.ps1 -CrashTest)'
    }

    Write-Host 'uninstall'
    if ($inUse) {
        Write-Host '  SKIP the entry in the registry was there before this test; it stays'
    } else {
        $process = Start-Process $App -ArgumentList '--uninstall' -PassThru
        [void]$process.Handle
        Check ($process.WaitForExit(10000) -and $process.ExitCode -eq 0 -and (Get-Item $reports).Property -notcontains 'rootvault-windows.exe') '--uninstall removes the entry in the registry'
    }
} catch {
    $ending = $true
    if ($_.Exception.Message -eq $leave) { $stopped = $true }
    $failures++
    Write-Host "  FAIL $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    if ($process -and $process.HasExited) { Write-Host ("       the app has ended with code 0x{0:x}" -f $process.ExitCode) }
    if ($process -and -not $process.HasExited) { try { Save-Shot 'failure' } catch { } }
} finally {
    $ending = $true
    $env:ROOTVAULT_HOME = $oldHome
    Remove-StandIns
    $env:ROOTVAULT_CRASH = $env:ROOTVAULT_CRASH_AFTER = $null
    if ($null -ne $light) { Set-ItemProperty $theme AppsUseLightTheme $light; Send-ThemeChange }
    if ($null -ne $contrast -and [Test.Win]::Contrast($null) -ne $contrast) { [void][Test.Win]::Contrast($contrast) }
    if ($null -ne $textScale) { Set-ItemProperty $access TextScaleFactor $textScale -Type DWord }
    if ($process -and -not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
    Remove-Host
    Remove-Item -Recurse -Force $temp -ErrorAction SilentlyContinue
}
if ($stopped) { Write-Host $leave; exit 3 }
if ($failures) { Write-Host "$failures check(s) failed"; exit 1 }
Write-Host 'all checks passed'
