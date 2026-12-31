<#
.SYNOPSIS
    Drive setting up, pairing, devices, security and files of the built app through Windows UI
    Automation, with made-up vaults in a temporary folder.
.DESCRIPTION
    The second part of ui-test.ps1, with the same rules: build first with windows/build.ps1
    -Checks, needs a desktop that is not locked; leave mouse and keyboard alone while it runs.
    The storage is folders and a server of the test that only this computer reaches. The login in
    the browser is left out, because it would open the browser of whoever uses this computer.
#>
[CmdletBinding()]
param(
    # Default: the one build.ps1 made.
    [string]$App,
    # Save pictures of the app's own window here.
    [string]$Shots,
    # Take each picture in dark too, by switching this user's apps to dark for a moment.
    [switch]$Looks,
    # Also bind a made-up installation to the TPM of this computer, unlock and release it. Only
    # with the right secret, so that the TPM counts nothing.
    [switch]$Tpm
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
if (-not $App) { $App = Join-Path $PSScriptRoot 'out\app\rootvault-windows.exe' }
$ClipboardText = $null
. (Join-Path $PSScriptRoot 'ui-common.ps1')

function Save-Look([string]$Name) {
    if (-not $Shots) { return }
    Save-Shot "$Name-light"
    if (-not $Looks) { return }
    Set-ItemProperty $theme AppsUseLightTheme 0
    Send-ThemeChange
    Start-Sleep -Milliseconds 700
    Save-Shot "$Name-dark"
    Set-ItemProperty $theme AppsUseLightTheme $light
    Send-ThemeChange
}
# The whole of a text on screen that fits the pattern.
function Wait-Text([string]$Pattern, [int]$Seconds = 30) { Wait-For { @(Get-Texts | Where-Object { $_ -like $Pattern }) | Select-Object -First 1 } "the text $Pattern" $Seconds }
function Choose([string]$Name) { Select-Element (Wait-For { Find-Name $Name } "the choice $Name") }
# A dialog that was just checking an answer sometimes replaces its box; then look again.
function Fill([string]$Id, [string]$Text) {
    for ($try = 1; ; $try++) {
        try { Set-Text (Wait-For { $b = Find-Id $Id; if ($b -and $b.Current.IsEnabled) { $b } } "the box $Id") $Text; return } catch [System.Management.Automation.MethodInvocationException] { if ($try -ge 5) { throw }; Start-Sleep -Milliseconds 200 }
    }
}
# Answers a question that asks for passwords; it stays open when they are wrong.
function Answer-Secrets([string]$Button, [string[]]$Secrets, [string]$Problem) {
    [void](Wait-For { Find-Id 'Secret1' } 'the question for a password' 10)
    for ($i = 0; $i -lt $Secrets.Count; $i++) { Fill "Secret$($i + 1)" $Secrets[$i] }
    if (-not $Problem) { Answer $Button 60; return }
    Press-In 'Question' $Button
    [void](Wait-For { (Get-Name 'DialogProblem') -like $Problem } "the message $Problem")
}
function Press-In([string]$Id, [string]$Button) {
    $name = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition($automation::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition($automation::NameProperty, $Button)))
    Invoke-Element (Wait-For { $within = Find-Id $Id; if ($within) { $within.FindFirst($scope, $name) } } "the button $Button" 10)
}
# What Windows sends when the user locks the computer (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK).
function Send-ScreenLock { [void][Test.Win]::PostMessageW($window, 0x2B1, [IntPtr]7, [IntPtr]::Zero) }
# Windows' own dialog for a file or a folder: type the path and confirm it.
function Find-FileDialog {
    $script:root.FindFirst([System.Windows.Automation.TreeScope]::Children, (New-Object System.Windows.Automation.PropertyCondition($automation::ClassNameProperty, '#32770')))
}
function Answer-FileDialog([string]$Path) {
    $dialog = Wait-For { Find-FileDialog } 'the dialog for the file' 15
    $handle = [IntPtr]$dialog.Current.NativeWindowHandle
    $box = Wait-For { $b = [Test.Win]::FileNameBox($handle); if ($b -ne [IntPtr]::Zero) { $b } } 'the box for the file name' 15
    Start-Sleep -Milliseconds 700
    # Typed, to this box only: the dialog for saving does not notice a text that is set.
    [void][Test.Win]::PostMessageW($box, 0xB1, [IntPtr]::Zero, [IntPtr](-1)) # EM_SETSEL
    foreach ($letter in $Path.ToCharArray()) { [void][Test.Win]::PostMessageW($box, 0x102, [IntPtr][int]$letter, [IntPtr]::Zero) } # WM_CHAR
    [void](Wait-For { [Test.Win]::TextOf($box) -eq $Path } 'the typed file name' 10)
    # The one for a folder first only goes there. When it was there already, it takes the folder
    # only with an empty box.
    for ($i = 0; $i -lt 5 -and (Find-FileDialog); $i++) {
        if ($i -ge 2) { [void][Test.Win]::PostMessageW($box, 0xB1, [IntPtr]::Zero, [IntPtr](-1)); [void][Test.Win]::PostMessageW($box, 0x102, [IntPtr]8, [IntPtr]::Zero) }
        [void][Test.Win]::PostMessageW($handle, 0x111, [IntPtr]1, [IntPtr]::Zero) # WM_COMMAND, IDOK
        Start-Sleep -Milliseconds 1500
    }
    [void](Wait-For { -not (Find-FileDialog) } 'the end of the dialog' 15)
}
function Get-Code { (Wait-For { Find-Id 'CodeLetters' } 'the code').GetCurrentPattern([System.Windows.Automation.TextPattern]::Pattern).DocumentRange.GetText(-1).Trim() }
function Test-Page([string]$Title) { [bool](Wait-For { (Get-Name 'PageTitle') -eq $Title } "the page $Title") }
function Use-Home([string]$Name) { $env:ROOTVAULT_HOME = Join-Path $temp $Name }
function New-Folder([string]$Name) { (New-Item -ItemType Directory (Join-Path $temp $Name)).FullName }
function Invoke-Check([string[]]$Arguments) {
    $out = & $bridgeCheck @Arguments
    if ($LASTEXITCODE -ne 0) { throw "bridge-check $($Arguments[0]) failed" }
    $out
}
# This test types wrong passwords, and the TPM would count them for everything that uses it.
function Skip-Tpm {
    if (-not (Test-Tpm)) { return }
    $box = Wait-For { Find-Id 'UseTpm' } 'the choice for the TPM'
    if (Test-On $box) { Switch-Element $box }
}
function Open-Unlocked([string]$Secret, [string]$Vault) {
    Enter-Password $Secret
    # A single vault opens by itself.
    $what = Wait-For { if (Find-Id 'SyncButton') { 'open' } else { Get-Rows 'List' | Where-Object { $_.Current.Name -like "$Vault*" } | Select-Object -First 1 } } 'the vault'
    if ($what -isnot [string]) { try { Invoke-Element $what } catch { } }
    [void](Wait-For { Find-Id 'SyncButton' } 'the items')
}

$bridgeCheck = Join-Path $PSScriptRoot 'out\bridge-check\bridge-check.exe'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('rootvault-ui-test-' + [Guid]::NewGuid().ToString('N'))
$password = 'kettle orbit ' + [char]0xE4 + [char]0xDF + ' velvet moss'
$theme = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
$light = $null
$process = $null
$stopped = $false
$server = $null
$drive = $null
$oldHome = $env:ROOTVAULT_HOME
if ($Shots) {
    New-Item -ItemType Directory -Force $Shots | Out-Null
    [Test.Win]::mouse_event(1, 1, 0, 0, [IntPtr]::Zero); [Test.Win]::mouse_event(1, -1, 0, 0, [IntPtr]::Zero)
    Set-OwnInput
    [void][Test.Win]::SetThreadExecutionState([uint32]2147483650)
    Start-Sleep -Seconds 3
}
try {
    New-Item -ItemType Directory $temp | Out-Null
    # A drive letter of this session for the folder, so that no picture shows the name of a user.
    if ($Shots) {
        $letter = [char[]](90..71) | Where-Object { -not (Test-Path "${_}:\") } | Select-Object -First 1
        & subst.exe "${letter}:" $temp
        if ($LASTEXITCODE -ne 0) { throw 'no drive letter' }
        ($drive, $real, $temp) = ("${letter}:", $temp, "${letter}:\")
    }
    if ($Looks) {
        $before = (Get-ItemProperty $theme).AppsUseLightTheme
        $light = 1
        Set-ItemProperty $theme AppsUseLightTheme 1
        Send-ThemeChange
    }
    Invoke-Check 'demo', $temp, $password | Out-Null
    Use-StandIns
    $store = Join-Path $temp 'store-Personal'
    $member = Join-Path $temp 'other'

    Write-Host 'first start'
    Use-Home 'new'
    Start-App $App 'Way'
    Check (Test-Page 'Set up Rootvault') 'without a keystore the app starts with setting up'
    Check ((Find-Id 'SetupItem') -and -not (Find-Id 'UnlockItem') -and -not (Find-Id 'LockItem') -and -not (Find-Id 'VaultsItem')) 'and offers nothing that needs a vault'
    if (Test-Tpm) {
        Check (Test-On (Wait-For { Find-Id 'UseTpm' } 'the choice for the TPM')) 'binding to the TPM is chosen'
        Check ([bool](Wait-Text '*pair it again from another device, or use a paper backup.')) 'with the way back if it breaks'
        (Find-Id 'UseTpm').GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView()
        Save-Look 'setup-tpm'
    }
    Fill 'DeviceName' 'Test PC'
    Save-Look 'first-start'
    Skip-Tpm
    Press 'Go'
    Check ([bool](Wait-Text 'Enter the master password.')) 'an empty form says what is missing'
    Fill 'Master' 'abc'; Fill 'MasterRepeat' 'abd'
    Press 'Go'
    Check ([bool](Wait-Text 'The two master passwords differ.')) 'two different passwords are noticed'
    Fill 'MasterRepeat' 'abc'
    Press 'Go'
    [void](Wait-For { Find-Id 'Question' } 'the question')
    Check ([bool](Wait-Text 'Use this weak master password[?]')) 'a weak password is allowed after a warning'
    Save-Look 'weak-password'
    Answer 'Cancel'
    Fill 'Master' $password; Fill 'MasterRepeat' $password
    Press 'Go'
    Check ([bool](Wait-Text 'Choose a folder for the vault.')) 'then the folder is missing'
    Fill 'StoreFolder' 'relative'
    Press 'Go'
    Check ([bool](Wait-Text 'Enter the full path*')) 'half a path is refused'
    Choose 'Join a vault that another device has, through its storage'
    Fill 'StoreFolder' (New-Folder 'empty')
    Press 'Go'
    Check ([bool](Wait-Text 'There is no vault here yet.*') -and -not (Test-Path (Join-Path $env:ROOTVAULT_HOME 'settings.json'))) 'joining an empty folder is explained, and nothing is set up'
    foreach ($kind in 'Nextcloud', 'SFTP (SSH)') {
        Select-Choice 'StoreKind' $kind
        Start-Sleep -Milliseconds 300
        Check (-not ((Get-Texts) -match 'There is no vault here yet')) 'another kind of storage takes the old message away'
        Save-Look "storage-$($kind.Split(' ')[0].ToLowerInvariant())"
    }
    Select-Choice 'StoreKind' 'A folder on this computer'
    Choose 'Create a new vault'
    $new = New-Folder 'new store'
    Press 'BrowseFolder'
    Answer-FileDialog $new
    Check ((Wait-For { $v = Get-Value (Find-Id 'StoreFolder'); if ($v -eq $new) { $v } } 'the picked folder' 10) -eq $new) "Windows' dialog picks the folder"
    Fill 'VaultName' 'Home'
    Press 'Go'
    [void](Wait-For { Find-Id 'SyncButton' } 'the new vault' 60)
    Check ((Test-Path (Join-Path $new 'chain')) -and (Find-Id 'DevicesItem') -and -not (Find-Id 'SetupItem')) 'the vault is created and opens'

    Write-Host 'a paper backup'
    [void](Wait-For { (Find-Id 'OfferButton') -and ((Get-Texts) -contains 'Print a paper backup?') } 'the offer' 10)
    Save-Look 'offer-paper'
    Press 'OfferButton'
    [void](Test-Page 'Paper backup')
    [void](Wait-For { (Find-Id 'CreatePaper').Current.IsEnabled } 'the form')
    Save-Look 'paper-form'
    Switch-Element (Find-Id 'PaperSplit')
    [void](Wait-For { Find-Id 'PaperNeed' } 'the numbers' 5)
    Save-Look 'paper-split'
    Switch-Element (Find-Id 'PaperSplit')
    Press 'CreatePaper'
    Answer-Secrets 'Create' 'wrong' '?*'
    Answer-Secrets 'Create' $password
    $key = (Wait-For { Find-Id 'PaperKeyText' } 'the key' 60).Current.Name
    # The core writes its dates in one form for all apps; what is on screen follows the user's region.
    Check ([bool]((Get-Texts) -like "*as it is today ($(Show-Date (Get-Date))).*")) 'the date in the steps is in the format of the region'
    Save-Look 'paper-made'
    Go-To 'ItemsItem'
    Answer 'Go back'
    Check ([bool](Find-Id 'PaperKeyText')) 'leaving before it is printed or saved asks first'
    Lock-App
    Check (-not ((Get-Texts) -match [regex]::Escape($key))) 'a lock takes the key off the screen'
    Open-Unlocked $password 'Home'
    Check ([bool](Wait-For { (Find-Id 'Question') -and ((Get-Texts) -match [regex]::Escape($key)) } 'the reminder' 10)) 'and after unlocking the app reminds of it'
    Save-Look 'paper-reminder'
    Answer 'I wrote it down'
    Go-To 'DevicesItem'
    [void](Wait-Text 'Paper backup, made *')
    Save-Look 'devices-paper'
    Press 'MakePaper'
    [void](Wait-For { (Find-Id 'CreatePaper').Current.IsEnabled } 'the form')
    Fill 'PaperName' 'Safe'
    Press 'CreatePaper'
    Answer-Secrets 'Create' $password
    $key = (Wait-For { Find-Id 'PaperKeyText' } 'the key' 60).Current.Name
    # Only looked at: the test prints nothing.
    Press 'PrintPaper'
    $dialog = Wait-For { Find-FileDialog } "Windows' print dialog" 20
    Start-Sleep -Milliseconds 700
    [void][Test.Win]::PostMessageW([IntPtr]$dialog.Current.NativeWindowHandle, 0x111, [IntPtr]2, [IntPtr]::Zero) # WM_COMMAND, IDCANCEL
    [void](Wait-For { -not (Find-FileDialog) } 'the end of the dialog' 15)
    Start-Sleep -Seconds 1
    Check ([bool](Wait-For { (Find-Id 'PaperKeyText') -and (Find-Id 'SavePaper').Current.IsEnabled } 'the page' 5) -and -not ((Get-Texts) -match 'Sent to the printer')) "Windows' print dialog opens, and cancelling it prints nothing"
    $sheet = Join-Path $temp 'sheet.pdf'
    Press 'SavePaper'
    Answer-FileDialog $sheet
    [void](Wait-Text 'Saved. Delete the file once it is printed.')
    $code = [regex]::Matches([IO.File]::ReadAllText($sheet, [Text.Encoding]::GetEncoding(28591)), '(?:[A-Z0-9]{5} ){4}[A-Z0-9]{5}') | ForEach-Object Value
    Check (@($code).Count -eq 6 -and -not [IO.File]::ReadAllText($sheet, [Text.Encoding]::GetEncoding(28591)).Contains($key)) 'the PDF has the code to type, and not the key'
    Press 'CheckWritten'
    [void](Wait-For { $b = Find-Id 'PaperKeyAgain'; $b -and $b.Current.HasKeyboardFocus } 'the box' 5)
    Check (-not (Find-Id 'PaperKeyText') -and -not ((Get-Texts) -match [regex]::Escape($key))) 'while it is checked, the key is hidden, also for screen readers'
    Save-Look 'paper-check'
    Fill 'PaperKeyAgain' 'wrong'
    Press 'CheckPaperKey'
    [void](Wait-For { $r = Get-Name 'PaperKeyResult'; $r -and $r -ne 'Correct.' } 'the answer' 30)
    Press 'ShowPaperKey'
    Check ((Wait-For { Find-Id 'PaperKeyText' } 'the key' 5).Current.Name -eq $key -and -not (Find-Id 'PaperKeyAgain')) 'and comes back when it is wanted'
    Press 'CheckWritten'
    [void](Wait-For { Find-Id 'PaperKeyAgain' } 'the box' 5)
    Check (-not (Get-Name 'PaperKeyResult')) 'then the check begins again'
    Fill 'PaperKeyAgain' $key
    Press 'CheckPaperKey'
    Check ([bool](Wait-For { (Get-Name 'PaperKeyResult') -eq 'Correct.' } 'the answer' 30) -and -not (Find-Id 'PaperKeyText')) 'the key can be checked after writing it down, and stays hidden'
    Save-Look 'paper-checked'
    Press 'PaperDone'
    [void](Test-Page 'Devices')
    Check (-not (Find-Id 'Question')) 'then nothing is left to ask'
    Lock-App
    Open-Unlocked $password 'Home'
    Start-Sleep -Seconds 2
    Check (-not ((Get-Texts) -match '^Protect Rootvault with')) 'its master password unlocks the app, and what was refused is not offered again'
    Check (Close-App) 'the app closes'

    Write-Host 'back in with paper'
    foreach ($how in 'the PDF', 'typing', 'a picture', 'the camera') {
        Use-Home "paper-$($how.Split(' ')[-1])"
        Start-App $App 'Way'
        Skip-Tpm
        Choose 'Restore from a paper backup'
        Fill 'Master' $password
        Save-Look 'paper-first-start'
        Press 'Go'
        [void](Test-Page 'Restore from a paper backup')
        [void](Wait-For { Find-Id 'PaperCode' } 'the box for the code')
        if ($how -eq 'the PDF') {
            Save-Look 'paper-read'
            Press 'OpenPaperPdf'
            Answer-FileDialog $sheet
        } elseif ($how -eq 'a picture') {
            $picture = Join-Path $temp 'sheet.png'
            [void](Invoke-Check 'draw-qr', (Join-Path $temp 'wrong code'), 'https://example.org')
            Press 'OpenPaperPdf'
            Answer-FileDialog (Join-Path $temp 'wrong code\00.png')
            Check ([bool](Wait-Text '*not*Rootvault paper backup*')) 'a picture with another code is refused'
            [void](Invoke-Check 'page', $sheet, $picture)
            Press 'OpenPaperPdf'
            Answer-FileDialog $picture
        } elseif ($how -eq 'the camera') {
            Clear-Camera
            Press 'ScanPaper'
            Check ([bool](Wait-For { (Get-Name 'ScanProblem') -like 'This computer has no camera *type its code.' } 'the message' 10)) 'without a camera the app names the other ways'
            Save-Look 'scan-no-camera'
            Answer 'Cancel'
            [void](New-Item -ItemType Directory $camera)
            [void](Invoke-Check 'page', $sheet, (Join-Path $camera '00.png'))
            Press 'ScanPaper'
        } else {
            Fill 'PaperCode' ("$($code[0])".Replace($code[0][0], '#'))
            Check (-not (Find-Id 'PaperContinue').Current.IsEnabled -and [bool](Wait-For { Get-Name 'PaperTypingHelp' } 'the note' 5)) 'a mistake in the code is said while typing'
            Save-Look 'paper-typing'
            Fill 'PaperCode' ($code -join "`r")
            Press 'PaperContinue'
        }
        [void](Wait-For { Find-Id 'PaperKeyBox' } 'the box for the key')
        Fill 'PaperKeyBox' $key; Fill 'PaperMaster' 'wrong'
        Press 'PaperUnlock'
        [void](Wait-Text 'This does not open the paper backup.*' 60)
        Check (-not (Find-Id 'PaperReach') -and -not (Find-Id 'PaperWhat')) 'a wrong password does not open the sheet'
        Save-Look 'paper-unlock'
        Fill 'PaperKeyBox' $key; Fill 'PaperMaster' $password
        Press 'PaperUnlock'
        # A folder is not on the sheet with its login, only as a hint.
        $what = Wait-For { if (Find-Id 'PaperWhat') { 'found' } elseif (Find-Id 'PaperReach') { 'where' } } 'the vault' 60
        if ($what -eq 'where') {
            Save-Look 'paper-where'
            Fill 'StoreFolder' $new
            Press 'PaperReach'
            [void](Wait-For { Find-Id 'PaperWhat' } 'the vault' 60)
        }
        Fill 'DeviceName' "Back with $how"; Fill 'PaperCurrent' $password
        Check ([bool]((Get-Texts) -like "*Last change $(Show-Date (Get-Date)) by *")) 'and so is that of the last change'
        Save-Look 'paper-found'
        Press 'PaperFinish'
        [void](Wait-For { Find-Id 'SyncButton' } 'the vault' 90)
        Go-To 'DevicesItem'
        Check ([bool](Wait-For { Find-Name "Back with $how (this computer)" } 'the device' 10)) "a new computer gets into the vault with the sheet ($how)"
        Check (Close-App) 'the app closes'
    }

    if ($Tpm) {
        Write-Host 'the TPM'
        Use-Home 'bound'
        Start-App $App 'Way'
        [void](Wait-For { Find-Id 'UseTpm' } 'the choice for the TPM')
        Fill 'DeviceName' 'Test PC'; Fill 'VaultName' 'Bound'; Fill 'Master' $password; Fill 'MasterRepeat' $password
        Fill 'StoreFolder' (New-Folder 'bound store')
        Press 'Go'
        [void](Wait-For { Find-Id 'SyncButton' } 'the new vault' 90)
        $keystore = Join-Path $env:ROOTVAULT_HOME 'keystore.json'
        Check ([IO.File]::ReadAllText($keystore) -match '"tpm":\s*\{') 'a new installation is bound to the TPM'
        Check (Close-App) 'the app closes'
        Start-App
        Open-Unlocked $password 'Bound'
        Go-To 'SecurityItem'
        [void](Wait-For { Find-Id 'ReleaseTpm' } 'the binding')
        Save-Look 'security-tpm'
        Press 'ReleaseTpm'
        Save-Look 'release-tpm'
        Answer-Secrets 'Release' $password
        [void](Wait-For { Find-Id 'BindTpm' } 'the end of the binding' 60)
        Check ([IO.File]::ReadAllText($keystore) -notmatch '"tpm":\s*\{') 'and released again'
        Press 'BindTpm'
        Answer-Secrets 'Bind' $password
        [void](Wait-For { Find-Id 'ReleaseTpm' } 'the binding' 60)
        Lock-App
        Open-Unlocked $password 'Bound'
        Check $true 'bound again, it unlocks'
        Check (Close-App) 'the app closes'
    }

    Write-Host 'join through the storage'
    Use-Home 'joiner'
    Start-App $App 'Way'
    Skip-Tpm
    Choose 'Join a vault that another device has, through its storage'
    Fill 'StoreFolder' $store; Fill 'DeviceName' 'Test tablet'
    Choose 'A separate unlock secret'
    Fill 'UnlockSecret' $password; Fill 'UnlockSecretRepeat' $password
    Press 'Go'
    [void](Test-Page 'Waiting for approval')
    $code = Get-Code
    $spoken = Get-Name 'Code'
    Check ($code -match '^\w{5}-\w{5}-\w{5}$' -and $spoken -match '^Code: ([a-z -]+, ){2}[a-z -]+; ([a-z -]+, ){2}[a-z -]+; ([a-z -]+, ){2}[a-z -]+$') "the code is there as emoji, letters and for screen readers ($spoken)"
    Check ((Find-Id 'Emoji1').Current.Name -match '^[a-z -]+$' -and (Find-Id 'Emoji9')) 'each emoji can be read on its own'
    Save-Look 'join-waiting'
    Lock-App
    Enter-Password $password
    # The only one, so it opens by itself.
    [void](Test-Page 'Waiting for approval')
    Check ((Get-Code) -eq $code) 'the request is still there after a lock'
    Press 'CancelJoin'; Answer 'Cancel the request'
    [void](Wait-Text 'The request is cancelled.')
    Check (@(Get-Rows 'List').Count -eq 0) 'a cancelled request is gone'
    Press 'AddButton'
    [void](Test-Page 'Add a vault')
    Choose 'Join a vault that another device has, through its storage'
    Fill 'StoreFolder' $store; Fill 'DeviceName' 'Test tablet'
    Press 'Go'
    [void](Test-Page 'Waiting for approval')
    $code = Get-Code
    $approved = @(Invoke-Check 'approve', $member, $password)
    Check ($approved -contains $code) 'the other device shows the same code'
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 0 } 'the items of the joined vault' 60)
    Check $true 'after the approval the vault opens by itself'
    Check (Close-App) 'the app closes'

    Write-Host 'cancel the first join'
    Use-Home 'joiner2'
    Start-App $App 'Way'
    Skip-Tpm
    Choose 'Join a vault with QR codes or files'
    Choose 'A separate unlock secret'
    Fill 'UnlockSecret' $password; Fill 'UnlockSecretRepeat' $password
    Fill 'DeviceName' 'Test stick'
    Press 'Go'
    [void](Test-Page 'Join with QR codes or files')
    Press 'CancelJoin'; Answer 'Cancel the request'
    Check ((Test-Page 'Set up Rootvault') -and -not (Test-Path (Join-Path $env:ROOTVAULT_HOME 'settings.json'))) 'nothing stays, and setting up starts again'

    Write-Host 'join with files'
    Skip-Tpm
    Choose 'Join a vault with QR codes or files'
    Choose 'A separate unlock secret'
    Fill 'UnlockSecret' $password; Fill 'UnlockSecretRepeat' $password
    Fill 'DeviceName' 'Test stick'
    Press 'Go'
    [void](Test-Page 'Join with QR codes or files')
    $request = Join-Path $temp 'request.txt'; $signin = Join-Path $temp 'signin.txt'
    Press 'SaveRequest'
    Answer-FileDialog $request
    [void](Wait-Text 'The request file is saved.*')
    $codes = @(Invoke-Check 'answer', $member, $password, $request, $signin)
    Check ($codes[0] -eq (Get-Code)) 'the request file shows the same code on the other device'
    Press 'OpenSignin'
    Answer-FileDialog $signin
    [void](Wait-Text 'The other device uses *')
    Save-Look 'join-files'
    Fill 'StoreFolder' $store
    Press 'CheckSignin'
    $question = Wait-For { Find-Id 'Question' } 'the second code' 60
    Check ([bool](Wait-For { $question.FindFirst($scope, (New-Object System.Windows.Automation.PropertyCondition($automation::NameProperty, "The same as letters: $(($codes[1].ToCharArray()) -join ' ')"))) } 'the second code' 10)) 'the second code is the same too'
    Save-Look 'join-second-code'
    Answer 'They match, join'
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 0 } 'the items of the joined vault' 60)
    Check $true 'then the vault opens'
    Check (Close-App) 'the app closes'

    Write-Host 'join with QR codes'
    Use-Home 'joiner3'
    Start-App $App 'Way'
    Skip-Tpm
    Choose 'Join a vault with QR codes or files'
    Choose 'A separate unlock secret'
    Fill 'UnlockSecret' $password; Fill 'UnlockSecretRepeat' $password
    Fill 'DeviceName' 'Test camera'
    Press 'Go'
    [void](Test-Page 'Join with QR codes or files')
    $film = Join-Path $temp 'film'
    Save-Film $film
    Save-Look 'join-qr'
    $answer = Join-Path $temp 'answer'
    $name = @(Invoke-Check 'answer-qr', $member, $password, $film, $answer)
    Check ($name -contains 'Test camera') 'another device reads the request from the screen'
    # Something else in front of the camera first.
    [void](Invoke-Check 'draw-qr', $camera, 'https://example.org')
    Press 'ScanAnswer'
    [void](Wait-For { (Get-Name 'ScanProblem') -like '?*' } 'the message about another code' 10)
    Check ([bool](Find-Id 'CameraPicture')) 'the scan shows what the camera sees, and says when it is another code'
    Save-Look 'scan'
    Send-ScreenLock
    [void](Wait-For { Test-Locked } 'the lock' 5)
    Check (-not (Find-Id 'CameraPicture') -and -not (Find-Id 'ScanState')) 'a lock closes the camera'
    Enter-Password $password
    [void](Test-Page 'Join with QR codes or files')
    Press 'ScanAnswer'
    [void](Wait-For { Find-Id 'CameraPicture' } 'the camera' 10)
    [void][Test.Win]::ShowWindow($window, 6)
    Start-Sleep -Milliseconds 700
    [void][Test.Win]::ShowWindow($window, 9)
    Check ([bool](Wait-For { -not (Find-Id 'ScanState') } 'the end of the scan' 5)) 'and so does minimizing the window'
    Press 'ScanAnswer'
    [void](Wait-For { Find-Id 'CameraPicture' } 'the camera' 10)
    Remove-Item (Join-Path $camera '*.png')
    Copy-Item (Join-Path $answer '*.png') $camera
    [void](Wait-Text 'The other device keeps the vault in *' 60)
    Check ((Get-Value (Find-Id 'StoreFolder')) -eq $store) 'the answer is read, and names the folder of the vault'
    Save-Look 'join-qr-folder'
    Press 'CheckSignin'
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 0 } 'the items of the joined vault' 60)
    Check $true 'then the vault opens'
    Check (Close-App) 'the app closes'
    Clear-Camera

    Write-Host 'devices'
    Use-Home 'home'
    $asked = Invoke-Check 'ask', (Join-Path $temp 'phone'), $store, 'New <b>phone</b>'
    Start-App
    Open-Unlocked $password 'Personal'
    [void](Wait-Text 'A device waits for your approval.')
    Check $true 'the list of items says that a device waits'
    Press 'ShowRequests'
    [void](Test-Page 'Devices')
    [void](Wait-For { Find-Id 'Approve' } 'the request')
    Check ((Get-Code) -eq $asked -and (Find-Name 'New <b>phone</b>')) 'the request shows its code, and its name is no markup'
    Save-Look 'devices-request'
    Press 'Approve'
    Answer-Secrets 'Approve' 'wrong' 'Wrong password.'
    Save-Look 'approve-wrong'
    Answer-Secrets 'Approve' $password
    [void](Wait-Text '*is a device of this vault now.')
    Check ([bool](Wait-For { Find-Name 'Remove New <b>phone</b>' } 'the new device')) 'the approved device is in the list'
    Press-Name 'Remove New <b>phone</b>'
    Answer-Secrets 'Remove' $password
    [void](Wait-Text '*was removed from the vault.')
    Check ([bool](Wait-For { -not (Find-Name 'Remove New <b>phone</b>') } 'the end of the device')) 'and gone after removing it'
    [void](Invoke-Check 'ask', (Join-Path $temp 'phone2'), $store, 'Stranger')
    Go-To 'ItemsItem'; Press 'SyncButton'; [void](Wait-Text 'A device waits for your approval.')
    Go-To 'DevicesItem'
    Press 'Reject'; Answer 'Reject'
    [void](Wait-Text 'No device is waiting.*')
    Check $true 'a rejected request is gone'
    $file = Join-Path $temp 'request2.txt'; $answer = Join-Path $temp 'signin2.txt'
    $asked = Invoke-Check 'request', (Join-Path $temp 'usb'), 'From a stick', $file
    Press 'ApproveFile'
    Answer-FileDialog $file
    [void](Wait-For { Find-Id 'Secret1' } 'the question for the master password')
    Check ((Get-Code) -eq $asked) 'a request file shows its code'
    Answer-Secrets 'Approve' $password
    Answer-FileDialog $answer
    [void](Wait-Text 'Take the sign-in file to the new device')
    Check ((Get-Item $answer).Length -gt 0) 'and is answered with a sign-in file'
    Answer 'Done'
    Save-Look 'devices'
    $scanned = Join-Path $temp 'scanned'
    [void](Invoke-Check 'request-qr', $scanned, 'From the camera', $camera)
    Press 'ScanDevice'
    [void](Wait-For { Find-Id 'Secret1' } 'the question for the master password' 60)
    Check ([bool](Wait-Text 'Approve *From the camera*' 5)) 'the QR code of a new device is read, and its name shown'
    Save-Look 'approve-scanned'
    Answer-Secrets 'Approve' $password
    [void](Wait-Text 'Answer for the new device' 60)
    Save-Film (Join-Path $temp 'film2')
    Save-Look 'answer-qr'
    $end = @(Invoke-Check 'finish-qr', $scanned, (Join-Path $temp 'film2'), $store)
    Check (@($end -match '^Personal: \d+$').Count -eq 1) "the new device reads the answer from the screen and is in ($end)"
    Answer 'Done'
    Clear-Camera

    Write-Host 'a lock with something open'
    Go-To 'VaultItem'
    Press 'Import'
    [void](Wait-For { Find-FileDialog } 'the dialog for the file')
    Send-ScreenLock
    [void](Wait-For { Test-Locked } 'the lock' 5)
    Check ([bool](Wait-For { -not (Find-FileDialog) } 'the end of the dialog' 5)) "a lock closes Windows' dialog for a file"
    Open-Unlocked $password 'Personal'
    Go-To 'SecurityItem'
    Press 'ChangeMaster'
    [void](Wait-For { Find-Id 'Secret1' } 'the question')
    Send-ScreenLock
    [void](Wait-For { Test-Locked } 'the lock' 5)
    Check (-not (Find-Id 'Secret1')) 'and the question for a password'
    Open-Unlocked $password 'Personal'

    Write-Host 'security'
    Go-To 'SecurityItem'; [void](Test-Page 'Security')
    [void](Wait-Text 'No security alerts.*')
    Save-Look 'security'
    Press 'ChangeUnlock'
    Answer-Secrets 'Change' $password, 'pin', 'pim' 'The two new entries differ.'
    Fill 'Secret3' 'pin'
    Press-In 'Question' 'Change'
    [void](Wait-For { (Get-Name 'DialogProblem') -like 'Anyone who gets a copy of this computer*' } 'the warning')
    Save-Look 'weak-secret'
    Answer 'Use it anyway'
    [void](Wait-Text 'The unlock secret is changed.')
    Lock-App
    Check ((Wait-For { $n = (Find-Id 'Password').Current.Name; if ($n -eq 'Unlock secret') { $n } } 'the label') -ne $null) 'the app unlocks with a secret of its own now'
    Open-Unlocked 'pin' 'Personal'
    Go-To 'SecurityItem'
    Press 'LinkMaster'
    Answer-Secrets 'Change' $password
    [void](Wait-Text 'Rootvault now unlocks with the master password*')
    Press 'ChangeMaster'
    $better = "$password, better"
    Answer-Secrets 'Change' $password, $better, $better
    [void](Wait-Text 'Master password changed*')
    Lock-App
    Open-Unlocked $better 'Personal'
    Check $true 'a new master password unlocks this computer'

    Write-Host 'the vault'
    Go-To 'VaultItem'; [void](Test-Page 'Vault')
    [void](Wait-For { Find-Id 'MoveStore' } 'the storage')
    Save-Look 'vault'
    $moved = New-Folder 'moved'
    Press 'MoveStore'
    Fill 'StoreFolder' $moved
    Go-To 'ItemsItem'
    Answer 'Cancel'
    # The form is out of UI Automation's sight for a moment while the question goes.
    Check ((Get-Value (Wait-For { Find-Id 'StoreFolder' } 'the form' 5)) -eq $moved) 'leaving a form that is filled in asks first'
    Press 'MoveNow'
    [void](Wait-Text 'The vault is stored at *moved now *')
    Check (Test-Path (Join-Path $moved 'chain')) 'the vault moves to another folder'
    $sealed = Join-Path $temp 'sealed.rootvault'; $plain = Join-Path $temp 'plain.json'
    Press 'Export'
    Answer-FileDialog $sealed
    Answer-Secrets 'Export' $better, 'walnut ferry copper dusk orbit', 'walnut ferry copper dusk orbit'
    # A strong passphrase needs no second click; this one is rated by the core.
    [void](Wait-Text '*exported to*')
    Check (-not [IO.File]::ReadAllText($sealed).Contains('correct horse')) 'an encrypted export'
    Choose 'Rootvault JSON, NOT encrypted'
    Check ([bool](Wait-For { Find-Name 'This file is NOT encrypted' } 'the warning')) 'an unencrypted one warns first'
    (Find-Id 'Export').GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView()
    Save-Look 'export-plain'
    Press 'Export'
    Answer-FileDialog $plain
    [void](Wait-For { Find-Id 'Secret1' } 'the question for the master password')
    Save-Look 'export-question'
    Answer-Secrets 'Export unencrypted' $better
    [void](Wait-Text '*Delete it when you no longer need it.*')
    Check ([IO.File]::ReadAllText($plain).Contains('correct horse')) 'and is written after the master password'
    Check (@(Get-ChildItem ([IO.Path]::GetTempPath()) -File | Where-Object { $_.LastWriteTime -gt $process.StartTime -and $_.Length -lt 5MB -and $_.Extension -in '.json', '.csv', '.rootvault', '.tmp' } | Where-Object { try { [IO.File]::ReadAllText($_.FullName).Contains('correct horse battery') } catch { $false } }).Count -eq 0) 'nothing of it is in the folder for temporary files'
    [void](Wait-For { Find-Id 'CreateLink' } 'the other vault')
    Press 'CreateLink'
    Answer-Secrets 'Link' $password
    [void](Wait-Text '*is linked.')
    Check ([bool](Wait-For { Find-Id 'RemoveLink' } 'the link')) 'another vault of this computer is linked'

    Write-Host 'several vaults'
    Go-To 'VaultsItem'
    [void](Wait-For { @(Get-Rows 'List').Count -eq 2 } 'both vaults')
    Save-Look 'vaults'
    Press 'AddButton'; [void](Test-Page 'Add a vault')
    Fill 'StoreFolder' (New-Folder 'third store'); Fill 'VaultName' 'Third'; Fill 'Master' $password; Fill 'MasterRepeat' $password
    Press 'Go'
    [void](Wait-For { @(Get-Rows 'Items').Count -eq 0 -and (Find-Id 'SyncButton') } 'the new vault' 60)
    Go-To 'VaultItem'
    Press 'Import'
    Answer-FileDialog $sealed
    Answer-Secrets 'Import' 'wrong' '?*'
    Answer-Secrets 'Import' 'walnut ferry copper dusk orbit'
    [void](Wait-Text 'Read * item(s) from *')
    Go-To 'ItemsItem'
    Check ([bool](Wait-For { @(Get-Rows 'Items').Count -gt 5 } 'the imported items')) 'an encrypted export is imported into a new vault'
    Go-To 'VaultItem'
    Press 'RemoveVault'
    [void](Wait-For { Find-Id 'Question' } 'the question')
    Save-Look 'remove-vault'
    Answer 'Remove'
    [void](Wait-Text 'The vault was removed from this computer.')
    Check (@(Get-Rows 'List').Count -eq 2 -and (Test-Path (Join-Path $temp 'third store\chain')) -and -not (Find-Id 'ItemsItem')) 'a removed vault is gone here, and its files stay'
    Check (Close-App) 'the app closes'

    Write-Host 'Travel Mode'
    Use-Home 'new'
    Start-App
    Open-Unlocked $password 'Home'
    Go-To 'VaultItem'
    Press 'Travel'
    [void](Wait-For { Find-Id 'Question' } 'the list for the trip')
    Check ([bool]((Get-Texts) -like '*Windows may remember the folders*') -and [bool]((Get-Texts) -like "*all optional*$new*")) 'the ideas for the trip name what Windows remembers and the folder on this computer'
    Save-Look 'travel'
    Answer 'Continue'
    Answer-Secrets 'Take it off this computer' $password, 'a secret for the trip, long', 'a secret for the trip, long'
    [void](Wait-For { @(Get-Rows 'List').Count -eq 0 -and (Find-Id 'AddButton') } 'the empty list' 60)
    Save-Look 'travel-gone'
    $traces = @(Get-ChildItem -Recurse -File $env:ROOTVAULT_HOME | Where-Object { $t = [IO.File]::ReadAllText($_.FullName); $t.Contains('Home') -or $t.Contains('new store') })
    Check ($traces.Count -eq 0) "no file of Rootvault names the vault or its folder ($(@($traces | ForEach-Object { $_.Name }) -join ', '))"
    Lock-App
    Enter-Password $password
    [void](Wait-Text 'Wrong unlock secret.')
    Enter-Password 'a secret for the trip, long'
    [void](Wait-For { Find-Id 'AddButton' } 'the list')
    Check (@(Get-Rows 'List').Count -eq 0 -and -not (Find-Id 'ItemsItem') -and -not ((Get-Texts) -match 'Home|Travel')) 'the new secret opens Rootvault, and nothing in it tells of a trip'
    Press 'AddButton'
    [void](Test-Page 'Add a vault')
    Choose 'Return from Travel Mode'
    Fill 'StoreFolder' $new; Fill 'Master' 'wrong'
    Press 'Go'
    [void](Wait-Text 'Not found: this device holds no Travel Mode sign-in*' 60)
    Save-Look 'travel-return'
    Check ([bool]((Get-Texts) -like 'The folder of the vault, or a copy of it.')) 'the form asks for the folder of the vault'
    Check (-not (Find-Id 'SyncButton')) 'another password brings nothing back'
    Fill 'Master' $password
    Press 'Go'
    [void](Wait-For { Find-Id 'SyncButton' } 'the vault' 60)
    Check $true 'its master password brings the vault back'
    Check (Close-App) 'the app closes'
    Use-Home 'home'

    Write-Host 'WebDAV'
    $start = New-Object Diagnostics.ProcessStartInfo $bridgeCheck, "serve `"$(Join-Path $temp 'cloud')`""
    $start.UseShellExecute = $false; $start.RedirectStandardInput = $true; $start.RedirectStandardOutput = $true; $start.CreateNoWindow = $true
    $server = [Diagnostics.Process]::Start($start)
    $address = $server.StandardOutput.ReadLine()
    Start-App
    Enter-Password $better
    [void](Wait-For { (Find-Id 'SyncButton') -or (Find-Id 'AddButton') } 'the vault')
    Go-To 'VaultsItem'
    Press 'AddButton'; [void](Test-Page 'Add a vault')
    Select-Choice 'StoreKind' 'Nextcloud'
    Press 'OtherLogin'
    Fill 'NextcloudServer' $address; Fill 'NextcloudUser' 'alice'; Fill 'NextcloudSecret' 'wrong'
    Fill 'VaultName' 'Cloud'; Fill 'DeviceName' 'Test PC'; Fill 'Master' $password; Fill 'MasterRepeat' $password
    Press 'Go'
    [void](Wait-For { (Get-Texts) -match 'login|password' -and (Find-Id 'Message') -and (Find-Id 'Go').Current.IsEnabled } 'the refusal')
    Check (@(Get-ChildItem (Join-Path $temp 'cloud')).Count -eq 0) 'a wrong app password creates nothing'
    Save-Look 'storage-refused'
    Fill 'NextcloudSecret' 'apppw'
    Press 'Go'
    [void](Wait-For { Find-Id 'SyncButton' } 'the vault in the cloud' 60)
    Wait-Synced 'the sync with the server'
    Check (Test-Path (Join-Path $temp 'cloud\Rootvault\chain')) 'a vault on a WebDAV server (of this test)'
    Go-To 'VaultItem'
    Press 'ChangeStoreSecret'
    Answer-Secrets 'Check and keep it' 'wrong' '?*'
    Answer-Secrets 'Check and keep it' 'apppw'
    [void](Wait-Text 'The login works and is saved.')
    Check $true 'a new password for the storage is checked before it is kept'
    Check (Close-App) 'the app closes'

    Write-Host 'a fork'
    $forked = Join-Path $temp 'forked'
    New-Item -ItemType Directory $forked | Out-Null
    Invoke-Check 'demo', $forked, $password | Out-Null
    Invoke-Check 'fork', $forked, $password | Out-Null
    $env:ROOTVAULT_HOME = Join-Path $forked 'home'
    Start-App
    Open-Unlocked $password 'Personal'
    [void](Wait-Text '*read-only until this is settled under Security.')
    Check (-not (Find-Id 'NewButton').Current.IsEnabled -and -not ((Get-Texts) -match 'rootvault-tui')) 'a fork makes the vault read-only and names where to settle it'
    Save-Look 'fork-warning'
    Press 'ShowAlerts'
    [void](Test-Page 'Security')
    [void](Wait-For { Find-Id 'ResolveFork' } 'the versions')
    Check (-not (Find-Id 'ResolveFork').Current.IsEnabled) 'nothing is chosen beforehand'
    Choose 'Merge both versions'
    Save-Look 'fork'
    Press 'ResolveFork'
    Answer-Secrets 'Settle' $password
    [void](Wait-Text 'The fork is settled.')
    [void](Wait-Text 'No security alerts.*')
    Go-To 'DevicesItem'
    Check ([bool](Wait-For { (Find-Name 'Remove Tablet') -and (Find-Name 'Remove Phone') } 'both devices')) 'merged, both new devices are in'
    Go-To 'ItemsItem'
    Check ((Wait-For { Find-Id 'NewButton' } 'the list').Current.IsEnabled) 'and the vault can be changed again'
    Check (Close-App) 'the app closes'
} catch {
    $ending = $true
    if ($_.Exception.Message -eq $leave) { $stopped = $true }
    $failures++
    Write-Host "  FAIL $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    Write-Host "       $($_.ScriptStackTrace -replace "`r?`n", ' | ')"
    if ($process -and $process.HasExited) { Write-Host ("       the app has ended with code 0x{0:x}" -f $process.ExitCode) }
    if ($process -and -not $process.HasExited) {
        try { Write-Host "       on screen: $((Get-Texts | Where-Object { $_ } | Select-Object -Unique -First 60) -join ' / ')" } catch { }
        try { Save-Shot 'failure' } catch { }
    }
} finally {
    $ending = $true
    $env:ROOTVAULT_HOME = $oldHome
    Remove-StandIns
    if ($null -ne $light) { Set-ItemProperty $theme AppsUseLightTheme $before; Send-ThemeChange }
    if ($process -and -not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
    if ($server -and -not $server.HasExited) { $server.StandardInput.Close(); if (-not $server.WaitForExit(5000)) { $server.Kill() } }
    if ($drive) { & subst.exe $drive /d; $temp = $real }
    Remove-Item -Recurse -Force $temp -ErrorAction SilentlyContinue
}
if ($stopped) { Write-Host $leave; exit 3 }
if ($failures) { Write-Host "$failures check(s) failed"; exit 1 }
Write-Host 'all checks passed'
