<#
.SYNOPSIS
    Drive the built app through Windows UI Automation, with a made-up vault in a temporary folder.
.DESCRIPTION
    Build first: windows/build.ps1 -Checks. Needs a desktop that is not locked; leave mouse and
    keyboard alone while it runs. The clipboard part is skipped when something is in the
    clipboard: the test neither reads nor replaces it.
#>
[CmdletBinding()]
param(
    # Default: the one build.ps1 made.
    [string]$App,
    # Save pictures of the app's own window here.
    [string]$Shots,
    # Also switch this user's apps to dark for a moment, to see the app follow. Put back at the end.
    [switch]$Dark
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
if (-not $App) { $App = Join-Path $PSScriptRoot 'out\app\rootvault-windows.exe' }
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
Add-Type -Namespace Test -Name Win -MemberDefinition @'
[DllImport("user32.dll")] public static extern int CountClipboardFormats();
[DllImport("user32.dll")] public static extern bool IsClipboardFormatAvailable(uint format);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern uint RegisterClipboardFormatW(string name);
[DllImport("user32.dll")] public static extern bool OpenClipboard(IntPtr owner);
[DllImport("user32.dll")] public static extern bool CloseClipboard();
[DllImport("user32.dll")] public static extern IntPtr GetClipboardData(uint format);
[DllImport("kernel32.dll")] public static extern IntPtr GlobalLock(IntPtr memory);
[DllImport("kernel32.dll")] public static extern bool GlobalUnlock(IntPtr memory);
[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr window, int how);
[DllImport("user32.dll")] public static extern bool IsIconic(IntPtr window);
[DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr window, uint message, IntPtr what, IntPtr data);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageTimeoutW(IntPtr window, uint message, IntPtr what, string data, uint flags, uint ms, out IntPtr result);
[DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr window, out Rect rect);
[DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr window, IntPtr dc, uint flags);
[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
[DllImport("user32.dll")] public static extern void mouse_event(uint flags, int x, int y, uint data, IntPtr extra);
[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint state);
public struct Rect { public int Left, Top, Right, Bottom; }
public static uint ReadNumber(uint format) {
    IntPtr h = GetClipboardData(format); if (h == IntPtr.Zero) return 99;
    uint v = (uint)System.Runtime.InteropServices.Marshal.ReadInt32(GlobalLock(h)); GlobalUnlock(h); return v;
}
public static string ReadText() {
    IntPtr h = GetClipboardData(13); if (h == IntPtr.Zero) return null;
    string s = System.Runtime.InteropServices.Marshal.PtrToStringUni(GlobalLock(h)); GlobalUnlock(h); return s;
}
'@
[void][Test.Win]::SetProcessDPIAware()

$failures = 0
function Check([bool]$Ok, [string]$What) {
    if ($Ok) { Write-Host "  ok   $What" } else { Write-Host "  FAIL $What"; $script:failures++ }
}
function Wait-For([scriptblock]$Condition, [string]$What, [int]$Seconds = 30) {
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        $r = & $Condition
        if ($r) { return $r }
        Start-Sleep -Milliseconds 50
    }
    throw "timed out waiting for $What"
}

$automation = [System.Windows.Automation.AutomationElement]
$scope = [System.Windows.Automation.TreeScope]::Descendants
function Find-Id([string]$Id) { $script:root.FindFirst($scope, (New-Object System.Windows.Automation.PropertyCondition($automation::AutomationIdProperty, $Id))) }
function Find-Name([string]$Name) { $script:root.FindFirst($scope, (New-Object System.Windows.Automation.PropertyCondition($automation::NameProperty, $Name))) }
function Get-Rows([string]$List) {
    $l = Find-Id $List
    if (-not $l) { return @() }
    @($l.FindAll($scope, (New-Object System.Windows.Automation.PropertyCondition($automation::ControlTypeProperty, [System.Windows.Automation.ControlType]::ListItem))))
}
function Get-Texts { @($script:root.FindAll($scope, [System.Windows.Automation.Condition]::TrueCondition) | ForEach-Object { $_.Current.Name }) }
function Invoke-Element($Element) { $Element.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke() }
function Select-Element($Element) { $Element.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select() }
function Set-Text($Element, [string]$Text) { $Element.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($Text) }
# The box shows a caret but keeps no text the test could read, as it should.
function Enter-Password([string]$Text) {
    Set-Text (Wait-For { $b = Find-Id 'Password'; if ($b -and $b.Current.IsEnabled) { $b } } 'the password box') $Text
    Invoke-Element (Wait-For { $b = Find-Id 'UnlockButton'; if ($b -and $b.Current.IsEnabled) { $b } } 'the unlock button')
}
function Open-Vault {
    Enter-Password $password
    $row = Wait-For { Get-Rows 'List' | Where-Object { $_.Current.Name -like 'Personal*' } } 'the list of vaults'
    Invoke-Element $row
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 0 } 'the items')
}
function Search-Items([string]$Text) {
    $edit = New-Object System.Windows.Automation.PropertyCondition($automation::ControlTypeProperty, [System.Windows.Automation.ControlType]::Edit)
    $box = Wait-For { $s = Find-Id 'Search'; if ($s) { $s.FindFirst($scope, $edit) } } 'the search box'
    Set-Text $box $Text
}
# Real key presses, but never into another program.
function Send-Keys([string]$Keys) {
    if ([Test.Win]::GetForegroundWindow() -ne $window) { throw "the app is not in front" }
    [System.Windows.Forms.SendKeys]::SendWait($Keys)
}
function Test-Locked { [bool]((Find-Id 'UnlockButton') -and -not (Find-Id 'Items')) }
function Save-Shot([string]$Name) {
    if (-not $Shots) { return }
    Start-Sleep -Milliseconds 700
    $r = New-Object Test.Win+Rect
    [void][Test.Win]::GetWindowRect($window, [ref]$r)
    $bitmap = New-Object System.Drawing.Bitmap(($r.Right - $r.Left), ($r.Bottom - $r.Top))
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $dc = $graphics.GetHdc()
    [void][Test.Win]::PrintWindow($window, $dc, 2)
    $graphics.ReleaseHdc($dc)
    $bitmap.Save((Join-Path $Shots "$Name.png"))
    $graphics.Dispose(); $bitmap.Dispose()
}
function Send-ThemeChange { $x = [IntPtr]::Zero; [void][Test.Win]::SendMessageTimeoutW([IntPtr]0xffff, 0x1A, [IntPtr]::Zero, 'ImmersiveColorSet', 2, 1000, [ref]$x) }

$temp = Join-Path ([IO.Path]::GetTempPath()) ('rootvault-ui-test-' + [Guid]::NewGuid().ToString('N'))
$password = 'test ' + [char]0xE4 + [char]0xDF + ' master'
$theme = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
$light = $null
$process = $null
$oldHome = $env:ROOTVAULT_HOME
if ($Shots) {
    New-Item -ItemType Directory -Force $Shots | Out-Null
    # The app draws nothing while the display is off. Move the mouse by a dot and back to wake it,
    # and keep it on until this process ends (ES_CONTINUOUS, ES_DISPLAY_REQUIRED).
    [Test.Win]::mouse_event(1, 1, 0, 0, [IntPtr]::Zero); [Test.Win]::mouse_event(1, -1, 0, 0, [IntPtr]::Zero)
    [void][Test.Win]::SetThreadExecutionState([uint32]2147483650)
    Start-Sleep -Seconds 3
}
try {
    New-Item -ItemType Directory $temp | Out-Null
    & (Join-Path $PSScriptRoot 'out\bridge-check\bridge-check.exe') demo $temp $password | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'could not make the test vault' }
    $testHome = Join-Path $temp 'home'
    [IO.File]::WriteAllText((Join-Path $testHome 'gui.json'), '{"clipboard_seconds": 3}')
    $env:ROOTVAULT_HOME = $testHome

    Write-Host 'start'
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $process = Start-Process $App -PassThru
    [void]$process.Handle # keeps the exit code readable
    $window = Wait-For { $process.Refresh(); if ($process.HasExited) { throw "the app ended with code $($process.ExitCode)" }; $h = $process.MainWindowHandle; if ($h -ne 0) { $h } } 'the window'
    $script:root = $automation::FromHandle($window)
    [void](Wait-For { Find-Id 'Password' } 'the unlock screen')
    Write-Host ("       the unlock screen is there after {0:0} ms" -f $clock.Elapsed.TotalMilliseconds)
    Check ((Wait-For { $n = (Find-Id 'Password').Current.Name; if ($n -eq 'Master password') { $n } } 'the label') -ne $null) 'the password box is called "Master password"'
    Check (-not (Find-Id 'UnlockButton').Current.IsEnabled) 'Unlock is off while the box is empty'
    $box = (Find-Id 'Password').Current.BoundingRectangle; $frame = $script:root.Current.BoundingRectangle
    Check ([Math]::Abs(($box.Left + $box.Right) - ($frame.Left + $frame.Right)) -le 4) 'the form is in the middle of the window'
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
    Check $true 'the right password opens the vault'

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
    if ([Test.Win]::CountClipboardFormats() -ne 0) {
        Write-Host '  SKIP there is something in the clipboard; it stays untouched'
    } else {
        Invoke-Element (Find-Name 'Copy Password')
        [void](Wait-For { [Test.Win]::CountClipboardFormats() -gt 0 } 'the copy')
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
        [void](Wait-For { [Test.Win]::CountClipboardFormats() -gt 0 } 'the second copy')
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
    [void](Wait-For { @(Get-Rows 'List' | Where-Object { $_.Current.HasKeyboardFocus }).Count -eq 1 } 'the focus in the list of vaults')
    for ($i = 0; $i -lt 5 -and -not (Get-Rows 'List' | Where-Object { $_.Current.HasKeyboardFocus -and $_.Current.Name -like 'Personal*' }); $i++) { Send-Keys '{DOWN}'; Start-Sleep -Milliseconds 200 }
    Send-Keys '~'
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 0 } 'the items')
    Check $true 'password, Enter and arrow keys open a vault; the focus is always in the right place'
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

    Write-Host 'lock'
    $copied = [Test.Win]::CountClipboardFormats() -gt 0 -and [Test.Win]::IsClipboardFormatAvailable([Test.Win]::RegisterClipboardFormatW('CanUploadToCloudClipboard'))
    Invoke-Element (Find-Id 'LockButton')
    Check ([bool](Wait-For { Test-Locked } 'the lock' 5)) 'Lock shows the unlock screen'
    Check (-not ((Get-Texts) -match 'horse|alice|Example')) 'and nothing of the vault is left in the window'
    if ($copied) { Check ([Test.Win]::CountClipboardFormats() -eq 0) 'and the copied password is gone from the clipboard' }
    Open-Vault
    # What Windows sends when the user locks the computer (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK).
    [void][Test.Win]::PostMessageW($window, 0x2B1, [IntPtr]7, [IntPtr]::Zero)
    Check ([bool](Wait-For { Test-Locked } 'the lock' 5)) 'the message of the Windows lock locks it'
    Enter-Password $password
    [void][Test.Win]::PostMessageW($window, 0x2B1, [IntPtr]7, [IntPtr]::Zero)
    Start-Sleep -Seconds 6
    Check (Test-Locked) 'a lock during the key derivation wins'
    [IO.File]::WriteAllText((Join-Path $testHome 'gui.json'), '{"lock_on_screen_lock": false}')
    Open-Vault
    [void][Test.Win]::PostMessageW($window, 0x2B1, [IntPtr]7, [IntPtr]::Zero)
    Start-Sleep -Seconds 1
    Check (-not (Test-Locked)) 'with lock_on_screen_lock off it stays open'

    if ($Dark) {
        Write-Host 'dark'
        $light = (Get-ItemProperty $theme).AppsUseLightTheme
        Set-ItemProperty $theme AppsUseLightTheme 0
        Send-ThemeChange
        Search-Items ('m' + [char]0xFC + 'ller')
        Select-Element (Wait-For { $r = @(Get-Rows 'Items'); if ($r.Count -eq 1) { $r[0] } } 'one search result')
        [void](Wait-For { Find-Name 'Show Password' } 'the item')
        Search-Items ''
        [void](Wait-For { @(Get-Rows 'Items').Count -gt 5 } 'all items')
        Save-Shot 'item-dark'
        Invoke-Element (Find-Id 'LockButton')
        [void](Wait-For { Test-Locked } 'the lock' 5)
        Save-Shot 'unlock-dark'
    }

    Write-Host 'quit'
    $script:root.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close()
    Check ($process.WaitForExit(10000) -and $process.ExitCode -eq 0) 'closing the window ends the app'
} catch {
    $failures++
    Write-Host "  FAIL $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    if ($process -and -not $process.HasExited) { try { Save-Shot 'failure' } catch { } }
} finally {
    $env:ROOTVAULT_HOME = $oldHome
    if ($null -ne $light) { Set-ItemProperty $theme AppsUseLightTheme $light; Send-ThemeChange }
    if ($process -and -not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
    Remove-Item -Recurse -Force $temp -ErrorAction SilentlyContinue
}
if ($failures) { Write-Host "$failures check(s) failed"; exit 1 }
Write-Host 'all checks passed'
