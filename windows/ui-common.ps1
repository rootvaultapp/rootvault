# What the UI tests share. They set $App, $Shots, $ClipboardText and $bridgeCheck.
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
Add-Type -Namespace Test -Name Win -ReferencedAssemblies System.Drawing -MemberDefinition @'
[DllImport("user32.dll")] public static extern int CountClipboardFormats();
[DllImport("user32.dll")] public static extern bool IsClipboardFormatAvailable(uint format);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern uint RegisterClipboardFormatW(string name);
[DllImport("user32.dll")] public static extern bool OpenClipboard(IntPtr owner);
[DllImport("user32.dll")] public static extern bool CloseClipboard();
[DllImport("user32.dll")] public static extern IntPtr GetClipboardData(uint format);
[DllImport("kernel32.dll")] public static extern IntPtr GlobalLock(IntPtr memory);
[DllImport("kernel32.dll")] public static extern bool GlobalUnlock(IntPtr memory);
[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
[DllImport("user32.dll")] public static extern IntPtr GetClipboardOwner();
[DllImport("user32.dll")] static extern bool EmptyClipboard();
public static void ClearClipboard() { if (OpenClipboard(IntPtr.Zero)) { EmptyClipboard(); CloseClipboard(); } }
[DllImport("user32.dll")] public static extern IntPtr WindowFromPoint(System.Drawing.Point point);
[DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr window, uint which);
[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr window, int how);
[DllImport("user32.dll")] public static extern bool IsIconic(IntPtr window);
[DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr window, uint message, IntPtr what, IntPtr data);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageTimeoutW(IntPtr window, uint message, IntPtr what, string data, uint flags, uint ms, out IntPtr result);
[DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr window, out Rect rect);
[DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int width, int height, uint flags);
[DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr window);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool SystemParametersInfoW(uint action, uint size, ref HighContrast data, uint flags);
[DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr window, IntPtr dc, uint flags);
[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
[DllImport("user32.dll")] public static extern void mouse_event(uint flags, int x, int y, uint data, IntPtr extra);
[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint state);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr window, System.Text.StringBuilder name, int size);
[DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr window);
delegate bool Each(IntPtr window, IntPtr data);
[DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, Each each, IntPtr data);
// The box for the name in Windows' own dialogs for files; UI Automation does not show it in all of them.
public static IntPtr FileNameBox(IntPtr dialog) {
    IntPtr found = IntPtr.Zero;
    EnumChildWindows(dialog, delegate(IntPtr w, IntPtr d) {
        System.Text.StringBuilder name = new System.Text.StringBuilder(32); GetClassNameW(w, name, 32);
        int id = GetDlgCtrlID(w);
        if (name.ToString() == "Edit" && (id == 1001 || id == 1148 || id == 1152)) found = w;
        return found == IntPtr.Zero;
    }, IntPtr.Zero);
    return found;
}
[DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW")] static extern IntPtr ReadInto(IntPtr window, uint message, IntPtr size, System.Text.StringBuilder text);
public static string TextOf(IntPtr box) { System.Text.StringBuilder text = new System.Text.StringBuilder(1024); ReadInto(box, 0xD, (IntPtr)1024, text); return text.ToString(); }
[StructLayout(LayoutKind.Sequential)] struct LastInput { public uint Size; public uint Time; }
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern uint RegisterWindowMessageW(string name);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string type, string title);
// The hidden window that owns the app's icon in the taskbar.
public static IntPtr TrayWindow(uint process) {
    for (IntPtr w = FindWindowExW(IntPtr.Zero, IntPtr.Zero, "Static", "Rootvault"); w != IntPtr.Zero; w = FindWindowExW(IntPtr.Zero, w, "Static", "Rootvault")) {
        uint owner; GetWindowThreadProcessId(w, out owner); if (owner == process) return w;
    }
    return IntPtr.Zero;
}
public static bool HasMenu(uint process) {
    for (IntPtr w = FindWindowExW(IntPtr.Zero, IntPtr.Zero, "#32768", null); w != IntPtr.Zero; w = FindWindowExW(IntPtr.Zero, w, "#32768", null)) {
        uint owner; GetWindowThreadProcessId(w, out owner); if (owner == process && IsWindowVisible(w)) return true;
    }
    return false;
}
[StructLayout(LayoutKind.Sequential)] struct IconId { public int Size; public IntPtr Window; public uint Id; public Guid Item; }
// Menus that may reach over the edge of the window are windows of their own.
public static System.Collections.Generic.List<IntPtr> Popups(IntPtr window) {
    uint app; GetWindowThreadProcessId(window, out app);
    var found = new System.Collections.Generic.List<IntPtr>();
    for (IntPtr w = FindWindowExW(IntPtr.Zero, IntPtr.Zero, null, null); w != IntPtr.Zero; w = FindWindowExW(IntPtr.Zero, w, null, null)) {
        uint process; GetWindowThreadProcessId(w, out process);
        var name = new System.Text.StringBuilder(100); GetClassNameW(w, name, 100);
        if (process == app && IsWindowVisible(w) && name.ToString().Contains("PopupWindowSiteBridge")) found.Insert(0, w);
    }
    return found;
}
[DllImport("shell32.dll")] static extern int Shell_NotifyIconGetRect(ref IconId id, out Rect where);
public static bool HasTrayIcon(uint process) {
    IconId id = new IconId(); id.Window = TrayWindow(process); id.Id = 1;
    if (id.Window == IntPtr.Zero) return false;
    id.Size = System.Runtime.InteropServices.Marshal.SizeOf(id);
    // S_FALSE: Windows has it behind the arrow, as it does with an icon it knows from before.
    Rect r; return Shell_NotifyIconGetRect(ref id, out r) >= 0;
}
[DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LastInput info);
public static uint InputTime() { LastInput i = new LastInput(); i.Size = 8; GetLastInputInfo(ref i); return i.Time; }
public struct Rect { public int Left, Top, Right, Bottom; }
[StructLayout(LayoutKind.Sequential)] struct HighContrast { public int Size; public uint Flags; public IntPtr Scheme; }
public static bool Contrast(bool? on) {
    HighContrast c = new HighContrast(); c.Size = System.Runtime.InteropServices.Marshal.SizeOf(c);
    SystemParametersInfoW(0x42, (uint)c.Size, ref c, 0);
    if (on == null) return (c.Flags & 1) != 0;
    c.Flags = on.Value ? c.Flags | 1 : c.Flags & ~1u;
    return SystemParametersInfoW(0x43, (uint)c.Size, ref c, 2);
}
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

# Somebody who comes back to the computer goes first: the test ends and closes its windows. Input
# is noticed by its time alone, never what it was. The test's own is left out; Windows may count a
# single event for something else the test does, a person makes many.
$ownInput = [Test.Win]::InputTime()
$otherInput = @()
$ending = $false # Cleaning up is not interrupted.
$leave = 'Somebody uses the computer; the test stops.'
function Set-OwnInput { Microsoft.PowerShell.Utility\Start-Sleep -Milliseconds 40; $script:ownInput = [Test.Win]::InputTime() }
function Assert-Alone {
    $now = [Test.Win]::InputTime()
    if ($script:ending -or $now -eq $script:ownInput) { return }
    $script:ownInput = $now
    $script:otherInput = @($script:otherInput | Where-Object { [Math]::Abs([long]$now - $_) -lt 3000 }) + $now
    if ($script:otherInput.Count -ge 4) { throw $leave }
}
# In place of the command of the same name: looks for a person meanwhile.
function Start-Sleep([double]$Seconds, [int]$Milliseconds) {
    $rest = [Diagnostics.Stopwatch]::StartNew()
    $all = $Seconds * 1000 + $Milliseconds
    do {
        Assert-Alone
        Microsoft.PowerShell.Utility\Start-Sleep -Milliseconds ([int][Math]::Max(0, [Math]::Min(100, $all - $rest.Elapsed.TotalMilliseconds)))
    } while ($rest.Elapsed.TotalMilliseconds -lt $all)
}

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
# While a page is being replaced, UI Automation sometimes fails; then look again.
function Get-Texts {
    for ($try = 1; ; $try++) {
        try { return @($script:root.FindAll($scope, [System.Windows.Automation.Condition]::TrueCondition) | ForEach-Object { $_.Current.Name }) } catch { if ($try -ge 5) { throw }; Start-Sleep -Milliseconds 200 }
    }
}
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
    # The vault used last opens by itself.
    [void](Wait-For { @(Get-Rows 'Items').Count -gt 0 } 'the items')
}
# Is there a TPM? Its offers and choices are only there then.
function Test-Tpm { [bool](Get-PnpDevice -Class SecurityDevices -Status OK -ErrorAction Ignore | Where-Object InstanceId -like 'ACPI\*') }
function Close-Offer {
    $bar = Wait-For { Find-Id 'OfferBar' } 'the offer' 10
    Invoke-Element ($bar.FindFirst($scope, (New-Object System.Windows.Automation.PropertyCondition($automation::AutomationIdProperty, 'CloseButton'))))
    [void](Wait-For { -not (Find-Id 'OfferButton') } 'the end of the offer' 5)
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
    Set-OwnInput
}
# A text box by its name, for the fields of a form.
function Find-Box([string]$Name) {
    $script:root.FindFirst($scope, (New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition($automation::ControlTypeProperty, [System.Windows.Automation.ControlType]::Edit)),
        (New-Object System.Windows.Automation.PropertyCondition($automation::NameProperty, $Name)))))
}
function Get-Value($Element) { $Element.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value }
function Get-Name([string]$Id) { $e = Find-Id $Id; if ($e) { $e.Current.Name } else { '' } }
function Test-On($Element) { $Element.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Current.ToggleState -eq 'On' }
# Its label has the same name.
function Find-Switch([string]$Name, [bool]$On) {
    $script:root.FindFirst($scope, (New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.TogglePattern]::ToggleStateProperty, $(if ($On) { [System.Windows.Automation.ToggleState]::On } else { [System.Windows.Automation.ToggleState]::Off }))),
        (New-Object System.Windows.Automation.PropertyCondition($automation::NameProperty, $Name)))))
}
function Switch-Element($Element) { $Element.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle() }
function Press([string]$Id) { Invoke-Element (Wait-For { $b = Find-Id $Id; if ($b -and $b.Current.IsEnabled) { $b } } "the button $Id") }
function Press-Name([string]$Name) { Invoke-Element (Wait-For { $b = Find-Name $Name; if ($b -and $b.Current.IsEnabled) { $b } } "the button $Name") }
function Select-Choice([string]$Id, [string]$Name) {
    $list = Wait-For { Find-Id $Id } $Id
    $expand = $list.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
    $expand.Expand()
    $item = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition($automation::ControlTypeProperty, [System.Windows.Automation.ControlType]::ListItem)),
        (New-Object System.Windows.Automation.PropertyCondition($automation::NameProperty, $Name)))
    Select-Element (Wait-For { $script:root.FindFirst($scope, $item) } "the choice $Name")
    if ($expand.Current.ExpandCollapseState -ne 'Collapsed') { $expand.Collapse() }
}
# Presses a button of the question on screen and waits until it is gone.
function Answer([string]$Button, [int]$Seconds = 5) {
    $question = Wait-For { Find-Id 'Question' } 'the question' 5
    $name = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition($automation::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition($automation::NameProperty, $Button)))
    Invoke-Element (Wait-For { $question.FindFirst($scope, $name) } "the answer $Button" 5)
    [void](Wait-For { -not (Find-Id 'Question') } 'the end of the question' $Seconds)
}
function Open-Item([string]$Title) {
    Search-Items $Title
    Select-Element (Wait-For { $r = @(Get-Rows 'Items'); if ($r.Count -eq 1 -and $r[0].Current.Name -like "$Title*") { $r[0] } } "$Title in the list")
    [void](Wait-For { (Get-Name 'ItemTitle') -eq $Title } $Title)
}
function Set-Filter([string[]]$Boxes) {
    Press 'FilterButton'
    foreach ($box in $Boxes) { Switch-Element (Wait-For { Find-Name $box } "the filter $box" 5); Start-Sleep -Milliseconds 300 }
}
function Close-Filter { Send-Keys '{ESC}'; [void](Wait-For { -not (Find-Id 'ShowTrash') } 'the end of the filters' 5) }
function Wait-Synced([string]$What) { [void](Wait-For { (Get-Name 'SyncText') -like 'Synced*' } $What 20) }
# The second device changes a field and syncs.
function Set-Elsewhere([string]$Title, [string]$Field, [string]$Value) {
    & $bridgeCheck change $temp $password $Title $Field $Value | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'the second device could not change the item' }
}
# May the test replace what is in the clipboard? Yes when it is empty, holds the app's own copy or
# exactly the text the user named. What else is in there is compared and never shown.
function Test-MayCopy {
    if ([Test.Win]::CountClipboardFormats() -eq 0 -or [Test.Win]::GetClipboardOwner() -eq $window) { return $true }
    if (-not $ClipboardText) { return $false }
    [void](Wait-For { [Test.Win]::OpenClipboard([IntPtr]::Zero) } 'the clipboard')
    try { return [Test.Win]::ReadText() -ceq $ClipboardText } finally { [void][Test.Win]::CloseClipboard() }
}
# Something another program copies; kept out of the clipboard history like the app's copies.
function Copy-Other([string]$Text) {
    $data = New-Object System.Windows.Forms.DataObject
    $data.SetData('ExcludeClipboardContentFromMonitorProcessing', (New-Object IO.MemoryStream(, [byte[]](0, 0, 0, 0))))
    $data.SetData('CanIncludeInClipboardHistory', (New-Object IO.MemoryStream(, [byte[]](0, 0, 0, 0))))
    $data.SetData([System.Windows.Forms.DataFormats]::UnicodeText, $Text)
    [System.Windows.Forms.Clipboard]::SetDataObject($data, $true, 10, 50)
}
function Test-Other([string]$Text) {
    [void](Wait-For { [Test.Win]::OpenClipboard([IntPtr]::Zero) } 'the clipboard')
    try { [Test.Win]::ReadText() -ceq $Text } finally { [void][Test.Win]::CloseClipboard() }
}
# The mouse in the empty part of the pane, and only while the app is what lies there.
function Use-Mouse([scriptblock]$Do) {
    if ([Test.Win]::GetForegroundWindow() -ne $window) { throw 'the app is not in front' }
    $r = New-Object Test.Win+Rect
    [void][Test.Win]::GetWindowRect($window, [ref]$r)
    $before = [System.Windows.Forms.Cursor]::Position
    $spot = New-Object System.Drawing.Point(($r.Left + 24), ([int](($r.Top * 2 + $r.Bottom * 3) / 5)))
    [System.Windows.Forms.Cursor]::Position = $spot
    try {
        if ([Test.Win]::GetAncestor([Test.Win]::WindowFromPoint($spot), 2) -ne $window) { throw 'something else is over the app' }
        & $Do
        Set-OwnInput
        Start-Sleep -Milliseconds 200
    } finally { [System.Windows.Forms.Cursor]::Position = $before; Set-OwnInput }
}
# The mouse on a part of the window, and only while the app is what lies there.
function Use-MouseOn($Element, [scriptblock]$Do) {
    if ([Test.Win]::GetForegroundWindow() -ne $window) { throw 'the app is not in front' }
    $r = $Element.Current.BoundingRectangle
    $before = [System.Windows.Forms.Cursor]::Position
    $spot = New-Object System.Drawing.Point([int]($r.Left + $r.Width / 2), [int]($r.Top + $r.Height / 2))
    try {
        [System.Windows.Forms.Cursor]::Position = $spot
        if ([Test.Win]::GetAncestor([Test.Win]::WindowFromPoint($spot), 2) -ne $window) { throw 'something else is over the app' }
        # A pointer that is only put there does not count as moving, and the app does not always
        # notice a single small step.
        foreach ($step in 5, 5, 5, -5, -5, -5, 5, -5, 5, -5) { [Test.Win]::mouse_event(1, $step, 0, 0, [IntPtr]::Zero); Set-OwnInput }
        & $Do
    } finally { [System.Windows.Forms.Cursor]::Position = $before; [Test.Win]::mouse_event(1, 1, 0, 0, [IntPtr]::Zero); Set-OwnInput }
}
function Click-Right { [Test.Win]::mouse_event(8, 0, 0, 0, [IntPtr]::Zero); [Test.Win]::mouse_event(16, 0, 0, 0, [IntPtr]::Zero); Set-OwnInput; Start-Sleep -Milliseconds 300 }
function Show-Element([string]$Id) { (Wait-For { Find-Id $Id } $Id).GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView() }
function Test-Locked { [bool]((Find-Id 'UnlockButton') -and -not (Find-Id 'Items')) }
function Save-Shot([string]$Name) {
    if (-not $Shots) { return }
    Start-Sleep -Milliseconds 700
    Save-Window (Join-Path $Shots "$Name.png")
}
function Save-Window([string]$Path) {
    $r = New-Object Test.Win+Rect
    [void][Test.Win]::GetWindowRect($window, [ref]$r)
    $bitmap = New-Object System.Drawing.Bitmap(($r.Right - $r.Left), ($r.Bottom - $r.Top))
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $dc = $graphics.GetHdc()
    [void][Test.Win]::PrintWindow($window, $dc, 2)
    $graphics.ReleaseHdc($dc)
    foreach ($popup in [Test.Win]::Popups($window)) {
        $p = New-Object Test.Win+Rect
        [void][Test.Win]::GetWindowRect($popup, [ref]$p)
        if ($p.Right -le $p.Left -or $p.Bottom -le $p.Top) { continue }
        # A picture that is large enough for both.
        $larger = New-Object System.Drawing.Bitmap([Math]::Max($bitmap.Width, $p.Right - $r.Left), [Math]::Max($bitmap.Height, $p.Bottom - $r.Top))
        $graphics.Dispose()
        $graphics = [System.Drawing.Graphics]::FromImage($larger)
        $graphics.DrawImageUnscaled($bitmap, 0, 0)
        $bitmap.Dispose()
        $bitmap = $larger
        $menu = New-Object System.Drawing.Bitmap(($p.Right - $p.Left), ($p.Bottom - $p.Top))
        $menuGraphics = [System.Drawing.Graphics]::FromImage($menu)
        $dc = $menuGraphics.GetHdc()
        [void][Test.Win]::PrintWindow($popup, $dc, 2)
        $menuGraphics.ReleaseHdc($dc)
        $graphics.DrawImageUnscaled($menu, $p.Left - $r.Left, $p.Top - $r.Top)
        $menuGraphics.Dispose(); $menu.Dispose()
    }
    $bitmap.Save($Path)
    $graphics.Dispose(); $bitmap.Dispose()
}
# The color the app draws at a spot, as rrggbb. The spot is relative to an element.
function Get-Color($Element, [int]$Right, [double]$Down = 0.5) {
    $r = New-Object Test.Win+Rect
    [void][Test.Win]::GetWindowRect($window, [ref]$r)
    $bitmap = New-Object System.Drawing.Bitmap(($r.Right - $r.Left), ($r.Bottom - $r.Top))
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $dc = $graphics.GetHdc()
    [void][Test.Win]::PrintWindow($window, $dc, 2)
    $graphics.ReleaseHdc($dc)
    $box = $Element.Current.BoundingRectangle
    $c = $bitmap.GetPixel([int]($box.Left - $r.Left + $Right), [int]($box.Top - $r.Top + $box.Height * $Down))
    $graphics.Dispose(); $bitmap.Dispose()
    '{0:x2}{1:x2}{2:x2}' -f $c.R, $c.G, $c.B
}
# The darkest and the brightest spot, 0 to 255, where the three buttons of the window are.
function Get-CaptionContrast {
    $r = New-Object Test.Win+Rect
    [void][Test.Win]::GetWindowRect($window, [ref]$r)
    $size = [Test.Win]::GetDpiForWindow($window) / 96
    $bitmap = New-Object System.Drawing.Bitmap(($r.Right - $r.Left), ($r.Bottom - $r.Top))
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $dc = $graphics.GetHdc()
    [void][Test.Win]::PrintWindow($window, $dc, 2)
    $graphics.ReleaseHdc($dc)
    $levels = foreach ($x in ($bitmap.Width - [int](130 * $size))..($bitmap.Width - [int](20 * $size))) { foreach ($y in [int](10 * $size)..[int](24 * $size)) { $bitmap.GetPixel($x, $y).G } }
    $graphics.Dispose(); $bitmap.Dispose()
    $levels | Measure-Object -Minimum -Maximum
}
# The names of the tags in a part of the window, each with the color it is drawn on.
function Get-Tags([string]$Part) {
    $where = Find-Id $Part
    if (-not $where) { return '' }
    $chips = @($where.FindAll($scope, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.Name -like 'Tag: *' -and -not $_.Current.IsOffscreen })
    ($chips | ForEach-Object { "$($_.Current.Name.Substring(5)) $(Get-Color $_ -4)" }) -join ', '
}
# The browsers find the connector through the registry of this user. A test must not leave its own
# there, nor take away one that is registered.
$hostKeys = 'Mozilla', 'Google\Chrome', 'Chromium', 'Microsoft\Edge' | ForEach-Object { "HKCU:\Software\$_\NativeMessagingHosts\io.github.rootvaultapp.rootvault" }
$hostFiles = Join-Path $env:LOCALAPPDATA 'rootvault\native-messaging'
# Somebody uses the browser extension here: its registration stays, and the test does without.
$hostInUse = @($hostKeys | Where-Object { Test-Path $_ }).Count -or (Test-Path $hostFiles)
function Save-Host {
    $script:hostParents = @($hostKeys | ForEach-Object { Split-Path $_; Split-Path (Split-Path $_) } | Where-Object { -not (Test-Path $_) })
}
function Remove-Host {
    if ($hostInUse) { return }
    $hostKeys | Where-Object { Test-Path $_ } | Remove-Item
    # What the registration made on the way, unless something else is in it by now.
    $script:hostParents | Where-Object { (Test-Path $_) -and -not (Get-ChildItem $_) -and -not (Get-Item $_).Property } | Remove-Item
    if (Test-Path $hostFiles) { Remove-Item -Recurse $hostFiles }
}

function Send-ThemeChange { $x = [IntPtr]::Zero; [void][Test.Win]::SendMessageTimeoutW([IntPtr]0xffff, 0x1A, [IntPtr]::Zero, 'ImmersiveColorSet', 2, 1000, [ref]$x) }

# No test switches on a camera or touches the Wi-Fi networks of this computer: the pictures in a
# folder and a list in a file take their place. Without the folder there is no camera, and without
# the file no Wi-Fi.
$standIns = $env:ROOTVAULT_CAMERA_SOURCE, $env:ROOTVAULT_WIFI_LIST
function Use-StandIns {
    $script:camera = Join-Path $temp 'camera'
    $script:networks = Join-Path $temp 'networks.txt'
    ($env:ROOTVAULT_CAMERA_SOURCE, $env:ROOTVAULT_WIFI_LIST) = $camera, $networks
}
function Remove-StandIns { ($env:ROOTVAULT_CAMERA_SOURCE, $env:ROOTVAULT_WIFI_LIST) = $standIns }
# What a camera in front of the window sees of an animated code, as pictures.
function Save-Film([string]$Folder) {
    $code = Wait-For { Find-Id 'QrCode' } 'the QR code' 10
    try { $code.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView() } catch [InvalidOperationException] { }
    Start-Sleep -Milliseconds 400
    New-Item -ItemType Directory -Force $Folder | Out-Null
    $parts = if ((Get-Name 'QrPart') -match 'of (\d+)$') { [int]$Matches[1] } else { 1 }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    # Each part stays for 350 ms.
    for ($i = 0; $clock.ElapsedMilliseconds -lt 800 * $parts + 500; $i++) { Save-Window (Join-Path $Folder ('{0:000}.png' -f $i)); Start-Sleep -Milliseconds 40 }
}
function Clear-Camera { if (Test-Path $camera) { Remove-Item -Recurse $camera } }

# Ready is the id of what is there when the first page is.
function Start-App([string]$Path = $App, [string]$Ready = 'Password') {
    if (-not $env:ROOTVAULT_CAMERA_SOURCE -or -not $env:ROOTVAULT_WIFI_LIST) { throw 'the test would use the camera and the networks of this computer' }
    $script:process = Start-Process $Path -PassThru
    [void]$process.Handle # keeps the exit code readable
    $script:window = Wait-For { $process.Refresh(); if ($process.HasExited) { throw "the app ended with code $($process.ExitCode)" }; $h = $process.MainWindowHandle; if ($h -ne 0) { $h } } 'the window'
    $script:root = $automation::FromHandle($window)
    [void](Wait-For { Find-Id $Ready } 'the first page')
}
function Close-App {
    $script:root.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close()
    if (-not $process.WaitForExit(10000)) { Write-Host '       it still runs after 10 seconds'; return $false }
    if ($process.ExitCode) { Write-Host ('       it ended with code 0x{0:x}' -f $process.ExitCode) }
    $process.ExitCode -eq 0
}
function Go-To([string]$Entry) { Select-Element (Wait-For { Find-Id $Entry } "the entry $Entry") }
function Lock-App {
    Go-To 'LockItem'
    [void](Wait-For { Test-Locked } 'the lock' 5)
}
function Set-Number([string]$Id, [string]$Value) {
    $edit = New-Object System.Windows.Automation.PropertyCondition($automation::ControlTypeProperty, [System.Windows.Automation.ControlType]::Edit)
    $box = (Wait-For { Find-Id $Id } $Id).FindFirst($scope, $edit)
    $box.SetFocus()
    Set-Text $box $Value
    Send-Keys '~'
}
# As this Windows is set up, but always with the whole year and leading zeros.
function Get-DatePattern { (Get-ItemProperty 'HKCU:\Control Panel\International').sShortDate -replace '(?<!y)yy?(?!y)', 'yyyy' -replace '(?<!d)d(?!d)', 'dd' -replace '(?<!M)M(?!M)', 'MM' }
function Show-Date([DateTime]$Day) { $Day.ToString((Get-DatePattern), [Globalization.CultureInfo]::InvariantCulture) }
function Get-Settings { [IO.File]::ReadAllText((Join-Path $testHome 'gui.json')) | ConvertFrom-Json }
function Get-Size {
    $r = New-Object Test.Win+Rect
    [void][Test.Win]::GetWindowRect($window, [ref]$r)
    $scale = [Test.Win]::GetDpiForWindow($window) / 96
    '{0:0}x{1:0}' -f (($r.Right - $r.Left) / $scale), (($r.Bottom - $r.Top) / $scale)
}
function Measure-Copies([string]$Text) { [int](& $bridgeCheck scan $process.Id $Text) }
