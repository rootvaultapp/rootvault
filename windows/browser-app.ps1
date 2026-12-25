<#
.SYNOPSIS
    The app's side of the browser test: works the built app through Windows UI Automation.
.DESCRIPTION
    tools/browser-test/run.mjs starts it (`desktop` on Windows) and gives one command per line on
    the standard input. Each is answered with one line of JSON: {"ok": ...} or {"error": "..."}.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$App,
    [Parameter(Mandatory)][string]$Password,
    # Save pictures of the app's own window here.
    [string]$Shots,
    # The test may also replace what is in the clipboard if that is exactly this text.
    [string]$ClipboardText
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
. (Join-Path $PSScriptRoot 'ui-common.ps1')
$process = $null
$window = [IntPtr]::Zero

function Invoke-Command-Line([string]$Command, [string]$Rest) {
    switch ($Command) {
        'start' { Start-App; $true }
        # The app that the connector started.
        'attach' {
            $script:process = Wait-For { Get-Process rootvault-windows -ErrorAction Ignore | Where-Object { $_.Path -eq $App } | Select-Object -First 1 } 'the app'
            [void]$process.Handle
            $script:window = Wait-For { $process.Refresh(); $h = $process.MainWindowHandle; if ($h -ne 0) { $h } } 'the window'
            $script:root = $automation::FromHandle($window)
            [void](Wait-For { Find-Id 'Password' } 'the first page')
            $true
        }
        'unlock' { Open-Vault; $true }
        'lock' { Lock-App; $true }
        'locked' { Test-Locked }
        # The letters of the code in the question.
        'code' { [void](Wait-For { Find-Id 'Question' } 'the question'); (Wait-For { Find-Id 'CodeLetters' } 'the code').Current.Name -replace '^.*: ' -replace ' ' }
        'question' { (Get-Texts | Where-Object { $_ -like '*asks to fill and save logins*' } | Select-Object -First 1) }
        'answer' { Answer $Rest; $true }
        'asks' { [bool](Find-Id 'Question') }
        'shot' { Save-Shot $Rest; $true }
        'maycopy' { Test-MayCopy }
        'copied' {
            [void](Wait-For { [Test.Win]::GetClipboardOwner() -eq $window } 'the copy' 5)
            [void](Wait-For { [Test.Win]::OpenClipboard([IntPtr]::Zero) } 'the clipboard')
            try { [Test.Win]::ReadText() } finally { [void][Test.Win]::CloseClipboard() }
        }
        # The user name of an item, once the list has the item.
        'item' {
            $row = Wait-For { Get-Rows 'Items' | Where-Object { $_.Current.Name -like "$Rest*" } | Select-Object -First 1 } "$Rest in the list" 5
            $row.Current.Name
        }
        'status' { Go-To 'SettingsItem'; [void](Wait-For { Find-Id 'BrowserStatus' } 'the settings'); (Get-Name 'BrowserStatus') }
        'browsers' {
            Go-To 'SettingsItem'
            [void](Wait-For { Find-Id 'BrowserStatus' } 'the settings')
            Start-Sleep -Milliseconds 800
            , @(Get-Texts | Where-Object { $_ -like 'Remove *' -and $_ -notlike 'Remove HKCU*' } | ForEach-Object { $_.Substring(7) })
        }
        'remove' { Press-Name "Remove $Rest"; Answer 'Remove'; $true }
        'items' { Go-To 'ItemsItem'; [void](Wait-For { @(Get-Rows 'Items').Count -gt 0 } 'the items'); $true }
        'switch' { Go-To 'SettingsItem'; Switch-Element (Wait-For { Find-Id 'BrowserExtension' } 'the switch'); $true }
        'minimize' { [void][Test.Win]::ShowWindow($window, 6); $true }
        'front' { try { [bool](Wait-For { [Test.Win]::GetForegroundWindow() -eq $window } 'the foreground' 5) } catch { $false } }
        # The name of the program whose window is in front.
        'foreground' { $id = 0; [void][Test.Win]::GetWindowThreadProcessId([Test.Win]::GetForegroundWindow(), [ref]$id); (Get-Process -Id $id).Name }
        'close' { Close-App }
        default { throw "unknown command $Command" }
    }
}

try {
    while ($null -ne ($line = [Console]::In.ReadLine())) {
        $command, $rest = $line -split ' ', 2
        $answer = try { @{ ok = (Invoke-Command-Line $command $rest) } } catch { @{ error = "$_" } }
        [Console]::Out.WriteLine((ConvertTo-Json $answer -Compress -Depth 3))
    }
} finally {
    if ($process -and -not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
}
