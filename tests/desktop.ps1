[CmdletBinding()]
param([string]$EvidenceDirectory)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class LatchportWindow {
    [DllImport("user32")] public static extern bool PostMessage(IntPtr window, uint message, IntPtr key, IntPtr flags);
    [DllImport("user32")] public static extern bool PrintWindow(IntPtr window, IntPtr dc, uint flags);
}
"@

$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$stage = Join-Path $temp ('latchport-ui-' + [guid]::NewGuid().ToString('N'))
$files = Join-Path $stage '测试 文件'
$profileDir = Join-Path $stage 'profile'
$app = $null
$ui = $null

function Wait-For([scriptblock]$Check, [string]$Description) {
    $limit = [DateTime]::UtcNow.AddSeconds(30)
    do {
        if ($app.HasExited) { throw "Application exited ($($app.ExitCode)) while waiting for $Description" }
        $value = & $Check
        if ($value) { return $value }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $limit)
    throw "Timed out waiting for $Description"
}

function Field([string]$Id) {
    $condition = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::AutomationIdProperty, $Id)
    $ui.FindFirst([Windows.Automation.TreeScope]::Descendants, $condition)
}

function File-Row($List, [string]$Name) {
    $condition = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::NameProperty, $Name)
    $List.FindFirst([Windows.Automation.TreeScope]::Descendants, $condition)
}

function Press([string]$Id) {
    $button = Wait-For {
        $element = Field $Id
        if ($element -and $element.Current.IsEnabled -and !$element.Current.IsOffscreen) { $element }
    } $Id
    $button.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
}

function Send-Key([int]$Key) {
    foreach ($message in 0x100, 0x101) {
        if (![LatchportWindow]::PostMessage($app.MainWindowHandle, $message, [IntPtr]$Key, [IntPtr]1)) {
            throw "Key delivery failed ($Key)"
        }
    }
}

function Save-Screenshot {
    $directory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EvidenceDirectory)
    $null = [IO.Directory]::CreateDirectory($directory)
    $bounds = $ui.Current.BoundingRectangle
    $bitmap = [Drawing.Bitmap]::new([int]$bounds.Width, [int]$bounds.Height)
    try {
        $graphics = [Drawing.Graphics]::FromImage($bitmap)
        try {
            $dc = $graphics.GetHdc()
            try {
                if (![LatchportWindow]::PrintWindow($app.MainWindowHandle, $dc, 2)) { throw 'Window capture failed' }
            } finally { $graphics.ReleaseHdc($dc) }
        } finally { $graphics.Dispose() }
        $bitmap.Save((Join-Path $directory 'workspace.png'), [Drawing.Imaging.ImageFormat]::Png)
    } finally { $bitmap.Dispose() }
}

try {
    $null = [IO.Directory]::CreateDirectory($files)
    $null = [IO.Directory]::CreateDirectory($profileDir)
    $source = Join-Path $files 'sample.txt'
    $obsolete = Join-Path $files 'old.txt'
    [IO.File]::WriteAllText($source, [guid]::NewGuid().ToString())
    [IO.File]::WriteAllText($obsolete, 'old')
    $digest = (Get-FileHash -LiteralPath $source).Hash

    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $project 'Latchport.exe'))
    $start.WorkingDirectory = $stage
    $start.UseShellExecute = $false
    $start.EnvironmentVariables['LOCALAPPDATA'] = $profileDir
    $app = [Diagnostics.Process]::Start($start)
    $handle = Wait-For { $app.Refresh(); if ($app.MainWindowHandle -ne 0) { $app.MainWindowHandle } } 'the main window'
    $ui = [Windows.Automation.AutomationElement]::FromHandle($handle)
    $null = Wait-For { (Field 'Register').Current.IsEnabled -and (Field 'RefreshLocal').Current.IsEnabled } 'startup'

    Press 'PathDisplay'
    $editor = Wait-For {
        $box = Field 'LocalPath'
        if ($box -and !$box.Current.IsOffscreen) { $box }
    } 'the path editor'
    $value = $editor.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern)
    $desktop = [Environment]::GetFolderPath('DesktopDirectory')
    if (![IO.Directory]::Exists($desktop)) { $desktop = [Environment]::GetFolderPath('UserProfile') }
    if ($value.Current.Value -ne $desktop) { throw "Unexpected initial directory: $($value.Current.Value)" }
    $value.SetValue($files)
    $editor.SetFocus()
    Send-Key 13
    $local = Field 'LocalFiles'
    $null = Wait-For { (File-Row $local 'old.txt') -and $local.Current.IsEnabled } 'the fixture directory'
    $sample = File-Row $local 'sample.txt'
    $sample.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
    [IO.File]::WriteAllText((Join-Path $files 'new.txt'), 'new')
    [IO.File]::Delete($obsolete)
    Press 'RefreshLocal'
    $null = Wait-For { (File-Row $local 'new.txt') -and !(File-Row $local 'old.txt') -and $local.Current.IsEnabled } 'directory refresh'
    $selected = $local.GetCurrentPattern([Windows.Automation.SelectionPattern]::Pattern).Current.GetSelection()
    if ($selected.Count -ne 1 -or ![Windows.Automation.Automation]::Compare($sample, $selected[0])) { throw 'Refresh replaced the selected row' }
    [IO.File]::Delete((Join-Path $files 'new.txt'))
    Send-Key 116
    $null = Wait-For { !(File-Row $local 'new.txt') -and $local.Current.IsEnabled } 'F5 refresh'

    (Field 'AccountName').GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue('tester')
    (Field 'Password').GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue([guid]::NewGuid().ToString('N'))
    Press 'Register'
    Press 'Upload'
    $remote = Wait-For { Field 'RemoteFiles' } 'the account file list'
    $row = Wait-For { File-Row $remote 'sample.txt' } 'the uploaded file'
    $row.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
    [IO.File]::Delete($source)
    Press 'Download'
    $null = Wait-For { [IO.File]::Exists($source) } 'the downloaded file'
    if ((Get-FileHash -LiteralPath $source).Hash -ne $digest) { throw 'Round-trip SHA-256 mismatch' }
    if ($EvidenceDirectory) { Save-Screenshot }
    Write-Output 'Passed desktop startup, local refresh, selection, F5, and upload/download SHA-256.'
} finally {
    if ($app) {
        if (!$app.HasExited) {
            $null = $app.CloseMainWindow()
            if (!$app.WaitForExit(5000)) { $app.Kill(); $app.WaitForExit() }
        }
        $app.Dispose()
    }
    if (Test-Path -LiteralPath $stage) {
        $actual = (Resolve-Path -LiteralPath $stage).Path
        if ([IO.Path]::GetDirectoryName($actual) -ne $temp -or [IO.Path]::GetFileName($actual) -notmatch '^latchport-ui-[a-f0-9]{32}$') {
            throw "Unexpected test directory: $actual"
        }
        for ($attempt = 1; ; $attempt++) {
            try { Remove-Item -LiteralPath $actual -Recurse -Force; break }
            catch { if ($attempt -ge 20) { throw }; Start-Sleep -Milliseconds 500 }
        }
    }
}
