# Windows PowerShell 5.1. Reads UIA RawView only, never clicks or changes controls.
param(
    [string]$ProcessName = '',
    [ValidateRange(0,2147483647)][int]$ProcessId = 0,
    [long]$Hwnd = 0,
    [Parameter(Mandatory=$true)][string]$Out,
    [ValidateRange(0,120)][int]$Delay = 0
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName WindowsBase

if (-not ('DesktopUiaProbe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class DesktopUiaProbe {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr value);
}
'@
}

$dest = [IO.Path]::GetFullPath($Out)
if (Test-Path -LiteralPath $dest) { throw "Output already exists: $dest" }
if ($Delay -gt 0) { Start-Sleep -Seconds $Delay }

$prior = [DesktopUiaProbe]::SetThreadDpiAwarenessContext([IntPtr](-4))
if ($prior -eq [IntPtr]::Zero) { throw 'DPI context (-4) unavailable' }

try {
    $targetName = $ProcessName -replace '\.exe$',''
    if ($Hwnd -ne 0) {
        $wnd = [IntPtr]$Hwnd
        $root = [System.Windows.Automation.AutomationElement]::FromHandle($wnd)
        if ($null -eq $root) { throw "UIA cannot open hwnd=$Hwnd" }
        $resolvedPid = $root.Current.ProcessId
        if ($ProcessId -ne 0 -and $resolvedPid -ne $ProcessId) {
            throw "hwnd=$Hwnd belongs to PID $resolvedPid, expected PID $ProcessId"
        }
        $proc = Get-Process -Id $resolvedPid -ErrorAction Stop
        if ($targetName -and $proc.ProcessName -ne $targetName) {
            throw "hwnd=$Hwnd belongs to '$($proc.ProcessName)', expected '$targetName'"
        }
    } elseif ($ProcessId -ne 0) {
        $proc = Get-Process -Id $ProcessId -ErrorAction Stop
        if ($targetName -and $proc.ProcessName -ne $targetName) {
            throw "PID $ProcessId belongs to '$($proc.ProcessName)', expected '$targetName'"
        }
        $wnd = $proc.MainWindowHandle
        if ($wnd -eq [IntPtr]::Zero) {
            $foreground = [DesktopUiaProbe]::GetForegroundWindow()
            $root = [System.Windows.Automation.AutomationElement]::FromHandle($foreground)
            if ($null -eq $root -or $root.Current.ProcessId -ne $ProcessId) {
                throw "Target PID $ProcessId has no main window handle and is not foreground"
            }
            $wnd = $foreground
        } else {
            $root = [System.Windows.Automation.AutomationElement]::FromHandle($wnd)
        }
    } else {
        if (-not $targetName) { throw 'Provide at least one selector: ProcessName, ProcessId, or Hwnd' }
        $proc = Get-Process -Name $targetName -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne [IntPtr]::Zero } | Select-Object -First 1
        if ($null -eq $proc) {
            $wnd = [DesktopUiaProbe]::GetForegroundWindow()
            $root = [System.Windows.Automation.AutomationElement]::FromHandle($wnd)
            if ($null -eq $root) { throw "Target process '$targetName' has no usable window" }
            $proc = Get-Process -Id $root.Current.ProcessId
            if ($proc.ProcessName -ne $targetName) {
                throw "Target process '$targetName' has no main window handle and is not foreground (foreground=$($proc.ProcessName))"
            }
        } else {
            $wnd = $proc.MainWindowHandle
            $root = [System.Windows.Automation.AutomationElement]::FromHandle($wnd)
        }
    }

    $walker = [System.Windows.Automation.TreeWalker]::RawViewWalker
    $queue = New-Object 'System.Collections.Generic.Queue[object]'
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $queue.Enqueue(@{ el = $root; path = '0'; parent = '$' })

    while ($queue.Count -gt 0) {
        $item = $queue.Dequeue()
        $el = $item.el
        try {
            $cur = $el.Current
            $bounds = $cur.BoundingRectangle
            $rect = if (!$bounds.IsEmpty) { @($bounds.X, $bounds.Y, $bounds.Width, $bounds.Height) } else { $null }
            $patterns = @($el.GetSupportedPatterns() | ForEach-Object { $_.ProgrammaticName })
            $rows.Add([ordered]@{
                path         = $item.path
                parent       = $item.parent
                control      = $cur.ControlType.ProgrammaticName
                name         = $cur.Name
                automationId = $cur.AutomationId
                className    = $cur.ClassName
                rect         = $rect
                focus        = $cur.HasKeyboardFocus
                focusable    = $cur.IsKeyboardFocusable
                enabled      = $cur.IsEnabled
                offscreen    = $cur.IsOffscreen
                accessKey    = $cur.AccessKey
                accelerator  = $cur.AcceleratorKey
                patterns     = $patterns
            })
            $child = $walker.GetFirstChild($el)
            $i = 0
            while ($null -ne $child) {
                $queue.Enqueue(@{ el = $child; path = ($item.path + '.' + $i); parent = $item.path })
                $i++
                $child = $walker.GetNextSibling($child)
            }
        } catch {
            # Ignore transient UIA element invalidation during walk
        }
    }

    $exePath = $proc.Path
    $hasher = [System.Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::OpenRead($exePath)
    try {
        $digest = $hasher.ComputeHash($stream)
    } finally {
        $stream.Dispose()
        $hasher.Dispose()
    }
    $exeHash = ([BitConverter]::ToString($digest)).Replace('-', '').ToLowerInvariant()
    $snap = [ordered]@{
        exe         = $proc.ProcessName
        exePath     = $exePath
        exeSha256   = $exeHash
        pid         = $proc.Id
        hwnd        = [long]$wnd
        windowTitle = $root.Current.Name
        windowClass = $root.Current.ClassName
        capturedUtc = [DateTime]::UtcNow.ToString('o')
        nodeCount   = $rows.Count
        nodes       = $rows
    }
    $parentDir = Split-Path -Parent $dest
    if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    $json = ConvertTo-Json -InputObject $snap -Depth 12
    [IO.File]::WriteAllText($dest, $json, [Text.UTF8Encoding]::new($false))
    Write-Output ("UIA nodes captured ($($proc.ProcessName)): $($rows.Count) -> $dest")
} finally {
    [void][DesktopUiaProbe]::SetThreadDpiAwarenessContext($prior)
}
