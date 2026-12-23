# Windows PowerShell 5.1. Read-only inventory of visible top-level application windows.
param(
    [string]$ProcessName = '',
    [string]$ExePath = '',
    [Parameter(Mandatory=$true)][string]$Out,
    [switch]$RequireSingle
)
$ErrorActionPreference = 'Stop'
if (-not ('LiveWindowInventoryNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class LiveWindowInventoryNative {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern int GetWindowTextLength(IntPtr hWnd);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int count);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
}
'@
}

$requestedPath = if ($ExePath) { [IO.Path]::GetFullPath($ExePath) } else { '' }
$foreground = [LiveWindowInventoryNative]::GetForegroundWindow()
$rows = New-Object 'System.Collections.Generic.List[object]'
$callback = [LiveWindowInventoryNative+EnumWindowsProc]{
    param([IntPtr]$hwnd, [IntPtr]$unused)
    if (-not [LiveWindowInventoryNative]::IsWindowVisible($hwnd)) { return $true }
    $length = [LiveWindowInventoryNative]::GetWindowTextLength($hwnd)
    if ($length -le 0) { return $true }
    $title = New-Object Text.StringBuilder ($length + 1)
    [void][LiveWindowInventoryNative]::GetWindowText($hwnd, $title, $title.Capacity)
    [uint32]$processId = 0
    [void][LiveWindowInventoryNative]::GetWindowThreadProcessId($hwnd, [ref]$processId)
    try { $proc = Get-Process -Id $processId -ErrorAction Stop } catch { return $true }
    if ($ProcessName -and $proc.ProcessName -ne ($ProcessName -replace '\.exe$','')) { return $true }
    try { $path = $proc.Path } catch { $path = $null }
    if ($requestedPath -and (!$path -or [IO.Path]::GetFullPath($path) -ine $requestedPath)) { return $true }
    $rect = New-Object LiveWindowInventoryNative+RECT
    $hasRect = [LiveWindowInventoryNative]::GetWindowRect($hwnd, [ref]$rect)
    $hash = $null
    if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $stream = [IO.File]::OpenRead($path)
            try { $hash = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
            finally { $stream.Dispose() }
        } finally { $sha.Dispose() }
    }
    $rows.Add([ordered]@{
        pid = [int]$processId; hwnd = ('0x{0:X}' -f $hwnd.ToInt64()); title = $title.ToString()
        process_name = $proc.ProcessName; exe_path = $path; exe_sha256 = $hash
        foreground = ($hwnd -eq $foreground)
        rect = if ($hasRect) { @($rect.Left,$rect.Top,($rect.Right-$rect.Left),($rect.Bottom-$rect.Top)) } else { $null }
    })
    return $true
}
[void][LiveWindowInventoryNative]::EnumWindows($callback, [IntPtr]::Zero)
$sorted = @($rows | Sort-Object process_name, pid, hwnd)
if ($RequireSingle -and $sorted.Count -ne 1) { throw "Expected exactly one matching visible window; found $($sorted.Count). No window was selected." }
$output = [ordered]@{
    schema = 'desktop-app-live-window-inventory-v1'
    captured_utc = [DateTime]::UtcNow.ToString('o')
    read_only = $true
    selector = [ordered]@{ process_name = $ProcessName; exe_path = $requestedPath; require_single = [bool]$RequireSingle }
    count = $sorted.Count
    windows = $sorted
}
$dest = [IO.Path]::GetFullPath($Out)
if (Test-Path -LiteralPath $dest) { throw "Output already exists: $dest" }
$parent = Split-Path -Parent $dest
if ($parent -and !(Test-Path -LiteralPath $parent -PathType Container)) { throw "Output directory does not exist: $parent" }
$json = ConvertTo-Json -InputObject $output -Depth 5
[IO.File]::WriteAllText($dest, $json + [Environment]::NewLine, (New-Object Text.UTF8Encoding($false)))
Write-Output "Wrote $dest ($($sorted.Count) visible matching window(s); read-only)."
