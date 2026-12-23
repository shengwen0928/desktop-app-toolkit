# Windows PowerShell 5.1. Invoke one explicitly selected control in a real UIA tree.
param(
    [Parameter(Mandatory=$true)][ValidateRange(1,2147483647)][int]$ProcessId,
    [Parameter(Mandatory=$true)][long]$Hwnd,
    [Parameter(Mandatory=$true)][string]$Path,
    [Parameter(Mandatory=$true)][string]$ExpectedName,
    [Parameter(Mandatory=$true)][ValidateSet('Invoke','Select','Toggle','SetValue')][string]$Action,
    [string]$Value = ''
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$proc = Get-Process -Id $ProcessId -ErrorAction Stop
$root = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$Hwnd)
if ($null -eq $root) { throw "UIA cannot open hwnd=$Hwnd" }
if ($root.Current.ProcessId -ne $ProcessId) { throw "HWND belongs to PID $($root.Current.ProcessId), expected $ProcessId" }
if ($Path -notmatch '^0(?:\.\d+)*$') { throw "Invalid raw UIA path: $Path" }
$segments = @($Path.Split('.') | Select-Object -Skip 1 | ForEach-Object { [int]$_ })
$element = $root
foreach ($index in $segments) {
    $child = [System.Windows.Automation.TreeWalker]::RawViewWalker.GetFirstChild($element)
    for ($i = 0; $i -lt $index -and $null -ne $child; $i++) {
        $child = [System.Windows.Automation.TreeWalker]::RawViewWalker.GetNextSibling($child)
    }
    if ($null -eq $child) { throw "UIA path no longer exists: $Path" }
    $element = $child
}
$before = $element.Current
if ($before.ProcessId -ne $ProcessId) { throw "Resolved UIA element belongs to PID $($before.ProcessId), expected $ProcessId" }
if ($before.Name -cne $ExpectedName) { throw "UIA path name mismatch: expected '$ExpectedName', found '$($before.Name)'" }
if (-not $before.IsEnabled -or $before.IsOffscreen) { throw "UIA element is disabled or offscreen: '$ExpectedName'" }
switch ($Action) {
    'Invoke' { $element.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke() }
    'Select' { $element.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select() }
    'Toggle' { $element.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle() }
    'SetValue' {
        $vp = $element.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
        if ($vp.Current.IsReadOnly) { throw "UIA value is read-only: '$ExpectedName'" }
        $vp.SetValue($Value)
    }
}
[ordered]@{
    schema = 'desktop-app-uia-action-v1'
    captured_utc = [DateTime]::UtcNow.ToString('o')
    process_id = $ProcessId
    hwnd = ('0x{0:X}' -f $Hwnd)
    exe_path = $proc.Path
    element_path = $Path
    expected_name = $ExpectedName
    action = $Action
    value = if ($Action -eq 'SetValue') { $Value } else { $null }
    result = 'ACTION_INVOKED'
} | ConvertTo-Json -Depth 3
