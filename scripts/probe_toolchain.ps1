# Windows PowerShell 5.1 - Local Toolchain Discovery Probe (inspired by reverse-skill ToolDiscovery)
param(
    [switch]$Json
)
$ErrorActionPreference = 'SilentlyContinue'

function Test-Cmd($name) {
    $c = Get-Command $name -ErrorAction SilentlyContinue
    if ($c) { return $c.Source } else { return $null }
}

$tools = [ordered]@{
    node    = @{ path = (Test-Cmd 'node'); version = if (Test-Cmd 'node') { (& node -v 2>$null) } else { $null } }
    rea     = @{ path = (Test-Cmd 'rea'); version = if (Test-Cmd 'rea') { (& rea --version 2>$null | Select-Object -First 1) } else { $null } }
    python  = @{ path = (Test-Cmd 'python'); version = if (Test-Cmd 'python') { (& python --version 2>$null) } else { $null } }
    cargo   = @{ path = (Test-Cmd 'cargo'); version = if (Test-Cmd 'cargo') { (& cargo --version 2>$null) } else { $null } }
    wix     = @{ path = (Test-Cmd 'wix'); version = if (Test-Cmd 'wix') { (& wix --version 2>$null | Select-Object -First 1) } else { $null } }
    gh      = @{ path = (Test-Cmd 'gh'); version = if (Test-Cmd 'gh') { (& gh --version 2>$null | Select-Object -First 1) } else { $null } }
    java    = @{ path = (Test-Cmd 'java'); version = if (Test-Cmd 'java') { (& java -version 2>&1 | Select-Object -First 1).ToString() } else { $null } }
    jadx    = @{ path = (Test-Cmd 'jadx'); version = if (Test-Cmd 'jadx') { (& jadx --version 2>$null) } else { $null } }
    frida   = @{ path = (Test-Cmd 'frida'); version = if (Test-Cmd 'frida') { (& frida --version 2>$null) } else { $null } }
    adb     = @{ path = (Test-Cmd 'adb'); version = if (Test-Cmd 'adb') { (& adb --version 2>$null | Select-Object -First 1) } else { $null } }
    git     = @{ path = (Test-Cmd 'git'); version = if (Test-Cmd 'git') { (& git --version 2>$null) } else { $null } }
}

if ($Json) {
    $tools | ConvertTo-Json -Depth 4
} else {
    foreach ($k in $tools.Keys) {
        $v = $tools[$k]
        $status = if ($v.path) { "OK ($($v.version))" } else { "MISSING" }
        Write-Output ("{0,-10} : {1}" -f $k, $status)
    }
}
