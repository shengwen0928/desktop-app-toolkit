$ErrorActionPreference = 'Stop'

$deploymentDirectory = Join-Path $env:LOCALAPPDATA 'DesktopAppToolkit\codex-session-agent'
$agentDirectory = Join-Path $env:LOCALAPPDATA 'DesktopAppToolkit\multi-ai-cursor-handoff'
$operatorDirectory = Join-Path $env:LOCALAPPDATA 'DesktopAppToolkit\multi-ai-operator-system-dialog-fallback-20261221'
$operatorPath = Join-Path $operatorDirectory 'MultiAiOperator.exe'
$agentPath = Join-Path $agentDirectory 'CodexSessionAgent.exe'
$operatorLogPath = Join-Path $env:LOCALAPPDATA 'DesktopAppToolkit\multi-ai-operator\operator.log'
$logPath = Join-Path $deploymentDirectory 'session-startup.log'
$mutexCreated = $false
$mutex = [System.Threading.Mutex]::new($true, 'Local\DesktopAppToolkit.CursorMirrorSupervisor', [ref]$mutexCreated)
if (-not $mutexCreated) { exit 0 }

function Write-StartupEvent([string]$event, [string]$detail = '') {
    $line = "$([DateTime]::UtcNow.ToString('o')) $event $detail".TrimEnd()
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

try {
    Write-StartupEvent 'supervisor_started' "pid=$PID"
    while ($true) {
        try {
            $operator = Get-Process -Name 'MultiAiOperator' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -eq $operator -and (Test-Path -LiteralPath $operatorPath)) {
                $operator = Start-Process -FilePath $operatorPath -WorkingDirectory $operatorDirectory -WindowStyle Hidden -PassThru
                Write-StartupEvent 'operator_started' "pid=$($operator.Id)"
            }
            elseif ($null -ne $operator) {
                Write-StartupEvent 'operator_reused' "pid=$($operator.Id)"
            }
            else {
                Write-StartupEvent 'operator_missing' 'deployed_exe_not_found'
            }

            $listenerReady = $false
            $waitClock = [System.Diagnostics.Stopwatch]::StartNew()
            for ($attempt = 0; $attempt -lt 1200; $attempt++) {
                $probe = [System.Net.Sockets.TcpClient]::new()
                try {
                    $probe.Connect('127.0.0.1', 47219)
                    $listenerReady = $true
                    break
                }
                catch [System.Net.Sockets.SocketException] {
                    Start-Sleep -Milliseconds 25
                }
                finally {
                    $probe.Dispose()
                }
            }

            if ($listenerReady -and (Test-Path -LiteralPath $agentPath)) {
                $existingAgent = Get-Process -Name 'CodexSessionAgent' -ErrorAction SilentlyContinue |
                    Where-Object { $_.Path -eq $agentPath } |
                    Select-Object -First 1
                if ($null -ne $existingAgent) {
                    Write-StartupEvent 'cursor_agent_reused' "pid=$($existingAgent.Id)"
                    $existingAgent.WaitForExit()
                    Write-StartupEvent 'cursor_agent_exited' "pid=$($existingAgent.Id) exit_code=$($existingAgent.ExitCode)"
                    Start-Sleep -Milliseconds 100
                    continue
                }

                $waitMs = $waitClock.ElapsedMilliseconds
                Write-StartupEvent 'operator_listener_ready' "wait_ms=$waitMs attempts=$($attempt + 1)"
                $agentOutputPath = Join-Path $deploymentDirectory ("cursor-agent-{0}.log" -f [guid]::NewGuid().ToString('N'))
                $agentErrorPath = "$agentOutputPath.stderr"
                $operatorLogLength = if (Test-Path -LiteralPath $operatorLogPath) { (Get-Item -LiteralPath $operatorLogPath).Length } else { 0 }
                $agent = Start-Process -FilePath $agentPath -ArgumentList @('--cursor-mirror', '--actor', 'AI-01', '--replace-existing') -WorkingDirectory $agentDirectory -WindowStyle Hidden -RedirectStandardOutput $agentOutputPath -RedirectStandardError $agentErrorPath -PassThru
                Write-StartupEvent 'cursor_agent_started' "pid=$($agent.Id)"
                $agentReadyClock = [System.Diagnostics.Stopwatch]::StartNew()
                $agentReady = $false
                for ($readyAttempt = 0; $readyAttempt -lt 500; $readyAttempt++) {
                    if (Test-Path -LiteralPath $operatorLogPath) {
                        $currentOperatorLog = Get-Item -LiteralPath $operatorLogPath
                        if ($currentOperatorLog.Length -gt $operatorLogLength) {
                            $recentOperatorEvents = Get-Content -LiteralPath $operatorLogPath -Tail 12 -ErrorAction SilentlyContinue
                            if ($recentOperatorEvents -match 'actor_ready AI-01') {
                                $agentReady = $true
                                break
                            }
                            $operatorLogLength = $currentOperatorLog.Length
                        }
                    }
                    if ($agent.HasExited) { break }
                    Start-Sleep -Milliseconds 10
                }
                if ($agentReady) {
                    Write-StartupEvent 'cursor_agent_ready' "pid=$($agent.Id) wait_ms=$($agentReadyClock.ElapsedMilliseconds) actor=AI-01"
                }
                elseif ($agent.HasExited) {
                    Write-StartupEvent 'cursor_agent_exited_before_ready' "pid=$($agent.Id) exit_code=$($agent.ExitCode) log=$agentErrorPath"
                }
                else {
                    Write-StartupEvent 'cursor_agent_ready_timeout' "pid=$($agent.Id) wait_ms=$($agentReadyClock.ElapsedMilliseconds) log=$agentOutputPath stderr=$agentErrorPath"
                }
                $agent.WaitForExit()
                Write-StartupEvent 'cursor_agent_exited' "pid=$($agent.Id) exit_code=$($agent.ExitCode)"
                Start-Sleep -Milliseconds 100
            }
            elseif (-not $listenerReady) {
                Write-StartupEvent 'operator_listener_timeout' 'wait_ms=30000'
                Start-Sleep -Milliseconds 500
            }
            else {
                Write-StartupEvent 'cursor_agent_missing' 'deployed_exe_not_found'
                Start-Sleep -Milliseconds 500
            }
        }
        catch {
            Write-StartupEvent 'supervisor_iteration_error' ("{0}: {1}" -f $_.Exception.GetType().Name, $_.Exception.Message)
            Start-Sleep -Milliseconds 500
        }
    }
}
finally {
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}
