Set WshShell = CreateObject("WScript.Shell")
localAppData = WshShell.ExpandEnvironmentStrings("%LOCALAPPDATA%")
powerShell = WshShell.ExpandEnvironmentStrings("%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe")
sessionScript = localAppData & "\DesktopAppToolkit\codex-session-agent\start_desktop_session.ps1"
WshShell.Run """" & powerShell & """ -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -WindowStyle Hidden -File """ & sessionScript & """", 0, False
