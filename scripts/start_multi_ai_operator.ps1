$ErrorActionPreference = 'Stop'
$project = Join-Path $PSScriptRoot '..\multi_ai_operator\MultiAiOperator.csproj'
$project = [IO.Path]::GetFullPath($project)
if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { throw 'The .NET 8 SDK is required for the multi-AI operator overlay.' }
& dotnet run --project $project --configuration Release --no-launch-profile
exit $LASTEXITCODE
