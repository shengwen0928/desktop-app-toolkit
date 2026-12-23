param(
    [Parameter(Mandatory = $true)][string]$InputPath,
    [Parameter(Mandatory = $true)][string]$OutputPath
)

$ErrorActionPreference = 'Stop'
$resolvedInput = (Resolve-Path -LiteralPath $InputPath).Path
$inputInfo = Get-Item -LiteralPath $resolvedInput
if ($inputInfo.Length -le 0 -or $inputInfo.Length -gt 134217728) {
    throw "Input size is outside the supported 1..134217728 byte range: $($inputInfo.Length)"
}

$nrbfAssembly = Get-ChildItem -LiteralPath (Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.WindowsDesktop.App') `
    -Filter 'System.Formats.Nrbf.dll' -File -Recurse -ErrorAction SilentlyContinue |
    Sort-Object { [version]$_.Directory.Name } -Descending | Select-Object -First 1
if ($null -eq $nrbfAssembly) {
    throw 'Safe NRBF decoder System.Formats.Nrbf.dll was not found in the installed Windows Desktop runtimes.'
}
$nrbf = [Reflection.Assembly]::LoadFrom($nrbfAssembly.FullName)
$decoderType = $nrbf.GetType('System.Formats.Nrbf.NrbfDecoder', $true)
$optionsType = $nrbf.GetType('System.Formats.Nrbf.PayloadOptions', $true)
$options = [Activator]::CreateInstance($optionsType)
$stream = [IO.File]::OpenRead($resolvedInput)
try {
    $hasHeader = $decoderType.GetMethod('StartsWithPayloadHeader', [type[]]@([IO.Stream])).Invoke($null, @($stream))
    if (-not $hasHeader) { throw 'The source does not start with an NRBF payload header.' }
    $stream.Position = 0
    $decodeMethod = $decoderType.GetMethod('DecodeClassRecord', [Reflection.BindingFlags]'Public,Static')
    $root = $decodeMethod.Invoke($null, @($stream, $options, $true))
    $trailingBytes = $stream.Length - $stream.Position
} finally {
    $stream.Dispose()
}

$script:nodeCount = 0
$script:arrayDecodeErrorCount = 0
$script:visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
function Convert-NrbfRecord([object]$Record, [int]$Depth) {
    if ($null -eq $Record) { return $null }
    if ($Depth -gt 128) { throw 'NRBF nesting exceeds the 128-level safety limit.' }
    $script:nodeCount++
    if ($script:nodeCount -gt 200000) { throw 'NRBF record count exceeds the 200000-record safety limit.' }
    $recordType = $Record.GetType()
    $idValue = $Record.Id.GetType().GetField('_id', [Reflection.BindingFlags]'Instance,NonPublic').GetValue($Record.Id)
    $typeNameValue = $Record.TypeName
    $typeNameText = $typeNameValue.GetType().GetProperty('FullName').GetValue($typeNameValue)
    $result = [ordered]@{ record_type = $recordType.Name; type_name = [string]$typeNameText; id = $idValue }
    $idText = [string]$idValue
    if ($idText -and -not $script:visited.Add($idText)) { $result['reference'] = $true; return $result }

    if ($Record -is [System.Formats.Nrbf.ClassRecord]) {
        $members = [ordered]@{}
        foreach ($memberName in $Record.MemberNames) {
            try { $serializationRecord = $Record.GetSerializationRecord($memberName) }
            catch { $serializationRecord = $null }
            if ($null -ne $serializationRecord) {
                $members[$memberName] = Convert-NrbfRecord $serializationRecord ($Depth + 1)
            } else {
                $rawValue = $Record.GetRawValue($memberName)
                if ($rawValue -is [string] -and $rawValue.Length -gt 1048576) { throw "String member exceeds safety limit: $memberName" }
                $members[$memberName] = $rawValue
            }
        }
        $result['members'] = $members
        return $result
    }

    if ($recordType.Name -eq 'BinaryObjectStringRecord') {
        $result['value'] = $Record.Value
        return $result
    }
    if ($recordType.Name -like 'PrimitiveTypeRecord*') {
        $result['value'] = $Record.Value
        return $result
    }

    $arrayMethod = $recordType.GetMethods([Reflection.BindingFlags]'Public,Instance') |
        Where-Object { $_.Name -eq 'GetArray' -and $_.GetParameters().Count -eq 1 } | Select-Object -First 1
    if ($null -ne $arrayMethod) {
        $arrayValue = $null
        try {
            $arrayValue = $Record.GetArray($true)
        } catch {
            $script:arrayDecodeErrorCount++
            $result['array_decode_error'] = $_.Exception.GetBaseException().Message
            $result['length'] = $Record.Length
            return $result
        }
        if ($arrayValue.Length -gt 200000) { throw 'NRBF array exceeds the 200000-item safety limit.' }
        $items = [Collections.Generic.List[object]]::new()
        foreach ($item in $arrayValue) {
            if ($item -is [System.Formats.Nrbf.SerializationRecord]) {
                $items.Add((Convert-NrbfRecord $item ($Depth + 1)))
            } elseif ($item -is [string] -and $item.Length -gt 1048576) {
                throw 'NRBF array contains a string exceeding the safety limit.'
            } else { $items.Add($item) }
        }
        $result['items'] = $items
        return $result
    }
    return $result
}

$fileHash = (Get-FileHash -LiteralPath $resolvedInput -Algorithm SHA256).Hash.ToLowerInvariant()
$tree = Convert-NrbfRecord $root 0
if ($script:arrayDecodeErrorCount -gt 0) {
    throw "NRBF decode incomplete: $($script:arrayDecodeErrorCount) array(s) could not be decoded; no JSON output was written."
}
$document = [ordered]@{
    format = 'NRBF'
    decoder = 'System.Formats.Nrbf.NrbfDecoder'
    decoder_assembly = $nrbfAssembly.FullName
    source_path = $resolvedInput
    source_bytes = $inputInfo.Length
    source_sha256 = $fileHash
    trailing_bytes = $trailingBytes
    decoded_record_count = $script:nodeCount
    array_decode_error_count = $script:arrayDecodeErrorCount
    record_tree = $tree
    security_note = 'Decoded as NRBF records without BinaryFormatter or application object construction.'
}
$json = ConvertTo-Json -InputObject $document -Depth 100
$parent = Split-Path -Parent $OutputPath
if ($parent) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
[IO.File]::WriteAllText($OutputPath, $json + "`n", [Text.UTF8Encoding]::new($false))
Write-Output "Decoded $($script:nodeCount) NRBF records from $($inputInfo.Length) bytes; SHA-256 $fileHash"
