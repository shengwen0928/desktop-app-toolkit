[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string]$AssemblyPath,
    [Parameter(Mandatory = $true)] [string]$OutputDirectory,
    [string]$ManifestPath
)

$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath $AssemblyPath).Path
$out = [System.IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $out) { throw "Refusing to overwrite existing output directory '$out'." }
$runtimeText = [System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription
$shared = Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.NETCore.App'
$metadataPath = Get-ChildItem -LiteralPath $shared -Directory |
    Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName 'System.Reflection.Metadata.dll' } |
    Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $metadataPath) { throw "System.Reflection.Metadata.dll was not found under '$shared'." }

$metadataAssembly = [System.Reflection.Assembly]::LoadFrom($metadataPath)
$peReaderType = $metadataAssembly.GetType('System.Reflection.PortableExecutable.PEReader', $true)
$extensions = $metadataAssembly.GetType('System.Reflection.Metadata.PEReaderExtensions', $true)
$getReader = $extensions.GetMethods([System.Reflection.BindingFlags]'Public,Static') |
    Where-Object { $_.Name -eq 'GetMetadataReader' -and $_.GetParameters().Length -eq 1 } | Select-Object -First 1
if (-not $getReader) { throw 'PEReaderExtensions.GetMetadataReader(PEReader) is unavailable.' }
$getMethodBody = $extensions.GetMethods([System.Reflection.BindingFlags]'Public,Static') |
    Where-Object { $_.Name -eq 'GetMethodBody' -and $_.GetParameters().Length -eq 2 } | Select-Object -First 1
if (-not $getMethodBody) { throw 'PEReaderExtensions.GetMethodBody(PEReader, Int32) is unavailable.' }

$sourceHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
$stream = [System.IO.File]::OpenRead($source)
$pe = $null
try {
    $pe = [System.Activator]::CreateInstance($peReaderType, @($stream))
    if (-not $pe.HasMetadata) { throw "Input has no CLI metadata: '$source'." }
    $reader = $getReader.Invoke($null, @($pe))
    [void](New-Item -ItemType Directory -Path $out)
    [void](New-Item -ItemType Directory -Path (Join-Path $out 'bodies'))
    $rows = [System.Collections.Generic.List[object]]::new()
    $methodRow = 0
    foreach ($handle in $reader.MethodDefinitions) {
        $methodRow++
        $method = $reader.GetMethodDefinition($handle)
        $typeHandle = $method.GetDeclaringType()
        $type = $reader.GetTypeDefinition($typeHandle)
        $typeName = $reader.GetString($type.Name)
        $ns = $reader.GetString($type.Namespace)
        $fullType = if ($ns) { "$ns.$typeName" } else { $typeName }
        $name = $reader.GetString($method.Name)
        $token = 0x06000000 -bor $methodRow
        $bodyName = ('method-{0:X8}.cil' -f $token)
        $bodyLength = $null
        $bodyHash = $null
        $bodyPath = $null
        $bodyStatus = if ($method.RelativeVirtualAddress -eq 0) { 'no-rva' } else { 'unresolved' }
        $bodyError = $null
        if ($method.RelativeVirtualAddress -ne 0) {
            try {
                $body = $getMethodBody.Invoke($null, @($pe, [int]$method.RelativeVirtualAddress))
                $il = [byte[]]$body.GetILBytes()
                $bodyLength = $il.Length
                $bodyHash = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($il))
                $bodyPath = "bodies/$bodyName"
                [System.IO.File]::WriteAllBytes((Join-Path $out $bodyPath), $il)
                $bodyStatus = 'cil-extracted'
            }
            catch { $bodyError = $_.Exception.GetBaseException().Message }
        }
        $rows.Add([ordered]@{
            token = ('0x{0:X8}' -f $token); declaring_type = $fullType; name = $name
            relative_virtual_address = [int]$method.RelativeVirtualAddress
            rva_present = ($method.RelativeVirtualAddress -ne 0); body_status = $bodyStatus; body_error = $bodyError; body_file = $bodyPath
            il_byte_count = $bodyLength; il_sha256 = $bodyHash
        })
    }
    $cilTotal = [long]0
    foreach ($row in $rows) { if ($row.body_status -eq 'cil-extracted') { $cilTotal += [long]$row.il_byte_count } }
    $manifest = [ordered]@{
        schema = 'managed-cil-bodies-v1'
        source = [ordered]@{ path = $source; byte_count = (Get-Item -LiteralPath $source).Length; sha256 = $sourceHash }
        metadata = [ordered]@{ metadata_version = $reader.MetadataVersion; method_definition_rows = $reader.MethodDefinitions.Count; runtime = $runtimeText; metadata_reader_assembly = $metadataPath; loaded_target_assembly = $false }
        summary = [ordered]@{ methods = $rows.Count; cil_extracted = @($rows | Where-Object body_status -eq 'cil-extracted').Count; rva_without_decodable_cil = @($rows | Where-Object body_status -eq 'unresolved').Count; no_rva = @($rows | Where-Object body_status -eq 'no-rva').Count; il_bytes = $cilTotal }
        methods = @($rows)
        limitations = @('Preserves raw ECMA-335 method IL bodies and method-definition provenance; it does not decode opcodes, resolve all metadata tokens, or preserve native method bodies.', 'A method without an RVA has no managed CIL body in this metadata row; this does not establish absence of native, generated, or external behavior.', 'Static CIL extraction does not prove runtime behavior or application equivalence.')
    }
    $json = ConvertTo-Json -InputObject $manifest -Depth 8
    if ($ManifestPath) {
        $manifestOut = [System.IO.Path]::GetFullPath($ManifestPath)
        if (Test-Path -LiteralPath $manifestOut) { throw "Refusing to overwrite existing manifest '$manifestOut'." }
        $parent = Split-Path -Parent $manifestOut
        if ($parent -and -not (Test-Path -LiteralPath $parent)) { [void](New-Item -ItemType Directory -Path $parent) }
        [System.IO.File]::WriteAllText($manifestOut, $json, [System.Text.UTF8Encoding]::new($false))
    } else { $json }
}
finally {
    if ($pe) { $pe.Dispose() }
    $stream.Dispose()
}
