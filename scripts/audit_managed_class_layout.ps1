[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$AssemblyPath,

    [string[]]$TypeName = @(),

    [string]$OutFile
)

$ErrorActionPreference = 'Stop'
$resolvedAssembly = (Resolve-Path -LiteralPath $AssemblyPath).Path
$runtimeText = [System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription
$runtimeMatch = [regex]::Match($runtimeText, '(\d+)\.(\d+)')
if (-not $runtimeMatch.Success) {
    throw "Cannot determine the active .NET runtime from '$runtimeText'."
}
$runtimeMajor = [int]$runtimeMatch.Groups[1].Value
$dotnetShared = Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.NETCore.App'
$metadataAssemblyPath = Get-ChildItem -LiteralPath $dotnetShared -Directory |
    Where-Object { [version]$_.Name -ge [version]"$runtimeMajor.0.0" -and [version]$_.Name -lt [version]("$($runtimeMajor + 1).0.0") } |
    Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName 'System.Reflection.Metadata.dll' } |
    Where-Object { Test-Path -LiteralPath $_ } |
    Select-Object -First 1
if (-not $metadataAssemblyPath) {
    throw "System.Reflection.Metadata.dll for .NET $runtimeMajor was not found under '$dotnetShared'."
}

$metadataAssembly = [System.Reflection.Assembly]::LoadFrom($metadataAssemblyPath)
$peReaderType = $metadataAssembly.GetType('System.Reflection.PortableExecutable.PEReader', $true)
$peReaderExtensions = $metadataAssembly.GetType('System.Reflection.Metadata.PEReaderExtensions', $true)
$getMetadataReader = $peReaderExtensions.GetMethods([System.Reflection.BindingFlags]'Public,Static') |
    Where-Object { $_.Name -eq 'GetMetadataReader' -and $_.GetParameters().Length -eq 1 } |
    Select-Object -First 1
if (-not $getMetadataReader) {
    throw 'The active System.Reflection.Metadata assembly does not expose PEReaderExtensions.GetMetadataReader(PEReader).'
}

$stream = [System.IO.File]::OpenRead($resolvedAssembly)
$peReader = $null
try {
    $peReader = [System.Activator]::CreateInstance($peReaderType, @($stream))
    if (-not $peReader.HasMetadata) {
        throw "The input PE has no CLI metadata: '$resolvedAssembly'."
    }
    $reader = $getMetadataReader.Invoke($null, @($peReader))
    $module = $reader.GetModuleDefinition()
    $typeRows = [System.Collections.Generic.List[object]]::new()
    $typeRow = 0
    $fieldRow = 0
    foreach ($typeHandle in $reader.TypeDefinitions) {
        $typeRow++
        $type = $reader.GetTypeDefinition($typeHandle)
        $name = $reader.GetString($type.Name)
        $namespace = $reader.GetString($type.Namespace)
        $fullName = if ($namespace) { "$namespace.$name" } else { $name }
        $layout = $type.GetLayout()
        $fields = [System.Collections.Generic.List[object]]::new()
        foreach ($fieldHandle in $type.GetFields()) {
            $fieldRow++
            $field = $reader.GetFieldDefinition($fieldHandle)
            $fieldName = $reader.GetString($field.Name)
            $signature = [byte[]]$reader.GetBlobBytes($field.Signature)
            $offset = $null
            try {
                $candidateOffset = [int]$field.GetOffset()
                if ($candidateOffset -ge 0) { $offset = $candidateOffset }
            }
            catch {
                $offset = $null
            }
            $fields.Add([ordered]@{
                token = ('0x{0:X8}' -f (0x04000000 -bor $fieldRow))
                name = $fieldName
                flags = [int]$field.Attributes
                offset = $offset
                signature_hex = [System.Convert]::ToHexString($signature)
                signature_sha256 = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($signature))
            })
        }
        if (-not $layout.IsDefault) {
            $typeRows.Add([ordered]@{
                token = ('0x{0:X8}' -f (0x02000000 -bor $typeRow))
                namespace = $namespace
                name = $name
                full_name = $fullName
                flags = [int]$type.Attributes
                packing_size = [int]$layout.PackingSize
                class_size = [int]$layout.Size
                fields = @($fields)
            })
        }
    }

    $missingNames = @()
    if ($TypeName.Count -gt 0) {
        $requested = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($item in $TypeName) { [void]$requested.Add($item) }
        $selected = @($typeRows | Where-Object { $requested.Contains($_.full_name) -or $requested.Contains($_.name) })
        $foundNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($item in $selected) {
            [void]$foundNames.Add($item.full_name)
            [void]$foundNames.Add($item.name)
        }
        foreach ($item in $TypeName) {
            if (-not $foundNames.Contains($item)) { $missingNames += $item }
        }
        $typeRows = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $selected) { $typeRows.Add($item) }
    }

    $metadata = [ordered]@{
        assembly_path = $resolvedAssembly
        assembly_length = (Get-Item -LiteralPath $resolvedAssembly).Length
        assembly_sha256 = (Get-FileHash -LiteralPath $resolvedAssembly -Algorithm SHA256).Hash
        metadata_version = $reader.MetadataVersion
        module_mvid = $reader.GetGuid($module.Mvid).ToString()
        type_definition_rows = $reader.TypeDefinitions.Count
        class_layout_rows = $null
        field_layout_rows = $null
        layout_types_returned = $typeRows.Count
        exact_type_name_filter = @($TypeName)
        unmatched_type_names = @($missingNames)
        metadata_reader_assembly = $metadataAssemblyPath
        loaded_target_assembly = $false
    }
    $tableIndexType = $metadataAssembly.GetType('System.Reflection.Metadata.Ecma335.TableIndex', $true)
    $metadataReaderExtensions = $metadataAssembly.GetType('System.Reflection.Metadata.Ecma335.MetadataReaderExtensions', $true)
    $getTableRowCount = $metadataReaderExtensions.GetMethods([System.Reflection.BindingFlags]'Public,Static') |
        Where-Object { $_.Name -eq 'GetTableRowCount' -and $_.GetParameters().Length -eq 2 } |
        Select-Object -First 1
    if (-not $getTableRowCount) {
        throw 'The active System.Reflection.Metadata assembly does not expose MetadataReaderExtensions.GetTableRowCount(MetadataReader, TableIndex).'
    }
    $classLayoutIndex = [System.Enum]::Parse($tableIndexType, 'ClassLayout')
    $fieldLayoutIndex = [System.Enum]::Parse($tableIndexType, 'FieldLayout')
    $metadata.class_layout_rows = [int]$getTableRowCount.Invoke($null, @($reader, $classLayoutIndex))
    $metadata.field_layout_rows = [int]$getTableRowCount.Invoke($null, @($reader, $fieldLayoutIndex))
    $result = [ordered]@{
        schema = 'managed-class-layout-v1'
        metadata = $metadata
        types = @($typeRows)
        limitations = @(
            'Reads ECMA-335 ClassLayout and FieldLayout metadata only; it does not load or execute the target assembly.',
            'A Rust field signature hash is not a decoded source type. Compare signature_hex with the ECMA-335 signature specification or a managed metadata inspector.',
            'ClassSize and PackingSize alone do not prove C/C++ ABI equivalence, runtime object size, or method behavior.'
        )
    }
    $json = ConvertTo-Json -InputObject $result -Depth 12
    if ($OutFile) {
        $resolvedOut = [System.IO.Path]::GetFullPath($OutFile)
        if (Test-Path -LiteralPath $resolvedOut) {
            throw "Refusing to overwrite existing output '$resolvedOut'."
        }
        $parent = Split-Path -Parent $resolvedOut
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            [void](New-Item -ItemType Directory -Path $parent)
        }
        [System.IO.File]::WriteAllText($resolvedOut, $json, [System.Text.UTF8Encoding]::new($false))
    }
    else {
        $json
    }
}
finally {
    if ($peReader) { $peReader.Dispose() }
    $stream.Dispose()
}
