param(
    [Parameter(Mandatory = $true)][string]$InputPath,
    [Parameter(Mandatory = $true)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$source = [IO.Path]::GetFullPath($InputPath)
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (-not [IO.File]::Exists($source)) { throw "Not a file: $source" }
if ([IO.Directory]::Exists($output) -or [IO.File]::Exists($output)) { throw "Refusing existing output path: $output" }

$sourceDirectory = [IO.Path]::GetDirectoryName($source).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
if ($output.StartsWith($sourceDirectory + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Output must be outside the source directory.'
}
$sourceBytes = [IO.File]::ReadAllBytes($source)
if ($sourceBytes.Length -lt 20 -or [Text.Encoding]::ASCII.GetString($sourceBytes, 4, 15) -ne 'Standard Jet DB') {
    throw 'Source does not have the observed Microsoft Jet database signature at byte offset 4.'
}

function Get-InvariantText($value) {
    if ($null -eq $value -or $value -is [DBNull]) { return $null }
    if ($value -is [string]) { return $value }
    if ($value -is [byte[]]) { return [Convert]::ToBase64String($value) }
    if ($value -is [datetime]) { return $value.ToString('yyyy-MM-ddTHH:mm:ss.fffffff', [Globalization.CultureInfo]::InvariantCulture) }
    if ($value -is [bool]) { return $value.ToString().ToLowerInvariant() }
    if ($value -is [IFormattable]) { return $value.ToString($null, [Globalization.CultureInfo]::InvariantCulture) }
    return [string]$value
}

function Get-Sha256Hex([byte[]]$bytes) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($algorithm.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() }
    finally { $algorithm.Dispose() }
}

function Get-OptionalFieldValue($fields, [string]$name) {
    try { return $fields.Item($name).Value } catch { return $null }
}

$connection = $null
$schema = $null
$data = $null
$objects = @()
$tables = @()
$views = @()
try {
    $connection = New-Object -ComObject ADODB.Connection
    $connection.Mode = 1 # adModeRead
    $connection.Open("Provider=Microsoft.Jet.OLEDB.4.0;Data Source=$source;Mode=Read;")
    $schema = $connection.OpenSchema(20) # adSchemaTables
    $tableNames = @()
    while (-not $schema.EOF) {
        $tableType = [string]$schema.Fields.Item('TABLE_TYPE').Value
        $tableName = [string]$schema.Fields.Item('TABLE_NAME').Value
        $schemaCatalog = [string](Get-OptionalFieldValue $schema.Fields 'TABLE_CATALOG')
        $schemaOwner = [string](Get-OptionalFieldValue $schema.Fields 'TABLE_SCHEMA')
        $objects += [ordered]@{ name = $tableName; type = $tableType; catalog = $schemaCatalog; owner = $schemaOwner }
        if ($tableType -eq 'TABLE') { $tableNames += $tableName }
        $schema.MoveNext()
    }
    $schema.Close()
    $viewSchema = $connection.OpenSchema(23) # adSchemaViews; Jet stores saved SELECT queries here.
    while (-not $viewSchema.EOF) {
        $views += [ordered]@{
            name = [string]$viewSchema.Fields.Item('TABLE_NAME').Value
            definition = [string]$viewSchema.Fields.Item('VIEW_DEFINITION').Value
            check_option = Get-OptionalFieldValue $viewSchema.Fields 'CHECK_OPTION'
            is_updatable = Get-OptionalFieldValue $viewSchema.Fields 'IS_UPDATABLE'
            description = Get-OptionalFieldValue $viewSchema.Fields 'DESCRIPTION'
        }
        $viewSchema.MoveNext()
    }
    $viewSchema.Close()
    foreach ($tableName in $tableNames) {
        $quotedName = $tableName.Replace(']', ']]')
        $recordset = $connection.Execute("SELECT * FROM [$quotedName]")
        $columns = @()
        $ordinal = 0
        foreach ($field in $recordset.Fields) {
            $columns += [ordered]@{
                ordinal = $ordinal
                name = [string]$field.Name
                ado_type = [int]$field.Type
                defined_size = [long]$field.DefinedSize
                attributes = [long]$field.Attributes
            }
            $ordinal++
        }
        $rows = @()
        while (-not $recordset.EOF) {
            $row = @()
            foreach ($field in $recordset.Fields) {
                $value = $field.Value
                if ($null -eq $value -or $value -is [DBNull]) {
                    $row += [ordered]@{ kind = 'null'; value = $null }
                } elseif ($value -is [byte[]]) {
                    $row += [ordered]@{ kind = 'base64'; value = [Convert]::ToBase64String($value) }
                } else {
                    $kind = if ($value -is [datetime]) { 'datetime_local_unspecified' } elseif ($value -is [bool]) { 'boolean' } elseif ($value -is [string]) { 'string' } else { $value.GetType().FullName }
                    $row += [ordered]@{ kind = $kind; value = (Get-InvariantText $value) }
                }
            }
            $rows += ,$row
            $recordset.MoveNext()
        }
        $recordset.Close()
        $tables += [ordered]@{ name = $tableName; columns = $columns; rows = $rows; row_count = $rows.Count }
    }
    $data = [ordered]@{
        format = 'MICROSOFT_JET_DATABASE_LOGICAL_READ'
        source_path = $source
        source_size_bytes = $sourceBytes.Length
        source_sha256 = (Get-Sha256Hex $sourceBytes)
        provider = 'Microsoft.Jet.OLEDB.4.0 via 32-bit ADODB, read-only mode'
        table_objects = $objects
        saved_query_views = $views
        exported_tables = $tables
        limitations = 'Exports rows and ADO column metadata for TABLE objects plus SQL definitions returned by the Jet view schema. It does not reconstruct saved-query execution behavior, macros, forms, reports, relationship semantics, internal system-table payloads, database engine semantics, or application behavior. Values are serialized as invariant text or Base64 with ADO type metadata; this is not a lossless MDB-to-Rust implementation.'
    }
} finally {
    if ($schema -and $schema.State -eq 1) { $schema.Close() }
    if ($connection -and $connection.State -eq 1) { $connection.Close() }
    if ($connection) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($connection) }
}

New-Item -ItemType Directory -Path $output | Out-Null
$rawOutput = Join-Path $output ([IO.Path]::GetFileName($source) + '.source')
$jsonOutput = Join-Path $output ([IO.Path]::GetFileName($source) + '.logical.json')
[IO.File]::WriteAllBytes($rawOutput, $sourceBytes)
$rawBytes = [IO.File]::ReadAllBytes($rawOutput)
$rawHash = Get-Sha256Hex $rawBytes
if ($rawHash -ne $data.source_sha256 -or $rawBytes.Length -ne $sourceBytes.Length) {
    throw 'Exact source copy verification failed.'
}
$json = ConvertTo-Json -InputObject $data -Depth 100
[IO.File]::WriteAllText($jsonOutput, $json + "`n", [Text.UTF8Encoding]::new($false))
$totalRows = 0
foreach ($table in $tables) { $totalRows += [int]$table.row_count }
[pscustomobject]@{
    source_sha256 = $data.source_sha256
    source_copy_sha256 = $rawHash
    source_bytes = $sourceBytes.Length
    table_object_count = $objects.Count
    saved_query_count = $views.Count
    exported_table_count = $tables.Count
    exported_row_count = $totalRows
    output_directory = $output
    semantic_equivalence = 'NOT_ESTABLISHED'
} | ConvertTo-Json -Compress
