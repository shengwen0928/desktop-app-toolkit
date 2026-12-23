[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$AssemblyRoot,

    [Parameter(Mandatory = $true)]
    [string]$DecompiledRoot,

    [string]$RoslynCSharpPath,

    [string]$OutFile
)

$ErrorActionPreference = 'Stop'
$resolvedAssemblyRoot = (Resolve-Path -LiteralPath $AssemblyRoot).Path
$resolvedDecompiledRoot = (Resolve-Path -LiteralPath $DecompiledRoot).Path

function Get-CSharpMetadataTypePart {
    param([Parameter(Mandatory = $true)]$SyntaxNode)

    $identifier = $SyntaxNode.Identifier.ValueText
    $arity = 0
    if ($SyntaxNode.TypeParameterList) { $arity = $SyntaxNode.TypeParameterList.Parameters.Count }
    if ($arity -gt 0) { return $identifier + '`' + $arity }
    return $identifier
}

function Get-CSharpMetadataTypeName {
    param([Parameter(Mandatory = $true)]$SyntaxNode)

    $namespaceParts = [System.Collections.Generic.List[string]]::new()
    $containingTypeParts = [System.Collections.Generic.List[string]]::new()
    $typeSyntaxNames = @(
        'ClassDeclarationSyntax', 'StructDeclarationSyntax', 'InterfaceDeclarationSyntax',
        'EnumDeclarationSyntax', 'DelegateDeclarationSyntax', 'RecordDeclarationSyntax'
    )
    $parent = $SyntaxNode.Parent
    while ($null -ne $parent) {
        $parentKind = $parent.GetType().Name
        if ($parentKind -eq 'NamespaceDeclarationSyntax' -or $parentKind -eq 'FileScopedNamespaceDeclarationSyntax') {
            $namespaceParts.Insert(0, $parent.Name.ToString())
        }
        elseif ($typeSyntaxNames -contains $parentKind) {
            $containingTypeParts.Insert(0, (Get-CSharpMetadataTypePart -SyntaxNode $parent))
        }
        $parent = $parent.Parent
    }

    $allTypeParts = [System.Collections.Generic.List[string]]::new()
    foreach ($part in $containingTypeParts) { $allTypeParts.Add($part) }
    $allTypeParts.Add((Get-CSharpMetadataTypePart -SyntaxNode $SyntaxNode))
    $metadataTypeName = $allTypeParts -join '+'
    if ($namespaceParts.Count -gt 0) { return (($namespaceParts -join '.') + '.' + $metadataTypeName) }
    return $metadataTypeName
}

if (-not $RoslynCSharpPath) {
    $sdkRoot = Join-Path $env:ProgramFiles 'dotnet\sdk'
    $roslynCandidates = @(Get-ChildItem -LiteralPath $sdkRoot -Recurse -File -Filter 'Microsoft.CodeAnalysis.CSharp.dll' -ErrorAction Stop |
        Where-Object { $_.FullName -match '\\Roslyn\\bincore\\' } |
        Sort-Object { [version]($_.FullName -replace '^.*\\sdk\\([^\\]+)\\.*$', '$1') } -Descending)
    if ($roslynCandidates.Count -eq 0) { throw "Microsoft.CodeAnalysis.CSharp.dll was not found under '$sdkRoot'." }
    $RoslynCSharpPath = $roslynCandidates[0].FullName
}
$resolvedRoslynCSharpPath = (Resolve-Path -LiteralPath $RoslynCSharpPath).Path
$roslynCorePath = Join-Path (Split-Path -Parent $resolvedRoslynCSharpPath) 'Microsoft.CodeAnalysis.dll'
if (-not (Test-Path -LiteralPath $roslynCorePath)) { throw "Microsoft.CodeAnalysis.dll was not found beside '$resolvedRoslynCSharpPath'." }
Add-Type -LiteralPath $roslynCorePath
Add-Type -LiteralPath $resolvedRoslynCSharpPath
$syntaxTypeNames = @(
    'ClassDeclarationSyntax', 'StructDeclarationSyntax', 'InterfaceDeclarationSyntax',
    'EnumDeclarationSyntax', 'DelegateDeclarationSyntax', 'RecordDeclarationSyntax'
)
$syntaxKinds = @{
    ClassDeclarationSyntax = 'class'
    StructDeclarationSyntax = 'struct'
    InterfaceDeclarationSyntax = 'interface'
    EnumDeclarationSyntax = 'enum'
    DelegateDeclarationSyntax = 'delegate'
    RecordDeclarationSyntax = 'record'
}

$sourceModules = @{}
$globalSourceTypeIndex = [System.Collections.Generic.Dictionary[string,System.Collections.Generic.List[object]]]::new([System.StringComparer]::Ordinal)
$sourceFileRows = [System.Collections.Generic.List[object]]::new()
$sourceFiles = 0
$sourceFilesParsed = 0
$sourceDecodeErrors = 0
$sourceParseErrorFiles = 0
$sourceDeclarationOccurrences = 0
$sourceDeclarationNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
$strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)

foreach ($directory in Get-ChildItem -LiteralPath $resolvedDecompiledRoot -Directory) {
    $moduleDeclarations = [System.Collections.Generic.List[object]]::new()
    $moduleFiles = @(Get-ChildItem -LiteralPath $directory.FullName -Recurse -File -Filter '*.cs')
    foreach ($file in $moduleFiles) {
        $sourceFiles++
        $relativePath = [System.IO.Path]::GetRelativePath($resolvedDecompiledRoot, $file.FullName)
        $source = $null
        $encodingName = $null
        $decodeError = $null
        try {
            $stream = [System.IO.File]::OpenRead($file.FullName)
            try {
                $reader = [System.IO.StreamReader]::new($stream, $strictUtf8, $true)
                try {
                    $source = $reader.ReadToEnd()
                    $encodingName = $reader.CurrentEncoding.WebName
                }
                finally { $reader.Dispose() }
            }
            finally { $stream.Dispose() }
        }
        catch { $decodeError = $_.Exception.Message; $sourceDecodeErrors++ }

        $declarations = [System.Collections.Generic.List[object]]::new()
        $diagnostics = [System.Collections.Generic.List[object]]::new()
        $fileHasParseErrors = $false
        if ($null -ne $source) {
            $sourceFilesParsed++
            $tree = [Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree]::ParseText($source, $null, $file.FullName)
            foreach ($diagnostic in $tree.GetDiagnostics()) {
                if ($diagnostic.Severity -ne [Microsoft.CodeAnalysis.DiagnosticSeverity]::Error) { continue }
                $fileHasParseErrors = $true
                $lineSpan = $diagnostic.Location.GetLineSpan()
                $diagnostics.Add([ordered]@{
                    id = $diagnostic.Id
                    message = $diagnostic.GetMessage()
                    line = $lineSpan.StartLinePosition.Line + 1
                })
            }
            if ($fileHasParseErrors) { $sourceParseErrorFiles++ }
            foreach ($node in $tree.GetRoot().DescendantNodes()) {
                $kind = $node.GetType().Name
                if ($syntaxTypeNames -notcontains $kind) { continue }
                $lineNumber = $tree.GetLineSpan($node.Span).StartLinePosition.Line + 1
                $declaration = [ordered]@{
                    metadata_type_name = Get-CSharpMetadataTypeName -SyntaxNode $node
                    syntax_kind = $syntaxKinds[$kind]
                    line = $lineNumber
                    path = $relativePath
                    parser_clean = -not $fileHasParseErrors
                }
                $declarations.Add($declaration)
                $moduleDeclarations.Add($declaration)
                $sourceDeclarationOccurrences++
                if (-not $fileHasParseErrors) {
                    [void]$sourceDeclarationNames.Add($declaration.metadata_type_name)
                    if (-not $globalSourceTypeIndex.ContainsKey($declaration.metadata_type_name)) {
                        $globalSourceTypeIndex.Add($declaration.metadata_type_name, [System.Collections.Generic.List[object]]::new())
                    }
                    $globalSourceTypeIndex[$declaration.metadata_type_name].Add([ordered]@{
                        module = $directory.Name
                        path = $relativePath
                        line = $lineNumber
                        syntax_kind = $syntaxKinds[$kind]
                    })
                }
            }
        }

        $sourceFileRows.Add([ordered]@{
            path = $relativePath
            module = $directory.Name
            byte_length = $file.Length
            sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
            encoding = $encodingName
            decode_error = $decodeError
            parse_error_count = $diagnostics.Count
            parse_errors = @($diagnostics)
            declarations = @($declarations)
        })
    }
    $sourceModules[$directory.Name.ToLowerInvariant()] = [ordered]@{
        name = $directory.Name
        source_file_count = $moduleFiles.Count
        declaration_occurrences = $moduleDeclarations.Count
        clean_unique_type_names = @($moduleDeclarations | Where-Object { $_.parser_clean } | ForEach-Object { $_.metadata_type_name } | Sort-Object -Unique)
        declarations = @($moduleDeclarations)
    }
}

$runtimeText = [System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription
$runtimeMatch = [regex]::Match($runtimeText, '(\d+)\.(\d+)')
if (-not $runtimeMatch.Success) { throw "Cannot determine the active .NET runtime from '$runtimeText'." }
$runtimeMajor = [int]$runtimeMatch.Groups[1].Value
$dotnetShared = Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.NETCore.App'
$metadataAssemblyPath = Get-ChildItem -LiteralPath $dotnetShared -Directory |
    Where-Object { [version]$_.Name -ge [version]"$runtimeMajor.0.0" -and [version]$_.Name -lt [version]("$($runtimeMajor + 1).0.0") } |
    Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName 'System.Reflection.Metadata.dll' } |
    Where-Object { Test-Path -LiteralPath $_ } |
    Select-Object -First 1
if (-not $metadataAssemblyPath) { throw "System.Reflection.Metadata.dll for .NET $runtimeMajor was not found under '$dotnetShared'." }
$metadataAssembly = [System.Reflection.Assembly]::LoadFrom($metadataAssemblyPath)
$peReaderType = $metadataAssembly.GetType('System.Reflection.PortableExecutable.PEReader', $true)
$peReaderExtensions = $metadataAssembly.GetType('System.Reflection.Metadata.PEReaderExtensions', $true)
$getMetadataReader = $peReaderExtensions.GetMethods([System.Reflection.BindingFlags]'Public,Static') |
    Where-Object { $_.Name -eq 'GetMetadataReader' -and $_.GetParameters().Length -eq 1 } |
    Select-Object -First 1
if (-not $getMetadataReader) { throw 'PEReaderExtensions.GetMetadataReader(PEReader) was not found.' }

function Get-ManagedMetadataTypeName {
    param(
        [Parameter(Mandatory = $true)]$Reader,
        [Parameter(Mandatory = $true)]$TypeHandle
    )

    $type = $Reader.GetTypeDefinition($TypeHandle)
    $name = $Reader.GetString($type.Name)
    $declaringType = $type.GetDeclaringType()
    if (-not $declaringType.IsNil) { return (Get-ManagedMetadataTypeName -Reader $Reader -TypeHandle $declaringType) + '+' + $name }
    $namespace = $Reader.GetString($type.Namespace)
    if ($namespace) { return $namespace + '.' + $name }
    return $name
}

$assemblyRows = [System.Collections.Generic.List[object]]::new()
$assemblyPaths = @(Get-ChildItem -LiteralPath $resolvedAssemblyRoot -Recurse -File -Filter '*.dll')
$managedAssemblyCount = 0
$scanErrors = [System.Collections.Generic.List[object]]::new()
foreach ($file in $assemblyPaths) {
    $stream = $null
    $peReader = $null
    try {
        $stream = [System.IO.File]::OpenRead($file.FullName)
        $peReader = [System.Activator]::CreateInstance($peReaderType, @($stream))
        if (-not $peReader.HasMetadata) { continue }
        $reader = $getMetadataReader.Invoke($null, @($peReader))
        if (-not $reader.IsAssembly) { continue }
        $definition = $reader.GetAssemblyDefinition()
        $assemblyName = $reader.GetString($definition.Name)
        $typeNames = [System.Collections.Generic.List[string]]::new()
        foreach ($typeHandle in $reader.TypeDefinitions) {
            $fullName = Get-ManagedMetadataTypeName -Reader $reader -TypeHandle $typeHandle
            if ($fullName -ne '<Module>') { $typeNames.Add($fullName) }
        }
        $fileStem = [System.IO.Path]::GetFileNameWithoutExtension($file.Name)
        $moduleKey = $fileStem.ToLowerInvariant()
        $module = $sourceModules[$moduleKey]
        $moduleTypeSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        if ($module) {
            foreach ($typeName in $module.clean_unique_type_names) { [void]$moduleTypeSet.Add($typeName) }
        }
        $metadataTypeSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($typeName in $typeNames) { [void]$metadataTypeSet.Add($typeName) }
        $matchedTypes = [System.Collections.Generic.List[object]]::new()
        $unmatchedMetadataTypes = [System.Collections.Generic.List[object]]::new()
        foreach ($typeName in $typeNames) {
            if ($moduleTypeSet.Contains($typeName)) {
                $sourceRows = @($module.declarations | Where-Object { $_.parser_clean -and $_.metadata_type_name -ceq $typeName })
                $matchedTypes.Add([ordered]@{ metadata_type_name = $typeName; source_declarations = @($sourceRows) })
                continue
            }
            $crossCandidates = @()
            if ($globalSourceTypeIndex.ContainsKey($typeName)) {
                $crossCandidates = @($globalSourceTypeIndex[$typeName] | Where-Object { $_.module.ToLowerInvariant() -ne $moduleKey })
            }
            $unmatchedMetadataTypes.Add([ordered]@{ metadata_type_name = $typeName; cross_module_source_candidates = $crossCandidates })
        }
        $sourceOnlyTypes = @()
        if ($module) {
            $sourceOnlyTypes = @($module.clean_unique_type_names | Where-Object { -not $metadataTypeSet.Contains($_) })
        }
        $matchedAssemblyNames = @($assemblyRows | Where-Object { $_.file_stem -ieq $fileStem })
        $assemblyRows.Add([ordered]@{
            path = $file.FullName
            relative_path = [System.IO.Path]::GetRelativePath($resolvedAssemblyRoot, $file.FullName)
            file_name = $file.Name
            file_stem = $fileStem
            assembly_name = $assemblyName
            assembly_sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
            module_mvid = $reader.GetGuid($reader.GetModuleDefinition().Mvid).ToString()
            type_definition_count = $typeNames.Count
            matching_source_directory = if ($module) { $module.name } else { $null }
            same_stem_assembly_path_count_seen_before = $matchedAssemblyNames.Count
            clean_unique_source_type_count = if ($module) { $moduleTypeSet.Count } else { 0 }
            exact_same_directory_type_matches = $matchedTypes.Count
            metadata_types_without_same_directory_source = @($unmatchedMetadataTypes).Count
            metadata_types_with_cross_module_candidates = @($unmatchedMetadataTypes | Where-Object { $_.cross_module_source_candidates.Count -gt 0 }).Count
            source_types_without_metadata_match = $sourceOnlyTypes.Count
            exact_type_matches = @($matchedTypes)
            unmatched_metadata_types = @($unmatchedMetadataTypes)
            source_only_type_names = @($sourceOnlyTypes)
        })
        $managedAssemblyCount++
    }
    catch {
        $scanErrors.Add([ordered]@{ path = $file.FullName; error = $_.Exception.Message })
    }
    finally {
        if ($peReader) { $peReader.Dispose() }
        if ($stream) { $stream.Dispose() }
    }
}

$matchedMetadataTypeCount = 0
$metadataTypeCount = 0
$missingMetadataTypeCount = 0
$crossModuleCandidateCount = 0
$sourceOnlyTypeCount = 0
foreach ($assembly in $assemblyRows) {
    $metadataTypeCount += [int]$assembly['type_definition_count']
    $matchedMetadataTypeCount += [int]$assembly['exact_same_directory_type_matches']
    $missingMetadataTypeCount += [int]$assembly['metadata_types_without_same_directory_source']
    $crossModuleCandidateCount += [int]$assembly['metadata_types_with_cross_module_candidates']
    $sourceOnlyTypeCount += [int]$assembly['source_types_without_metadata_match']
}
$result = [ordered]@{
    schema = 'managed-typedef-source-coverage-v1'
    assembly_root = $resolvedAssemblyRoot
    decompiled_root = $resolvedDecompiledRoot
    roslyn_csharp_path = $resolvedRoslynCSharpPath
    metadata_reader_assembly = $metadataAssemblyPath
    loaded_target_assemblies = $false
    summary = [ordered]@{
        dll_files_scanned = $assemblyPaths.Count
        managed_assemblies_with_cli_metadata = $managedAssemblyCount
        source_module_directories = $sourceModules.Count
        source_cs_files = $sourceFiles
        source_cs_files_parsed = $sourceFilesParsed
        source_decode_error_files = $sourceDecodeErrors
        source_parse_error_files = $sourceParseErrorFiles
        source_type_declaration_occurrences = $sourceDeclarationOccurrences
        source_clean_unique_type_names = $sourceDeclarationNames.Count
        metadata_type_definitions = $metadataTypeCount
        metadata_type_names_matched_in_same_stem_directory = $matchedMetadataTypeCount
        metadata_type_names_without_same_stem_directory_source = $missingMetadataTypeCount
        unmatched_metadata_type_names_with_cross_module_source_candidates = $crossModuleCandidateCount
        same_stem_source_type_names_without_metadata_match = $sourceOnlyTypeCount
        scan_errors = $scanErrors.Count
    }
    assemblies = @($assemblyRows)
    source_files = @($sourceFileRows)
    scan_errors = @($scanErrors)
    limitations = @(
        'Roslyn parses source syntax but does not compile or execute it; syntax-name agreement does not prove that source method bodies or metadata semantics match the DLL.',
        'A same-stem source directory is used as the assembly attribution boundary. Cross-module same-name declarations are retained as candidates and are not counted as exact coverage.',
        'Compiler-generated metadata types have no explicit C# declaration and will remain unmatched unless the source decompiler emitted a corresponding declaration.',
        'The report compares type names only. It does not compare members, signatures, attributes, method bodies, resources, ABI, or runtime behavior.'
    )
}
$json = ConvertTo-Json -InputObject $result -Depth 14
if ($OutFile) {
    $resolvedOut = [System.IO.Path]::GetFullPath($OutFile)
    if (Test-Path -LiteralPath $resolvedOut) { throw "Refusing to overwrite existing output '$resolvedOut'." }
    $parent = Split-Path -Parent $resolvedOut
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { [void](New-Item -ItemType Directory -Path $parent) }
    [System.IO.File]::WriteAllText($resolvedOut, $json, [System.Text.UTF8Encoding]::new($false))
}
else {
    $json
}
