[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$AssemblyRoot,

    [Parameter(Mandatory = $true)]
    [string]$DecompiledRoot,

    [int]$ProcessId = 0,

    [string]$OutFile
)

$ErrorActionPreference = 'Stop'
$resolvedAssemblyRoot = (Resolve-Path -LiteralPath $AssemblyRoot).Path
$resolvedDecompiledRoot = (Resolve-Path -LiteralPath $DecompiledRoot).Path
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

$sourceModules = @{}
$allSourceHashes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($directory in Get-ChildItem -LiteralPath $resolvedDecompiledRoot -Directory) {
    $sourceFiles = @(Get-ChildItem -LiteralPath $directory.FullName -Recurse -File -Filter '*.cs')
    $moduleHashes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($sourceFile in $sourceFiles) {
        $sourceHash = (Get-FileHash -LiteralPath $sourceFile.FullName -Algorithm SHA256).Hash
        [void]$moduleHashes.Add($sourceHash)
        [void]$allSourceHashes.Add($sourceHash)
    }
    $sourceModules[$directory.Name.ToLowerInvariant()] = [ordered]@{
        name = $directory.Name
        path = $directory.FullName
        source_file_count = $sourceFiles.Count
        unique_source_sha256_count = $moduleHashes.Count
        source_sha256_hashes = @($moduleHashes)
    }
}

$assemblies = [System.Collections.Generic.List[object]]::new()
$nonManagedFiles = 0
$scanErrors = [System.Collections.Generic.List[object]]::new()
$assemblyFiles = @(Get-ChildItem -LiteralPath $resolvedAssemblyRoot -Recurse -File -Filter '*.dll')
foreach ($file in $assemblyFiles) {
    $stream = $null
    $peReader = $null
    try {
        $stream = [System.IO.File]::OpenRead($file.FullName)
        $peReader = [System.Activator]::CreateInstance($peReaderType, @($stream))
        if (-not $peReader.HasMetadata) {
            $nonManagedFiles++
            continue
        }

        $reader = $getMetadataReader.Invoke($null, @($peReader))
        $managedName = $null
        if ($reader.IsAssembly) {
            $definition = $reader.GetAssemblyDefinition()
            $managedName = $reader.GetString($definition.Name)
        }
        $typeDefinitionCount = 0
        $nonModuleTypeCount = 0
        foreach ($typeHandle in $reader.TypeDefinitions) {
            $typeDefinitionCount++
            $type = $reader.GetTypeDefinition($typeHandle)
            if ($reader.GetString($type.Name) -ne '<Module>') { $nonModuleTypeCount++ }
        }

        $fileStem = [System.IO.Path]::GetFileNameWithoutExtension($file.Name)
        $sourceKey = $fileStem.ToLowerInvariant()
        $sourceModule = $sourceModules[$sourceKey]
        $assemblies.Add([ordered]@{
            path = $file.FullName
            relative_path = [System.IO.Path]::GetRelativePath($resolvedAssemblyRoot, $file.FullName)
            file_name = $file.Name
            file_sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
            managed_assembly_name = $managedName
            module_name = $reader.GetString($reader.GetModuleDefinition().Name)
            metadata_version = $reader.MetadataVersion
            module_mvid = $reader.GetGuid($reader.GetModuleDefinition().Mvid).ToString()
            type_definition_count_including_module = $typeDefinitionCount
            type_definition_count_excluding_module = $nonModuleTypeCount
            matching_decompiled_directory = if ($sourceModule) { $sourceModule.name } else { $null }
            source_directory_file_count = if ($sourceModule) { $sourceModule.source_file_count } else { 0 }
            source_directory_unique_sha256_count = if ($sourceModule) { $sourceModule.unique_source_sha256_count } else { 0 }
        })
    }
    catch {
        $scanErrors.Add([ordered]@{ path = $file.FullName; error = $_.Exception.Message })
    }
    finally {
        if ($peReader) { $peReader.Dispose() }
        if ($stream) { $stream.Dispose() }
    }
}

$managedAssemblies = @($assemblies | Where-Object { $_.managed_assembly_name })
$sourceModulesWithoutAssembly = @(
    foreach ($module in $sourceModules.Values) {
        $matched = @($managedAssemblies | Where-Object { $_.file_name -ieq ($module.name + '.dll') })
        if ($matched.Count -eq 0) { $module.name }
    }
)
$unmatchedManagedAssemblies = @($managedAssemblies | Where-Object { -not $_.matching_decompiled_directory })
$matchedManagedAssemblies = @($managedAssemblies | Where-Object { $_.matching_decompiled_directory })
$matchedSourceFileCount = 0
$matchedSourceHashes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($assembly in $matchedManagedAssemblies) {
    $matchedSourceFileCount += [int]$assembly['source_directory_file_count']
    foreach ($sourceHash in $sourceModules[$assembly['matching_decompiled_directory'].ToLowerInvariant()]['source_sha256_hashes']) {
        [void]$matchedSourceHashes.Add($sourceHash)
    }
}
$liveProcess = $null
$liveManagedModules = @()
if ($ProcessId -gt 0) {
    $process = Get-Process -Id $ProcessId
    $processModulePaths = @($process.Modules | ForEach-Object { $_.FileName })
    $liveManagedModules = @(
        $managedAssemblies | Where-Object { $processModulePaths -contains $_.path } |
            ForEach-Object {
                [ordered]@{
                    path = $_['path']
                    managed_assembly_name = $_['managed_assembly_name']
                    type_definition_count_excluding_module = $_['type_definition_count_excluding_module']
                    matching_decompiled_directory = $_['matching_decompiled_directory']
                    source_directory_file_count = $_['source_directory_file_count']
                    is_satellite_resource_assembly = $_['managed_assembly_name'] -match '\.resources$'
                }
            }
    )
    $liveUnmatchedModules = @($liveManagedModules | Where-Object { -not $_.matching_decompiled_directory })
    $liveUnmatchedWithTypes = @($liveUnmatchedModules | Where-Object { $_.type_definition_count_excluding_module -gt 0 })
    $liveUnmatchedTypeDefinitionCount = 0
    foreach ($module in $liveUnmatchedWithTypes) {
        $liveUnmatchedTypeDefinitionCount += [int]$module['type_definition_count_excluding_module']
    }
    $liveProcess = [ordered]@{
        process_id = $process.Id
        executable_path = $process.Path
        main_window_title = $process.MainWindowTitle
        loaded_module_path_count = $processModulePaths.Count
        loaded_installed_managed_assembly_count = $liveManagedModules.Count
        loaded_managed_assemblies_with_source_directory = @($liveManagedModules | Where-Object { $_.matching_decompiled_directory }).Count
        loaded_managed_assemblies_without_source_directory = $liveUnmatchedModules.Count
        loaded_unmatched_assemblies_with_type_definitions = $liveUnmatchedWithTypes.Count
        loaded_unmatched_assemblies_without_type_definitions = @($liveUnmatchedModules | Where-Object { $_.type_definition_count_excluding_module -eq 0 }).Count
        loaded_unmatched_type_definition_count = $liveUnmatchedTypeDefinitionCount
        loaded_managed_modules = @($liveManagedModules)
        limitations = @(
            'This is a snapshot of modules returned by the operating system for one process at capture time; it is not the complete set of assemblies the product can load in other workflows.',
            'Only installed-root managed assemblies matched by exact full path are counted; assemblies loaded from other roots are not included in these counts.'
        )
    }
}
$result = [ordered]@{
    schema = 'managed-assembly-source-coverage-v1'
    assembly_root = $resolvedAssemblyRoot
    decompiled_root = $resolvedDecompiledRoot
    metadata_reader_assembly = $metadataAssemblyPath
    loaded_target_assemblies = $false
    summary = [ordered]@{
        dll_files_scanned = $assemblyFiles.Count
        managed_assemblies_with_cli_metadata = $managedAssemblies.Count
        managed_netmodules_with_cli_metadata = @($assemblies | Where-Object { -not $_.managed_assembly_name }).Count
        non_managed_dlls = $nonManagedFiles
        scan_errors = $scanErrors.Count
        decompiled_module_directories = $sourceModules.Count
        managed_assemblies_with_matching_source_directory = $matchedManagedAssemblies.Count
        managed_assemblies_without_matching_source_directory = $unmatchedManagedAssemblies.Count
        source_directories_without_matching_managed_assembly = $sourceModulesWithoutAssembly.Count
        matched_source_file_count = $matchedSourceFileCount
        decompiled_source_unique_sha256_count = $allSourceHashes.Count
        matched_source_unique_sha256_count = $matchedSourceHashes.Count
    }
    managed_assemblies = @($managedAssemblies)
    managed_netmodules = @($assemblies | Where-Object { -not $_.managed_assembly_name })
    unmatched_managed_assemblies = @($unmatchedManagedAssemblies | ForEach-Object { [ordered]@{ path = $_.path; managed_assembly_name = $_.managed_assembly_name; type_definition_count_excluding_module = $_.type_definition_count_excluding_module } })
    source_directories_without_matching_managed_assembly = @($sourceModulesWithoutAssembly)
    scan_errors = @($scanErrors)
    live_process = $liveProcess
    limitations = @(
        'Reads PE/CLI metadata with System.Reflection.Metadata and never loads or executes target assemblies.',
        'Source-directory matching uses the DLL file stem only; it is a module-level presence check, not a type-by-type decompilation or source completeness proof.',
        'A matched directory and C# file count do not prove that every managed type, method, resource, or behavior was extracted.'
    )
}
$json = ConvertTo-Json -InputObject $result -Depth 10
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
