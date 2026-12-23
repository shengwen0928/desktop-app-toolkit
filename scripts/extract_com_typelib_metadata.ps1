param(
    [Parameter(ParameterSetName = 'Single', Mandatory = $true)][string]$SourcePath,
    [Parameter(ParameterSetName = 'List', Mandatory = $true)][string]$SourceListJson,
    [Parameter(Mandatory = $true)][string]$OutDir
)

$ErrorActionPreference = 'Stop'

$extractorSource = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

public enum TypeLibraryRegKind { Default = 0, Register = 1, None = 2 }

public static class ComTypeLibraryExtractor
{
    [DllImport("oleaut32.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    private static extern int LoadTypeLibEx(string file, TypeLibraryRegKind kind, out ITypeLib library);

    private static Dictionary<string, object> D(params object[] pairs)
    {
        var result = new Dictionary<string, object>();
        for (int i = 0; i < pairs.Length; i += 2) result[(string)pairs[i]] = pairs[i + 1];
        return result;
    }

    private static Dictionary<string, object> Documentation(ITypeInfo info, int memberId)
    {
        string name, text, helpFile;
        int helpContext;
        info.GetDocumentation(memberId, out name, out text, out helpContext, out helpFile);
        return D("name", name, "documentation", text, "help_context", helpContext, "help_file", helpFile);
    }

    private static Dictionary<string, object> TypeDescription(ITypeInfo owner, System.Runtime.InteropServices.ComTypes.TYPEDESC desc, int depth)
    {
        VarEnum variantType = (VarEnum)desc.vt;
        var result = D("vartype_code", (short)desc.vt, "vartype_name", variantType.ToString(),
                       "nested_type", null, "referenced_type", null, "decode_status", "RAW_VARTYPE_RECORDED");
        if (depth >= 8) {
            result["decode_status"] = "NESTING_LIMIT_REACHED";
            return result;
        }
        if ((variantType == VarEnum.VT_PTR || variantType == VarEnum.VT_SAFEARRAY) && desc.lpValue != IntPtr.Zero) {
            var nested = (System.Runtime.InteropServices.ComTypes.TYPEDESC)Marshal.PtrToStructure(desc.lpValue, typeof(System.Runtime.InteropServices.ComTypes.TYPEDESC));
            result["nested_type"] = TypeDescription(owner, nested, depth + 1);
            result["decode_status"] = "NESTED_TYPE_DECODED";
        } else if (variantType == VarEnum.VT_USERDEFINED) {
            // HREFTYPE is a 32-bit value in the TYPEDESC union. On x64, the
            // containing union is exposed as IntPtr; ToInt32() can overflow
            // when the native value has its high bit set. Preserve the low
            // 32 bits explicitly before passing them to ITypeInfo.
            int href = unchecked((int)(desc.lpValue.ToInt64() & 0xFFFFFFFFL));
            result["href_type_id"] = href;
            ITypeInfo referenced = null;
            try {
                owner.GetRefTypeInfo(href, out referenced);
                result["referenced_type"] = Documentation(referenced, -1);
                result["decode_status"] = "REFERENCED_TYPE_RESOLVED";
            } catch (Exception ex) {
                result["reference_error"] = ex.GetType().Name + ": " + ex.Message;
                result["decode_status"] = "REFERENCE_UNRESOLVED";
            } finally {
                if (referenced != null && Marshal.IsComObject(referenced)) Marshal.ReleaseComObject(referenced);
            }
        }
        return result;
    }

    private static List<string> MemberNames(ITypeInfo info, int memberId, int capacity)
    {
        string[] names = new string[Math.Max(1, capacity)];
        int count;
        info.GetNames(memberId, names, names.Length, out count);
        var result = new List<string>();
        for (int i = 0; i < count && i < names.Length; i++) result.Add(names[i]);
        return result;
    }

    public static Dictionary<string, object> Read(string file)
    {
        ITypeLib library;
        int hr = LoadTypeLibEx(file, TypeLibraryRegKind.None, out library);
        if (hr != 0) Marshal.ThrowExceptionForHR(hr);
        IntPtr libraryAttrPointer = IntPtr.Zero;
        try {
            string name, text, helpFile;
            int helpContext;
            library.GetDocumentation(-1, out name, out text, out helpContext, out helpFile);
            library.GetLibAttr(out libraryAttrPointer);
            var libraryAttr = (System.Runtime.InteropServices.ComTypes.TYPELIBATTR)Marshal.PtrToStructure(
                libraryAttrPointer, typeof(System.Runtime.InteropServices.ComTypes.TYPELIBATTR));
            var types = new List<Dictionary<string, object>>();
            int typeCount = library.GetTypeInfoCount();
            for (int index = 0; index < typeCount; index++) {
                ITypeInfo info;
                library.GetTypeInfo(index, out info);
                IntPtr attrPointer = IntPtr.Zero;
                try {
                    info.GetTypeAttr(out attrPointer);
                    var attr = (System.Runtime.InteropServices.ComTypes.TYPEATTR)Marshal.PtrToStructure(
                        attrPointer, typeof(System.Runtime.InteropServices.ComTypes.TYPEATTR));
                    var typeDoc = Documentation(info, -1);
                    var functions = new List<Dictionary<string, object>>();
                    for (int functionIndex = 0; functionIndex < attr.cFuncs; functionIndex++) {
                        IntPtr functionPointer = IntPtr.Zero;
                        try {
                            info.GetFuncDesc(functionIndex, out functionPointer);
                            var function = (System.Runtime.InteropServices.ComTypes.FUNCDESC)Marshal.PtrToStructure(
                                functionPointer, typeof(System.Runtime.InteropServices.ComTypes.FUNCDESC));
                            var memberDoc = Documentation(info, function.memid);
                            var names = MemberNames(info, function.memid, function.cParams + 1);
                            var parameters = new List<Dictionary<string, object>>();
                            int elementSize = Marshal.SizeOf(typeof(System.Runtime.InteropServices.ComTypes.ELEMDESC));
                            for (int parameterIndex = 0; parameterIndex < function.cParams; parameterIndex++) {
                                var element = (System.Runtime.InteropServices.ComTypes.ELEMDESC)Marshal.PtrToStructure(
                                    IntPtr.Add(function.lprgelemdescParam, parameterIndex * elementSize),
                                    typeof(System.Runtime.InteropServices.ComTypes.ELEMDESC));
                                parameters.Add(D("index", parameterIndex,
                                    "name", parameterIndex + 1 < names.Count ? names[parameterIndex + 1] : null,
                                    "flags", (short)element.desc.paramdesc.wParamFlags,
                                    "flag_names", element.desc.paramdesc.wParamFlags.ToString(),
                                    "type", TypeDescription(info, element.tdesc, 0)));
                            }
                            functions.Add(D("index", functionIndex, "memid", function.memid,
                                "name", memberDoc["name"], "documentation", memberDoc["documentation"],
                                "help_context", memberDoc["help_context"], "invocation_kind", function.invkind.ToString(),
                                "function_kind", function.funckind.ToString(), "calling_convention", function.callconv.ToString(),
                                "vtable_offset_bytes", function.oVft, "parameter_count", function.cParams,
                                "optional_parameter_count", function.cParamsOpt, "function_flags", (short)function.wFuncFlags,
                                "return_type", TypeDescription(info, function.elemdescFunc.tdesc, 0), "parameters", parameters));
                        } finally { if (functionPointer != IntPtr.Zero) info.ReleaseFuncDesc(functionPointer); }
                    }
                    var variables = new List<Dictionary<string, object>>();
                    for (int variableIndex = 0; variableIndex < attr.cVars; variableIndex++) {
                        IntPtr variablePointer = IntPtr.Zero;
                        try {
                            info.GetVarDesc(variableIndex, out variablePointer);
                            var variable = (System.Runtime.InteropServices.ComTypes.VARDESC)Marshal.PtrToStructure(
                                variablePointer, typeof(System.Runtime.InteropServices.ComTypes.VARDESC));
                            var memberDoc = Documentation(info, variable.memid);
                            variables.Add(D("index", variableIndex, "memid", variable.memid,
                                "name", memberDoc["name"], "documentation", memberDoc["documentation"],
                                "variable_kind", variable.varkind.ToString(), "variable_flags", (short)variable.wVarFlags,
                                "type", TypeDescription(info, variable.elemdescVar.tdesc, 0), "constant_value_decoded", false));
                        } finally { if (variablePointer != IntPtr.Zero) info.ReleaseVarDesc(variablePointer); }
                    }
                    var implementedTypes = new List<Dictionary<string, object>>();
                    for (int implementedIndex = 0; implementedIndex < attr.cImplTypes; implementedIndex++) {
                        int href;
                        System.Runtime.InteropServices.ComTypes.IMPLTYPEFLAGS flags;
                        info.GetRefTypeOfImplType(implementedIndex, out href);
                        info.GetImplTypeFlags(implementedIndex, out flags);
                        ITypeInfo referenced = null;
                        try {
                            info.GetRefTypeInfo(href, out referenced);
                            implementedTypes.Add(D("index", implementedIndex, "href_type_id", href,
                                "flags", (int)flags, "type", Documentation(referenced, -1)));
                        } finally { if (referenced != null && Marshal.IsComObject(referenced)) Marshal.ReleaseComObject(referenced); }
                    }
                    types.Add(D("index", index, "name", typeDoc["name"], "documentation", typeDoc["documentation"],
                        "guid", attr.guid.ToString("D"), "kind", attr.typekind.ToString(), "flags", (short)attr.wTypeFlags,
                        "instance_size", attr.cbSizeInstance, "alignment", attr.cbAlignment,
                        "function_count", attr.cFuncs, "variable_count", attr.cVars, "implemented_type_count", attr.cImplTypes,
                        "alias_type", TypeDescription(info, attr.tdescAlias, 0), "functions", functions,
                        "variables", variables, "implemented_types", implementedTypes));
                    info.ReleaseTypeAttr(attrPointer);
                    attrPointer = IntPtr.Zero;
                } finally {
                    if (attrPointer != IntPtr.Zero) info.ReleaseTypeAttr(attrPointer);
                    if (Marshal.IsComObject(info)) Marshal.ReleaseComObject(info);
                }
            }
            return D("library", D("name", name, "documentation", text, "help_context", helpContext,
                    "help_file", helpFile, "guid", libraryAttr.guid.ToString("D"), "lcid", libraryAttr.lcid,
                    "system_kind", libraryAttr.syskind.ToString(), "major_version", libraryAttr.wMajorVerNum,
                    "minor_version", libraryAttr.wMinorVerNum, "flags", (short)libraryAttr.wLibFlags),
                "type_count", typeCount, "types", types,
                "extractor", "oleaut32!LoadTypeLibEx(REGKIND_NONE) + ITypeLib/ITypeInfo descriptors");
        } finally {
            if (libraryAttrPointer != IntPtr.Zero) library.ReleaseTLibAttr(libraryAttrPointer);
            if (library != null && Marshal.IsComObject(library)) Marshal.ReleaseComObject(library);
        }
    }
}
'@

Add-Type -TypeDefinition $extractorSource
$inputSources = @()
if ($PSCmdlet.ParameterSetName -eq 'List') {
    $sourceListDocument = Get-Content -Raw -LiteralPath $SourceListJson | ConvertFrom-Json
    if ($sourceListDocument -isnot [System.Array] -or $sourceListDocument.Count -eq 0) {
        throw 'SourceListJson must contain a non-empty JSON array of real file paths.'
    }
    foreach ($item in $sourceListDocument) {
        if ($item -isnot [string] -or [string]::IsNullOrWhiteSpace($item)) {
            throw 'Every SourceListJson array entry must be a non-empty string path.'
        }
        $inputSources += $item
    }
} else {
    $inputSources = @($SourcePath)
}
$resolvedSources = @()
foreach ($inputSource in $inputSources) {
    $resolved = Resolve-Path -LiteralPath $inputSource
    if ($resolved.Provider.Name -ne 'FileSystem') { throw "Source is not a filesystem path: $inputSource" }
    $resolvedSources += $resolved.Path
}
if ($resolvedSources.Count -eq 0) { throw 'At least one real type-library source is required.' }
$resolvedOut = [System.IO.Path]::GetFullPath($OutDir)
if (Test-Path -LiteralPath $resolvedOut) { throw "Output directory already exists; refusing overwrite: $resolvedOut" }
foreach ($source in $resolvedSources) {
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Source is not a file: $source" }
    $sourceRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $source)).TrimEnd([System.IO.Path]::DirectorySeparatorChar)
    $outputPrefix = $sourceRoot + [System.IO.Path]::DirectorySeparatorChar
    if ($resolvedOut.Equals($sourceRoot, [StringComparison]::OrdinalIgnoreCase) -or
        $resolvedOut.StartsWith($outputPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Output directory must be outside the source application directory.'
    }
}
New-Item -ItemType Directory -Path $resolvedOut | Out-Null
$fileRecords = @()
foreach ($source in $resolvedSources) {
    $raw = [System.IO.File]::ReadAllBytes($source)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $sourceHash = ([BitConverter]::ToString($sha.ComputeHash($raw))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    $metadata = [ComTypeLibraryExtractor]::Read($source)
    $baseName = [System.IO.Path]::GetFileName($source)
    $rawCopy = Join-Path $resolvedOut $baseName
    $jsonPath = Join-Path $resolvedOut ($baseName + '.typelib.json')
    if ((Test-Path -LiteralPath $rawCopy) -or (Test-Path -LiteralPath $jsonPath)) { throw "Output collision for $baseName" }
    [System.IO.File]::WriteAllBytes($rawCopy, $raw)
    $record = [ordered]@{
        source_path = $source
        source_size_bytes = $raw.Length
        source_sha256 = $sourceHash
        extracted_raw_copy = $rawCopy
        extracted_raw_copy_sha256 = $sourceHash
        metadata = $metadata
        limitations = @(
            'COM type-library metadata is extracted; no COM server is activated or invoked.',
            'Pointer/SAFEARRAY type descriptions retain nested descriptor metadata where available; constant VARIANT payloads and runtime behavior are not executed.',
            'This does not translate COM ABI, marshaling, or application behavior into Rust.'
        )
    }
    $json = $record | ConvertTo-Json -Depth 80
    [System.IO.File]::WriteAllText($jsonPath, $json + "`n", [System.Text.UTF8Encoding]::new($false))
    $checkRaw = [System.IO.File]::ReadAllBytes($rawCopy)
    $checkSha = [System.Security.Cryptography.SHA256]::Create()
    try { $copyHash = ([BitConverter]::ToString($checkSha.ComputeHash($checkRaw))).Replace('-', '').ToLowerInvariant() }
    finally { $checkSha.Dispose() }
    if ($copyHash -ne $sourceHash -or $checkRaw.Length -ne $raw.Length) { throw "Raw source copy mismatch: $source" }
    $checkJson = [System.IO.File]::ReadAllBytes($jsonPath)
    $jsonSha = [System.Security.Cryptography.SHA256]::Create()
    try { $indexHash = ([BitConverter]::ToString($jsonSha.ComputeHash($checkJson))).Replace('-', '').ToLowerInvariant() }
    finally { $jsonSha.Dispose() }
    $readback = [System.IO.File]::ReadAllText($jsonPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    if ($readback.source_sha256 -ne $sourceHash -or $readback.metadata.type_count -ne $metadata.type_count) {
        throw "Metadata index readback mismatch: $source"
    }
    $functionCount = 0
    $variableCount = 0
    foreach ($typeRecord in $metadata.types) { $functionCount += $typeRecord.function_count; $variableCount += $typeRecord.variable_count }
    $fileRecords += [pscustomobject]@{
        source = $source; source_size_bytes = $raw.Length; source_sha256 = $sourceHash
        raw_copy = $rawCopy; raw_copy_size_bytes = $checkRaw.Length; raw_copy_sha256 = $copyHash
        json = $jsonPath; json_size_bytes = $checkJson.Length; json_sha256 = $indexHash
        type_count = $metadata.type_count; function_count = $functionCount; variable_count = $variableCount
    }
}
$manifest = [ordered]@{
    schema = 'com-typelib-extraction-manifest-v1'
    generated_at_utc = [DateTime]::UtcNow.ToString('o')
    source_count = $resolvedSources.Count
    output_root = $resolvedOut
    files = $fileRecords
    semantic_equivalence = 'NOT_ESTABLISHED'
}
$manifestPath = Join-Path $resolvedOut 'manifest.json'
$manifest | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json | Out-Null
Write-Output (([ordered]@{ status = 'COM_TYPELIB_METADATA_EXTRACTED'; source_count = $resolvedSources.Count; files = $fileRecords; manifest = $manifestPath; semantic_equivalence = 'NOT_ESTABLISHED' } | ConvertTo-Json -Depth 20))
