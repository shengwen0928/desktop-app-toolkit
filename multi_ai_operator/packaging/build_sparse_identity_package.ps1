param(
    [Parameter(Mandatory = $true)]
    [string]$OutputPath,
    [string]$CertificateThumbprint
)

$ErrorActionPreference = 'Stop'
$manifestPath = Join-Path $PSScriptRoot 'AppxManifest.xml'
$sdkBin = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\10.0.26100.0\x64'
$makeAppx = Join-Path $sdkBin 'makeappx.exe'
$signTool = Join-Path $sdkBin 'signtool.exe'
if (-not (Test-Path -LiteralPath $makeAppx)) { throw "MakeAppx.exe not found: $makeAppx" }

$outputDirectory = Split-Path -Parent ([System.IO.Path]::GetFullPath($OutputPath))
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
$stagingDirectory = Join-Path ([System.IO.Path]::GetTempPath()) ("DesktopAppToolkitIdentity-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $stagingDirectory 'Assets') -Force | Out-Null
Copy-Item -LiteralPath $manifestPath -Destination (Join-Path $stagingDirectory 'AppxManifest.xml')

Add-Type -AssemblyName System.Drawing
function New-OperatorLogo([int]$Size, [string]$Path) {
    $bitmap = [System.Drawing.Bitmap]::new($Size, $Size)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $scale = $Size / 76.0
        $shape = [System.Drawing.Drawing2D.GraphicsPath]::new()
        try {
            $shape.AddPolygon([System.Drawing.PointF[]]@(
                [System.Drawing.PointF]::new(2 * $scale, 2 * $scale),
                [System.Drawing.PointF]::new(74 * $scale, 59 * $scale),
                [System.Drawing.PointF]::new(23 * $scale, 53 * $scale),
                [System.Drawing.PointF]::new(2 * $scale, 89 * $scale)
            ))
            $fill = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(255, 8, 10, 12))
            $stroke = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(255, 54, 139, 255), [Math]::Max(1, 3 * $scale))
            try {
                $graphics.FillPath($fill, $shape)
                $graphics.DrawPath($stroke, $shape)
            }
            finally { $fill.Dispose(); $stroke.Dispose() }
        }
        finally { $shape.Dispose() }
        $bitmap.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
    }
    finally { $graphics.Dispose(); $bitmap.Dispose() }
}

try {
    New-OperatorLogo 50 (Join-Path $stagingDirectory 'Assets\StoreLogo.png')
    New-OperatorLogo 150 (Join-Path $stagingDirectory 'Assets\Square150x150Logo.png')
    New-OperatorLogo 44 (Join-Path $stagingDirectory 'Assets\Square44x44Logo.png')
    & $makeAppx pack /o /d $stagingDirectory /nv /p ([System.IO.Path]::GetFullPath($OutputPath))
    if ($LASTEXITCODE -ne 0) { throw "MakeAppx failed with exit code $LASTEXITCODE." }

    if ($CertificateThumbprint) {
        $certificate = Get-Item -LiteralPath ("Cert:\CurrentUser\My\" + $CertificateThumbprint)
        if ($certificate.Subject -ne 'CN=DesktopAppToolkit Local Development') {
            throw 'Signing certificate subject does not match the package publisher.'
        }
        if (-not (Test-Path -LiteralPath $signTool)) { throw "SignTool.exe not found: $signTool" }
        & $signTool sign /fd SHA256 /s My /sha1 $CertificateThumbprint ([System.IO.Path]::GetFullPath($OutputPath))
        if ($LASTEXITCODE -ne 0) { throw "SignTool failed with exit code $LASTEXITCODE." }
    }
}
finally {
    Remove-Item -LiteralPath $stagingDirectory -Recurse -Force -ErrorAction SilentlyContinue
}
