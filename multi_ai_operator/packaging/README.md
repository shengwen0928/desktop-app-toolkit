# WGC borderless capture identity package

This sparse package gives the existing Win32 operator a package identity while keeping its binaries in the normal deployment directory. It declares `graphicsCaptureWithoutBorder`; the operator requests the Windows Borderless capture consent and sets `GraphicsCaptureSession.IsBorderRequired` to `false` only when Windows grants access. An unpackaged process skips the request and keeps the system capture indicator.

Build the identity package with:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build_sparse_identity_package.ps1 `
  -OutputPath D:\aiwcad-private\work\DesktopAppToolkit.MultiAiOperator.msix
```

The optional `-CertificateThumbprint` parameter signs the package with a matching code-signing certificate already in `Cert:\CurrentUser\My`. The build script does not create or trust certificates and does not register or install the package.

Registration requires a signed package and a certificate trusted by the current user. The `-ExternalLocation` must be the exact directory from which `MultiAiOperator.exe` is launched. Windows then shows its Borderless capture consent. If the user denies access, capture continues with the normal system indicator. To reverse registration, stop the operator and run `Get-AppxPackage DesktopAppToolkit.MultiAiOperator | Remove-AppxPackage`; remove the signing certificate from `Cert:\CurrentUser\TrustedPeople` only if it was added solely for this development package.

The current repository build has not been registered as a package. The running operator remains the existing unpackaged process, so this source change alone does not remove its yellow capture indicator.

## Overlay Z-order and Windows security boundary

The operator keeps `uiAccess="false"` and reapplies `HWND_TOPMOST` on its 16 ms paint timer. This can keep the overlay above ordinary windows on the same interactive desktop, but it does not cross UIPI integrity boundaries or the UAC secure desktop. UIAccess was evaluated and rejected for this operator: [Microsoft documents it for assistive technology scenarios](https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-securityoverview) and advises against using it only to appear above other applications. It would also require the package's restricted `uiAccess` capability, a valid signature, and a secure installation location. Do not enable UIAccess or weaken UAC/UIPI for this toolkit; record a protected prompt as an OS boundary instead.
