# Shows where the C++ libraries of Microsoft come from that Swift's libraries need, and in which version. Their terms
# allow passing on only the unchanged files of Visual Studio's own folder for that.
$ErrorActionPreference = 'Stop'
$swift = Split-Path (Get-Command swiftCore.dll).Source
$studio = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath
$kind = if ((Get-CimInstance Win32_Processor | Select-Object -First 1).Architecture -eq 12) { 'arm64' } else { 'x64' }
"Swift: $swift"
foreach ($name in 'msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll') {
  $places = @("$swift\$name", "$env:SystemRoot\System32\$name") + @(Get-ChildItem "$studio\VC\Redist\MSVC\*\$kind\Microsoft.VC*.CRT\$name" | ForEach-Object FullName)
  foreach ($file in $places) {
    if (-not (Test-Path $file)) { "$name is not at $file"; continue }
    $signature = Get-AuthenticodeSignature $file
    '{0} {1} {2} {3}, {4}' -f (Get-FileHash $file).Hash.Substring(0, 16), (Get-Item $file).VersionInfo.FileVersion, $file, $signature.Status, ($signature.SignerCertificate.Subject -split ',')[0]
  }
}
