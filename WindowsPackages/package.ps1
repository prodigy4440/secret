# Makes the installer from finished programs, which have to run here. Publishes nothing.
param([string]$Programs, [string]$Output)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$bytes = [IO.File]::ReadAllBytes("$Programs\secret.exe")
$architecture = switch ([BitConverter]::ToUInt16($bytes, [BitConverter]::ToInt32($bytes, 60) + 4)) {
  0x8664 { 'x64' }
  0xAA64 { 'Arm64' }
  default { throw 'secret.exe is not a program for Intel or ARM' }
}
$version = (& "$Programs\secret.exe" --version) -replace '^secret '
$folder = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid())
$null = New-Item -ItemType Directory $folder
Copy-Item "$Programs\secret.exe", "$Programs\secret-screen.exe", "$root\LICENSE", "$root\skills\secret\SKILL.md" $folder

# Each library of Swift that a program needs, and what that one needs. All others have to be part of Windows,
# because a computer without Swift or Visual Studio does not have them.
$swift = Split-Path (Get-Command swiftCore.dll).Source
$where = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -find 'VC\Tools\MSVC\**\dumpbin.exe'
$dumpbin = $where | Where-Object { $_ -match "Host$architecture\\$architecture\\" } | Select-Object -Last 1
$left = [Collections.Generic.Queue[string]]@("$folder\secret.exe", "$folder\secret-screen.exe")
$missing = @{}
while ($left.Count) {
  $one = $left.Dequeue()
  $names = & $dumpbin /nologo /dependents $one | Where-Object { $_ -match '^\s+(\S+\.dll)$' } | ForEach-Object { $_.Trim() }
  if (-not $names) { throw "$one needs nothing, which cannot be right" }
  foreach ($name in $names) {
    $system = "$env:SystemRoot\System32\$name"
    if ((Test-Path "$folder\$name") -or $name -match '^(api|ext)-ms-') { continue }
    if (Test-Path "$swift\$name") {
      Copy-Item "$swift\$name" $folder
      $left.Enqueue("$folder\$name")
    } elseif (-not (Test-Path $system) -or (Get-Item $system).VersionInfo.ProductName -notmatch 'Windows.*Operating System') { $missing[$name] = Split-Path -Leaf $one }
  }
}
foreach ($name in $missing.Keys) { Write-Warning "$($missing[$name]) needs $name, which is not part of Windows" }
$null = New-Item -ItemType Directory -Force $Output
$file = "$((Resolve-Path $Output).Path)\secret-$version-windows-$($architecture.ToLower()).msi"
& "$PSScriptRoot\msi.ps1" -Folder $folder -Name secret -Version $version -Architecture $architecture `
  -Family '{0C0C64F1-6B53-4C7E-9A39-6B8E0D1E6A52}' -Program secret.exe -After 'service package-install' `
  -Before 'service package-remove' -Undo 'service package-undo' -Output $file `
  -OnArm 'This is the installer for Intel and AMD processors. This computer has an ARM processor. Please use the file whose name ends with arm64.msi.'
Get-ChildItem $folder | ForEach-Object { '{0,10} {1}' -f $_.Length, $_.Name } | Out-Host
Remove-Item -Recurse -Force $folder
"$file ($((Get-Item $file).Length) bytes)" | Out-Host
