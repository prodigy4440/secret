# Installs and removes the finished installers on a disposable Windows computer, with and without the C++ libraries
# of Microsoft that they need. Never installs those libraries, because that means to accept Microsoft's terms.
# Where winget is, it installs. It reads the files that would describe secret in its catalogue, but takes the
# installers from this computer. So this does not show that Microsoft accepts them there. GitHub's computers with
# ARM have no winget.
# Packages has the installers for Intel and for ARM.
param([string]$Packages)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\windows-tools.ps1"
if (-not $env:CI) { throw 'This changes the computer. Run it only on a disposable one' }
$place = "$env:ProgramFiles\secret"
$services = 'SecretScreen', 'SecretWeb', 'SecretVault'
$kind = if ((Get-CimInstance Win32_Processor | Select-Object -First 1).Architecture -eq 12) { 'arm64' } else { 'x64' }
$work = "$env:TEMP\winget-check"
function Winget([string]$arguments) {
  $ErrorActionPreference = 'Continue'
  # Without the lines that only show progress.
  $reply = (& winget.exe ($arguments -split ' ') 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '\w' -and $_ -notmatch '%$|[KM]B$' }) -join "`n"
  $script:code = $LASTEXITCODE
  $reply
}
function Gone { -not (Get-Service $services -ErrorAction SilentlyContinue) -and -not (Test-Path $place) }

function Check-Installed {
  $reply = if (Test-Path "$place\bin\secret.exe") { (& "$place\bin\secret.exe" service status) -join "`n" }
  Result 'the service runs' ($reply -match 'The service is running' -and @(Get-Service $services | Where-Object Status -eq 'Running').Count -eq 3) $reply
  # The one for Intel would run on ARM too, only worse.
  $bytes = [IO.File]::ReadAllBytes("$place\bin\secret.exe")
  $machine = [BitConverter]::ToUInt16($bytes, [BitConverter]::ToInt32($bytes, 60) + 4)
  Result 'it is the one for this processor' ($machine -eq $(if ($kind -eq 'arm64') { 0xAA64 } else { 0x8664 })) ('{0:X4}' -f $machine)
}
function Msi([string]$arguments) {
  (Start-Process msiexec.exe "$arguments /qn /norestart /l*v $work\msi.txt" -PassThru -Wait).ExitCode
}
function Package([string]$kind) { (Get-Item "$Packages\*-$kind.msi").FullName }

"$((Get-CimInstance Win32_OperatingSystem).Caption), $kind"
& "$PSScriptRoot\..\WindowsPackages\winget.ps1" -Packages $Packages -Output "$work\public"
Get-ChildItem "$work\public" | ForEach-Object { "--- $($_.Name)"; Get-Content $_.FullName }
Result 'secret is not here yet' (Gone) ''

if ($kind -eq 'arm64') {
  $exit = Msi "/i $(Package 'x64')"
  $said = (Get-Content "$work\msi.txt" -Raw) -match 'ends with arm64\.msi'
  Result 'the installer for Intel refuses here, and names the right one' ($exit -eq 1603 -and $said -and (Gone)) "exit $exit"
}
if ($kind -eq 'arm64' -and -not (Get-Command winget.exe -ErrorAction SilentlyContinue)) {
  Write-Output 'unsure  winget chooses the installer for ARM: winget is not on this computer'
  Write-Output '::warning title=Not verified on Windows::This run does not show that winget chooses the installer for ARM.'
  $exit = Msi "/i $(Package 'arm64')"
  Result 'Windows installs it' ($exit -eq 0) "exit $exit"
  Check-Installed
  $exit = Msi "/x $(Package 'arm64')"
  Result 'Windows removes it' ($exit -eq 0 -and (Gone)) "exit $exit"
} else {
  "winget $(Winget '--version')"
  # Otherwise winget would install the libraries itself.
  $reply = Winget "list --id Microsoft.VCRedist.2015+.$kind --exact --source winget --disable-interactivity"
  if ($code -ne 0) { throw "The C++ libraries are not here: $reply" }
  $reply
  $reply = Winget "validate --manifest $work\public --disable-interactivity"
  Result 'winget accepts what the files say' ($code -eq 0) $reply
  # The Microsoft Store has terms that somebody must accept first. Nothing here needs it.
  $null = Winget 'source remove --name msstore'
  $null = Winget 'settings --enable LocalManifestFiles'
  $site = Start-Process python -ArgumentList '-m http.server 8123 --bind 127.0.0.1' -WorkingDirectory $Packages -PassThru -WindowStyle Hidden
  try {
    & "$PSScriptRoot\..\WindowsPackages\winget.ps1" -Packages $Packages -Output "$work\local" -Site 'http://127.0.0.1:8123'
    $reply = Winget "install --manifest $work\local --silent --disable-interactivity"
    Result 'winget installs it' ($code -eq 0) $reply
    Result 'and nothing else' ($reply -notmatch 'vc_?redist\S*\.exe') ''
    Check-Installed
    $reply = Winget "uninstall --manifest $work\local --silent --disable-interactivity"
    Result 'winget removes it' ($code -eq 0 -and (Gone)) $reply
  } finally { $site.Kill() }
}

Write-Output '--- Without the C++ libraries'
$system = "$env:SystemRoot\System32"
$libraries = 'msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll'
function Refuses([string]$name) {
  $exit = Msi "/i $(Package $kind)"
  $said = (Get-Content "$work\msi.txt" -Raw) -match "needs the Microsoft Visual C\+\+ Redistributable, version 14\.\d+ or newer\. Please install it from https://aka\.ms/vc14/vc_redist\.$kind\.exe"
  Result $name ($exit -eq 1603 -and $said -and (Gone) -and -not (Test-Path $data)) "exit $exit, $(if ($said) { 'names the download' } else { 'names no download' })"
}
$null = New-Item -ItemType Directory "$work\libraries"
$libraries | ForEach-Object { Copy-Item "$system\$_" "$work\libraries" }
if (Test-Path $data) { Remove-Item -Recurse -Force $data }
foreach ($one in Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{*' | Where-Object DisplayName -match '^Microsoft Visual C\+\+ .*(Minimum|Additional) Runtime') {
  "removing $($one.DisplayName): exit $(Msi "/x $($one.PSChildName)")"
}
foreach ($one in $libraries | Where-Object { Test-Path "$system\$_" }) {
  "still here, so it is moved away: $one"
  & takeown.exe /f "$system\$one" /a | Out-Null
  & icacls.exe "$system\$one" /grant '*S-1-5-32-544:F' | Out-Null
  Move-Item "$system\$one" "$system\$one.away"
}
Result 'they are not here' (-not ($libraries | Where-Object { Test-Path "$system\$_" })) ''
# From here on only those that secret needs. The last one is about errors on x64, and nothing for ARM uses it. That
# it is not missed shows below, where secret has to run with just these.
if ($kind -eq 'arm64') { $libraries = 'msvcp140.dll', 'vcruntime140.dll' }
Refuses 'it does not install, and says what to do'
foreach ($one in $libraries) {
  $libraries | Where-Object { $_ -ne $one } | ForEach-Object { Copy-Item "$work\libraries\$_" $system }
  Refuses "nor without $one alone"
  $libraries | Where-Object { $_ -ne $one } | ForEach-Object { Remove-Item "$system\$_" }
}
$studio = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath
$old = @(Get-Item "$studio\VC\Redist\MSVC\14.[0-3]*\$kind\Microsoft.VC*.CRT")
if ($old) {
  $libraries | ForEach-Object { Copy-Item "$($old[0].FullName)\$_" $system }
  Refuses "nor with version $((Get-Item "$system\msvcp140.dll").VersionInfo.FileVersionRaw)"
} else {
  Write-Output 'unsure  it refuses an old version: this computer has none'
}
# So that nothing else was the reason, and nothing else is needed.
$libraries | ForEach-Object { Copy-Item -Force "$work\libraries\$_" $system }
$exit = Msi "/i $(Package $kind)"
$there = @(Get-ChildItem "$system\msvcp140*.dll", "$system\vcruntime140*.dll").Name
Result "with only $($libraries -join ', ') of version $((Get-Item "$system\msvcp140.dll").VersionInfo.FileVersionRaw) it installs" ($exit -eq 0) "exit $exit; there: $($there -join ', ')"
Check-Installed
$exit = Msi "/x $(Package $kind)"
Result 'and it is removed' ($exit -eq 0 -and (Gone)) "exit $exit"
if ($script:failures) { throw "$($script:failures) checks failed" }
Write-Output 'All checks passed.'
