# Lets the real winget install and remove the finished installers on a disposable Windows computer. It reads the
# files that would describe them in its catalogue, but takes the installers from this computer. So this does not show
# that Microsoft accepts them there. GitHub's computers with ARM have no winget, so there Windows installs directly.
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
    Check-Installed
    $reply = Winget "uninstall --manifest $work\local --silent --disable-interactivity"
    Result 'winget removes it' ($code -eq 0 -and (Gone)) $reply
  } finally { $site.Kill() }
}
if ($script:failures) { throw "$($script:failures) checks failed" }
Write-Output 'All checks passed.'
