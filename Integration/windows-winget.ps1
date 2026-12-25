# Lets the real winget install and remove the finished installers on a disposable Windows computer. It reads the
# files that would describe them in its catalogue, but takes the installers from this computer. So this does not show
# that Microsoft accepts them there.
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

"winget $(Winget '--version') on $((Get-CimInstance Win32_OperatingSystem).Caption), $kind"
& "$PSScriptRoot\..\WindowsPackages\winget.ps1" -Packages $Packages -Output "$work\public"
Get-ChildItem "$work\public" | ForEach-Object { "--- $($_.Name)"; Get-Content $_.FullName }
$reply = Winget "validate --manifest $work\public --disable-interactivity"
Result 'winget accepts what the files say' ($code -eq 0) $reply

$site = Start-Process python -ArgumentList '-m http.server 8123 --bind 127.0.0.1' -WorkingDirectory $Packages -PassThru -WindowStyle Hidden
try {
  & "$PSScriptRoot\..\WindowsPackages\winget.ps1" -Packages $Packages -Output "$work\local" -Site 'http://127.0.0.1:8123'
  $null = Winget 'settings --enable LocalManifestFiles'
  Result 'secret is not here yet' (Gone) ''
  $reply = Winget "install --manifest $work\local --silent --accept-package-agreements --accept-source-agreements --disable-interactivity"
  Result 'winget installs it' ($code -eq 0) $reply
  $reply = if (Test-Path "$place\bin\secret.exe") { (& "$place\bin\secret.exe" service status) -join "`n" }
  Result 'the service runs' ($reply -match 'The service is running' -and @(Get-Service $services | Where-Object Status -eq 'Running').Count -eq 3) $reply
  # The one for Intel would run on ARM too, only worse.
  $bytes = [IO.File]::ReadAllBytes("$place\bin\secret.exe")
  $machine = [BitConverter]::ToUInt16($bytes, [BitConverter]::ToInt32($bytes, 60) + 4)
  Result 'winget chose the one for this processor' ($machine -eq $(if ($kind -eq 'arm64') { 0xAA64 } else { 0x8664 })) ('{0:X4}' -f $machine)
  $reply = Winget "uninstall --manifest $work\local --silent --accept-source-agreements --disable-interactivity"
  Result 'winget removes it' ($code -eq 0 -and (Gone)) $reply
} finally { $site.Kill() }

if ($kind -eq 'arm64') {
  $one = Start-Process msiexec.exe "/i $((Get-Item "$Packages\*-x64.msi").FullName) /qn /norestart /l*v $work\msi.txt" -PassThru -Wait
  $said = (Get-Content "$work\msi.txt" -Raw) -match 'ends with arm64\.msi'
  Result 'the real installer for Intel refuses here, and names the right one' ($one.ExitCode -eq 1603 -and $said -and (Gone)) "exit $($one.ExitCode)"
}
if ($script:failures) { throw "$($script:failures) checks failed" }
Write-Output 'All checks passed.'
