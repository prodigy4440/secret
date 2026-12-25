# Checks WindowsPackages/msi.ps1. Installs, updates, breaks and removes made-up versions.
# Changes the computer, so only on a disposable one.
$ErrorActionPreference = 'Stop'
if (-not $env:CI) { throw 'Run this only on a disposable computer' }
$failures = 0
function Result([string]$name, [bool]$good, [string]$note) {
  if (-not $good) { $script:failures++ }
  Write-Output ('{0} {1}{2}' -f $(if ($good) { 'ok     ' } else { 'FAILED ' }), $name, $(if ($note) { " ($note)" }))
}
$name = 'msi-trial'
$place = "$env:ProgramFiles\$name"
# The commands write what they did here. Without spaces, because they are for cmd.
$told = "$env:ProgramData\$name.log"
$stop = "$env:ProgramData\$name.stop"
$work = "$env:SystemDrive\$name"
$null = New-Item -ItemType Directory $work
$here = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'Arm64' } else { 'x64' }
$other = if ($here -eq 'x64') { 'Arm64' } else { 'x64' }
$family = '{6B0C1B0E-3B5E-4C53-9B53-0C6F8A1D7E11}'

# `$files` is a table with a name and what is in it, or where it comes from.
function Make([string]$label, [string]$version, [string]$architecture, $files, [string]$end = '') {
  $folder = "$work\$label"
  $null = New-Item -ItemType Directory $folder
  foreach ($one in $files.Keys) {
    if ($files[$one] -like '?:\*') { Copy-Item $files[$one] "$folder\$one" } else { Set-Content -Encoding ASCII "$folder\$one" $files[$one] }
  }
  # Stands in for the program that does the rest.
  Copy-Item "$env:SystemRoot\System32\cmd.exe" "$folder\tool.exe"
  & "$PSScriptRoot\..\WindowsPackages\msi.ps1" -Folder $folder -Name $name -Version $version -Architecture $architecture -Family $family `
    -Program 'tool.exe' -Output "$work\$label.msi" -After "/d /c echo after $label>>$told&whoami>>$told$end" `
    -Before "/d /c (if exist $stop exit 3)&echo before $label>>$told" -Undo "/d /c echo undo $label>>$told"
}
# What Windows' installer says, and what the commands wrote.
function Msi([string]$arguments) {
  Remove-Item $told -ErrorAction SilentlyContinue
  $one = Start-Process msiexec.exe "$arguments /qn /norestart /l*v $work\log.txt" -PassThru -Wait
  $script:code = $one.ExitCode
  $script:did = if (Test-Path $told) { (Get-Content $told | ForEach-Object { $_.Trim() }) -join ', ' } else { '' }
  "exit $($script:code); commands: $($script:did)"
}
function Has([string]$label) {
  $there = @(Get-ChildItem "$place\package" -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name) $((Get-FileHash $_.FullName).Hash)" }) -join '|'
  $there -eq (@(Get-ChildItem "$work\$label" | ForEach-Object { "$($_.Name) $((Get-FileHash $_.FullName).Hash)" }) -join '|')
}
# The versions that Windows' settings show.
function Shown { @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName -eq $name | ForEach-Object { $_.DisplayVersion }) -join ', ' }
function Why { Select-String -Path "$work\log.txt" -Pattern 'return value 3|Error \d{4}|Note: 1: (?!2205|2228)' | Select-Object -First 12 | ForEach-Object { "    $($_.Line)" } }

$system = "$env:SystemRoot\System32"
# `lower.dll` has a lower version in the newer one, which Windows' installer would otherwise skip.
$first = @{ 'same.txt' = 'the same'; 'changed.txt' = 'one'; 'gone.txt' = 'only in the first'; 'lower.dll' = "$system\version.dll" }
$second = @{ 'same.txt' = 'the same'; 'changed.txt' = 'two'; 'new.txt' = 'only in the second'; 'lower.dll' = "$system\msvcrt.dll" }
Make 'first' '1.0.0' $here $first
Make 'broken' '2.0.0' $here $second '&exit 3'
Make 'second' '2.0.1' $here $second
Make 'other' '1.0.0' $other $first
foreach ($one in 'first', 'second') { "$one lower.dll: $((Get-Item "$work\$one\lower.dll").VersionInfo.FileVersionRaw)" }
Get-ChildItem "$work\*.msi" | ForEach-Object { "$($_.Name): $($_.Length) bytes" }
$before = (Get-Item "$work\first\lower.dll").VersionInfo.FileVersionRaw
Result 'the second version has a file with a lower version' ($before -gt (Get-Item "$work\second\lower.dll").VersionInfo.FileVersionRaw) ''

$reply = Msi "/i $work\other.msi"
if ($here -eq 'x64') {
  Result "an installer for $other is refused" ($code -eq 1633 -and -not (Test-Path $place)) $reply
} else {
  # This computer also runs programs for x64, so Windows itself would allow it.
  $why = (Select-String -Path "$work\log.txt" -Pattern 'not for ARM').Count
  Result 'an installer for x64 is refused, with a reason' ($code -eq 1603 -and $why -gt 0 -and -not $did -and -not (Test-Path $place) -and -not (Shown)) $reply
}
$reply = Msi "/i $work\broken.msi"
Result 'a first installation that fails leaves nothing' ($code -eq 1603 -and -not (Test-Path $place) -and -not (Shown)) $reply
Result 'after it was undone' ($did -match '^after broken, nt authority\\system, undo broken$') $did
$reply = Msi "/i $work\first.msi"
Result 'it installs' ($code -eq 0 -and (Has 'first')) $reply
if ($code -ne 0) { Why }
Result 'and its command runs once, as the system' ($did -eq 'after first, nt authority\system') $did
Result 'Windows shows it' ((Shown) -eq '1.0.0') (Shown)

$reply = Msi "/i $work\broken.msi"
Result 'an update that fails is taken back' ($code -eq 1603 -and (Has 'first') -and (Shown) -eq '1.0.0') "$reply; shown: $(Shown)"
Result 'without the command for removing' ($did -match 'after broken.*undo broken' -and $did -notmatch 'before') $did
$reply = Msi "/i $work\second.msi"
Result 'an update' ($code -eq 0 -and (Has 'second') -and (Shown) -eq '2.0.1') "$reply; shown: $(Shown)"
if ($code -ne 0) { Why }
Result 'also without it' ($did -eq 'after second, nt authority\system') $did
$reply = Msi "/i $work\first.msi"
Result 'an earlier version is refused' ($code -eq 1603 -and (Has 'second') -and (Shown) -eq '2.0.1' -and -not $did) $reply

Remove-Item "$place\package\same.txt"
Set-Content -Encoding ASCII "$place\package\changed.txt" 'damaged'
$reply = Msi "/fa $work\second.msi"
Result 'a repair' ($code -eq 0 -and (Has 'second') -and $did -match 'after second') $reply

Set-Content $stop ''
$reply = Msi "/x $work\second.msi"
Result 'removing stops if its command fails' ($code -eq 1603 -and (Has 'second') -and (Shown) -eq '2.0.1') $reply
Remove-Item $stop
$reply = Msi "/x $work\second.msi"
Result 'it is removed' ($code -eq 0 -and -not (Test-Path $place) -and -not (Shown)) $reply
if ($code -ne 0) { Why }
Result 'and its command ran before' ($did -eq 'before second') $did
if ($failures) { throw "$failures checks failed" }
Write-Output 'All checks passed.'
