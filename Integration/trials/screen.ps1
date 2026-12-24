# Trial A, only on a disposable Windows computer. screen.c says what it tries.
# The attacker is the session's own user without an administrator's rights, where a user's malware runs, or
# another user in the same session.
param([string]$Program, [ValidateSet('same', 'other')][string]$Attacker = 'same')
. "$PSScriptRoot\users.ps1"
$root = 'C:\ScreenTrial'
$tiny = 'SecretScreenTrial'
$user = 'screen-attacker'
$script:failures = 0

function Signal([string]$name) { New-Item -ItemType File -Force "$root\$name" | Out-Null }

New-Item -ItemType Directory $root | Out-Null
& icacls.exe $root /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
$out = 'C:\ScreenTrialOutput'
New-Item -ItemType Directory $out | Out-Null
Copy-Item $Program "$root\screen.exe"
Copy-Item "$PSScriptRoot\hello.ps1" $root

$credential = New-User $user
function Start-Attacker([string]$file, [string]$words) {
  if ($Attacker -eq 'other') { return Start-As $credential "$root\screen.exe" $words "$out\$file.txt" }
  $one = Start-Process "$root\screen.exe" "limited $words" -PassThru -WorkingDirectory $root `
    -RedirectStandardOutput "$out\$file.txt" -RedirectStandardError "$out\$file.txt-errors.txt"
  $null = $one.Handle
  $one
}

Write-Output '--- As the administrator'
& "$root\screen.exe" facts
Write-Output "--- As the attacker: $Attacker user"
$one = Start-Attacker 'facts' 'facts'
$null = $one.WaitForExit(20000)
Get-Content "$out\facts.txt", "$out\facts.txt-errors.txt"

Write-Output '--- Which rights the tiny service needs'
& sc.exe create $tiny binPath= "`"$root\screen.exe`" service" obj= LocalSystem | Out-Null
$works = $null
foreach ($rights in 'SeChangeNotifyPrivilege', 'SeTcbPrivilege', 'SeTcbPrivilege/SeAssignPrimaryTokenPrivilege',
  'SeTcbPrivilege/SeAssignPrimaryTokenPrivilege/SeIncreaseQuotaPrivilege') {
  & sc.exe privs $tiny $rights | Out-Null
  Remove-Item "$root\log.txt" -ErrorAction SilentlyContinue
  & sc.exe start $tiny | Out-Null
  $null = Until { (Get-Service $tiny).Status -eq 'Stopped' }
  Write-Output "with $rights"
  Get-Content "$root\log.txt" -ErrorAction SilentlyContinue | ForEach-Object { "        $_" }
  if ((Get-Content "$root\log.txt" -Raw) -match 'helper started') { $works = $rights; break }
}
if (-not $works) { throw 'No helper' }

function Attack([string]$phase) {
  if (-not (Until { Test-Path "$root\window-$phase.txt" })) { throw "No window in phase $phase" }
  Start-Sleep 1
  if ($phase -eq 'own') { $null = Until { (Get-Content "$root\log.txt" -Raw) -match 'after hello' } 120 }
  $one = Start-Attacker $phase "attack $phase"
  $null = Until { $one.HasExited -or ((Get-Content "$out\$phase.txt" -Raw -ErrorAction SilentlyContinue) -match 'ready') } 60
  Signal "type-$phase"
  if (-not $one.WaitForExit(60000)) { $one.Kill(); Write-Output 'FAILED  the attacker did not end'; $script:failures++ }
  Signal "end-$phase"
  Write-Output "--- Attack: $phase"
  # Some attacks do not even work without protection on some of these computers. The same attack then
  # proves nothing on the separate screen either, and is marked. If it works there, it still fails.
  foreach ($line in Get-Content "$out\$phase.txt", "$out\$phase.txt-errors.txt") {
    $what = if ($line -match '^(ok|FAILED) +(.*) \(') { $Matches[2] }
    if ($phase -eq 'control' -and $line -match '^FAILED' -and $what -in $unreliable) {
      $script:unproven += $what
      $line = $line -replace '^FAILED ', 'unsure '
    } elseif ($line -match '^FAILED') { $script:failures++ }
    elseif ($what -in $script:unproven) {
      $line = ($line -replace '^ok     ', 'unsure ') + ': proves nothing on this computer'
    }
    $line
  }
  $wanted = if ($Attacker -eq 'same') { 'is the user of this session, administrator 0' } else { 'is another user, administrator 0' }
  if (-not (Select-String -Quiet -SimpleMatch $wanted "$out\$phase.txt")) {
    Write-Output 'FAILED  this is not the attacker it should be'
    $script:failures++
  }
  if ($one.ExitCode -lt 0) { Write-Output "FAILED  the attacker crashed"; $script:failures++ }
}
$unreliable = 'copy the screen', 'copy the display', 'hook the keyboard', 'raw input', 'ask which keys are down'
$script:unproven = @()
Signal 'switch-back'
# Otherwise there is nothing of the helper's window to copy, and the control fails.
foreach ($i in 1..5) {
  $covering = Start-Process "$root\screen.exe" covering -PassThru -Wait
  if ($covering.ExitCode -eq 0) { break }
  $its = Get-Process -Id $covering.ExitCode
  Write-Output "Closing what covers the screen: $($its.ProcessName)"
  $its | Stop-Process -Force
  Start-Sleep 2
}
Attack 'control'
Attack 'own'
$null = Until { Test-Path "$root\done.txt" }

Write-Output '--- What the helper saw'
Get-Content "$root\log.txt"
Write-Output '--- Hello for the helper'
Get-Content "$root\hello.txt"

& sc.exe delete $tiny | Out-Null
Get-Process screen -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-LocalUser $user
if ($script:failures) { throw "$($script:failures) checks failed" }
$count = $script:unproven.Count
Write-Output "Nothing failed. $count attacks prove nothing on this computer$(if ($count) { ': ' + ($script:unproven -join ', ') })"
