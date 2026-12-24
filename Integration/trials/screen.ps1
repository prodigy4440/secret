# Trial A, only on a disposable Windows computer. screen.c says what it tries.
param([string]$Program)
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
  Start-As $credential "$root\screen.exe" $words "$out\$file.txt"
}

Write-Output '--- As the administrator'
& "$root\screen.exe" facts
Write-Output '--- As the normal user'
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
  $attacker = Start-Attacker $phase "attack $phase"
  $null = Until { $attacker.HasExited -or ((Get-Content "$out\$phase.txt" -Raw -ErrorAction SilentlyContinue) -match 'ready') } 60
  Signal "type-$phase"
  if (-not $attacker.WaitForExit(60000)) { $attacker.Kill(); Write-Output 'FAILED  the attacker did not end' }
  Signal "end-$phase"
  Write-Output "--- Attack: $phase"
  Get-Content "$out\$phase.txt", "$out\$phase.txt-errors.txt"
  $script:failures += $attacker.ExitCode
}
Signal 'switch-back'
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
