# Trial A, only on a disposable Windows computer. screen.c says what it tries.
param([string]$Program)
$ErrorActionPreference = 'Stop'
if (-not $env:CI) { throw 'This changes the computer. Run it only on a disposable one' }
$root = 'C:\ScreenTrial'
$tiny = 'SecretScreenTrial'
$user = 'screen-attacker'
$script:failures = 0

function Until([scriptblock]$condition, [int]$seconds = 30) {
  $end = (Get-Date).AddSeconds($seconds)
  while (-not (& $condition)) {
    if ((Get-Date) -gt $end) { return $false }
    Start-Sleep -Milliseconds 50
  }
  $true
}
function Signal([string]$name) { New-Item -ItemType File -Force "$root\$name" | Out-Null }

New-Item -ItemType Directory $root | Out-Null
& icacls.exe $root /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
$out = 'C:\ScreenTrialOutput'
New-Item -ItemType Directory $out | Out-Null
Copy-Item $Program "$root\screen.exe"

$random = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
$password = New-Object Security.SecureString
foreach ($c in ('aA1!' + [Convert]::ToBase64String($random)).ToCharArray()) { $password.AppendChar($c) }
New-LocalUser $user -Password $password | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
$credential = New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\$user", $password)
function Start-As([string]$file, [string]$words) {
  $one = Start-Process "$root\screen.exe" -Credential $credential -PassThru -WorkingDirectory $root -ArgumentList $words `
    -RedirectStandardOutput "$out\$file.txt" -RedirectStandardError "$out\$file-errors.txt"
  $null = $one.Handle
  $one
}

Write-Output '--- As the administrator'
& "$root\screen.exe" facts
Write-Output '--- As the normal user'
$one = Start-As 'facts' 'facts'
$null = $one.WaitForExit(20000)
Get-Content "$out\facts.txt", "$out\facts-errors.txt"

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
  $attacker = Start-As $phase "attack $phase"
  $null = Until { $attacker.HasExited -or ((Get-Content "$out\$phase.txt" -Raw -ErrorAction SilentlyContinue) -match 'ready') } 60
  Signal "type-$phase"
  if (-not $attacker.WaitForExit(60000)) { $attacker.Kill(); Write-Output 'FAILED  the attacker did not end' }
  Signal "end-$phase"
  Write-Output "--- Attack: $phase"
  Get-Content "$out\$phase.txt", "$out\$phase-errors.txt"
  $script:failures += $attacker.ExitCode
}
Signal 'switch-back'
Attack 'control'
Attack 'own'
$null = Until { Test-Path "$root\done.txt" }
Write-Output '--- What the helper saw'
Get-Content "$root\log.txt"

& sc.exe delete $tiny | Out-Null
Get-Process screen -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-LocalUser $user
if ($script:failures) { throw "$($script:failures) checks failed" }
