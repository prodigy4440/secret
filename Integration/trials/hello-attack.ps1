# Trial B on GitHub's computers, which have no Hello and no security key: Windows still asks for one.
. "$PSScriptRoot\users.ps1"
$root = 'C:\HelloTrial'
New-Item -ItemType Directory $root, "$root-out" | Out-Null
Copy-Item "$PSScriptRoot\hello.ps1" $root
$shell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$words = "-NoProfile -ExecutionPolicy Bypass -File $root\hello.ps1"
$credential = New-User 'hello-attacker'

Write-Output '--- As this user'
$asking = Start-Process $shell -PassThru -ArgumentList "$words -Part prompt -Seconds 25" -RedirectStandardOutput "$root-out\prompt.txt"
$null = $asking.Handle
$null = Until { (Get-Content "$root-out\prompt.txt" -Raw) -match 'asking for a security key' -or $asking.HasExited } 120
Write-Output '--- Another normal program beside it'
$attacker = Start-As $credential $shell "$words -Part press -Seconds 15" "$root-out\press.txt"
if (-not $attacker.WaitForExit(60000)) { $attacker.Kill(); 'The attacker did not end' }
Get-Content "$root-out\press.txt", "$root-out\press.txt-errors.txt"
if (-not $asking.WaitForExit(60000)) { $asking.Kill(); 'The question did not end' }
Write-Output '--- What the asking program got'
Get-Content "$root-out\prompt.txt"
Write-Output '--- The same attacks by an administrator, to see that they work at all'
$asking = Start-Process $shell -PassThru -ArgumentList "$words -Part prompt -Seconds 25" -RedirectStandardOutput "$root-out\prompt2.txt"
$null = $asking.Handle
$null = Until { (Get-Content "$root-out\prompt2.txt" -Raw) -match 'asking for a security key' -or $asking.HasExited } 120
& $shell -NoProfile -ExecutionPolicy Bypass -File $root\hello.ps1 -Part press -Seconds 15
$null = $asking.WaitForExit(60000)
Get-Content "$root-out\prompt2.txt" -Tail 2
Write-Output '--- As a normal user'
$one = Start-As $credential $shell "$words -Part prompt -Seconds 5" "$root-out\user.txt"
if (-not $one.WaitForExit(90000)) { $one.Kill(); 'It did not end' }
Get-Content "$root-out\user.txt", "$root-out\user.txt-errors.txt"
Write-Output '--- On a separate desktop'
$one = Start-Process $shell -PassThru -ArgumentList "$words -Part desktop" -RedirectStandardOutput "$root-out\desktop.txt" -RedirectStandardError "$root-out\desktop-errors.txt"
$null = $one.Handle
if (-not $one.WaitForExit(60000)) { $one.Kill(); 'It did not end' }
Get-Content "$root-out\desktop.txt", "$root-out\desktop-errors.txt"
Remove-LocalUser 'hello-attacker'
exit 0
