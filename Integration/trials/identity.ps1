# Only on a disposable Windows computer. identity.c says what it tries. Only prints what
# happened, so a green run says nothing by itself.
param([string]$Program)
. "$PSScriptRoot\users.ps1"
$root = 'C:\IdentityTrial'
New-Item -ItemType Directory $root, "$root-out" | Out-Null
Copy-Item $Program "$root\identity.exe"
$program = "$root\identity.exe"
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$policy = Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
Write-Output "User Account Control: $($policy.EnableLUA), asks administrators: $($policy.ConsentPromptBehaviorAdmin)"
Write-Output "The other user is $($me.User.Value -replace '.*-')"
$server = Start-As (New-User 'trial-server') $program "server $($me.User.Value)" "$root-out\server.txt"
$null = Until { (Get-Content "$root-out\server.txt" -Raw) -match 'serving' }
$attacker = Start-As (New-User 'trial-attacker') $program "attack $env:USERNAME" "$root-out\attack.txt"
$null = Until { (Get-Content "$root-out\attack.txt" -Raw) -match 'trap' }
& $program visit
if (-not $attacker.WaitForExit(30000)) { $attacker.Kill(); 'The attacker did not end' }
Get-Content "$root-out\attack.txt", "$root-out\attack.txt-errors.txt", "$root-out\server.txt-errors.txt"
$server.Kill()
Remove-LocalUser trial-server
Remove-LocalUser trial-attacker
exit 0
