# Trial B on GitHub's computers, which have no Hello and no security key: Windows still asks for one. Only prints what
# happened, so a green run says nothing by itself.
. "$PSScriptRoot\users.ps1"
$root = 'C:\HelloTrial'
New-Item -ItemType Directory $root, "$root-out" | Out-Null
Copy-Item "$PSScriptRoot\hello.ps1" $root
$shell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$words = "-NoProfile -ExecutionPolicy Bypass -File $root\hello.ps1"
$credential = New-User 'hello-attacker'

# Both sides can be a normal user or the administrator.
function Question([string]$name, [bool]$asksAsUser, [bool]$attacksAsUser) {
  Write-Output "--- $name"
  $id = [Guid]::NewGuid().ToString('N')
  function Run([bool]$asUser, [string]$words, [string]$file) {
    if ($asUser) { return Start-As $credential $shell $words $file }
    $one = Start-Process $shell -PassThru -ArgumentList $words -RedirectStandardOutput $file -RedirectStandardError "$file-errors.txt"
    $null = $one.Handle
    $one
  }
  $asking = Run $asksAsUser "$words -Part prompt -Seconds 25" "$root-out\$id-ask.txt"
  $null = Until { (Get-Content "$root-out\$id-ask.txt" -Raw) -match 'asking for a security key' -or $asking.HasExited } 120
  $attacker = Run $attacksAsUser "$words -Part press -Seconds 15" "$root-out\$id-press.txt"
  if (-not $attacker.WaitForExit(60000)) { $attacker.Kill(); 'The attacker did not end' }
  if (-not $asking.WaitForExit(60000)) { $asking.Kill(); 'The question did not end' }
  Get-Content "$root-out\$id-press.txt", "$root-out\$id-press.txt-errors.txt"
  Write-Output 'What the asking program got (25 seconds means that nobody could answer or close it):'
  Get-Content "$root-out\$id-ask.txt", "$root-out\$id-ask.txt-errors.txt"
}
Question 'An administrator asks, an administrator attacks, to see that the attacks work at all' $false $false
Question 'An administrator asks, a normal user attacks' $false $true
Question 'A normal user asks, another program of the same user attacks' $true $true

Write-Output '--- On a separate desktop'
$one = Start-Process $shell -PassThru -ArgumentList "$words -Part desktop" -RedirectStandardOutput "$root-out\desktop.txt" -RedirectStandardError "$root-out\desktop-errors.txt"
$null = $one.Handle
if (-not $one.WaitForExit(60000)) { $one.Kill(); 'It did not end' }
Get-Content "$root-out\desktop.txt", "$root-out\desktop-errors.txt"
Remove-LocalUser 'hello-attacker'
exit 0
