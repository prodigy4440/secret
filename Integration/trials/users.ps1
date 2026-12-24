# Shared by the trials: new normal users, with random passwords that are never shown.
$ErrorActionPreference = 'Stop'
# CI sets this; outside CI, set SECRET_TRIAL_DISPOSABLE=1 to confirm the computer is a throwaway one.
if (-not ($env:CI -or $env:SECRET_TRIAL_DISPOSABLE)) {
  throw 'This changes the computer. Run it only on a disposable one, with SECRET_TRIAL_DISPOSABLE=1 set'
}
function New-User([string]$name) {
  $random = New-Object byte[] 24
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
  $password = New-Object Security.SecureString
  foreach ($c in ('aA1!' + [Convert]::ToBase64String($random)).ToCharArray()) { $password.AppendChar($c) }
  New-LocalUser $name -Password $password | Out-Null
  Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
  New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\$name", $password)
}
function Start-As($credential, [string]$program, [string]$words, [string]$output) {
  $one = Start-Process $program -Credential $credential -PassThru -WorkingDirectory (Split-Path $program) `
    -ArgumentList $words -RedirectStandardOutput $output -RedirectStandardError "$output-errors.txt"
  $null = $one.Handle
  $one
}
function Until([scriptblock]$condition, [int]$seconds = 30) {
  $end = (Get-Date).AddSeconds($seconds)
  while (-not (& $condition)) {
    if ((Get-Date) -gt $end) { return $false }
    Start-Sleep -Milliseconds 50
  }
  $true
}
