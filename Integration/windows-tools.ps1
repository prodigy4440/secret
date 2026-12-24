# What windows.ps1 and windows-screen.ps1 share.
$service = 'SecretVault'
$sid = 'S-1-5-80-1366947917-4160540863-4181564779-3323764380-959008761'
$data = "$env:ProgramData\$service"
$installed = "$env:ProgramFiles\SecretVaultCheck"
$script:failures = 0

function Result([string]$name, [bool]$good, [string]$note) {
  if (-not $good) { $script:failures++ }
  Write-Output ('{0} {1}{2}' -f $(if ($good) { 'ok     ' } else { 'FAILED ' }), $name, $(if ($note) { " ($note)" }))
}
# The attack must fail, and for the right reason. Otherwise a broken test would look like protection.
function Refused([string]$name, [string]$reason, [scriptblock]$attack) {
  try { $null = & $attack } catch {
    $error1 = $_.Exception
    while ($error1.InnerException) { $error1 = $error1.InnerException }
    $text = '{0}: {1}' -f $error1.GetType().Name, $error1.Message.Trim()
    return Result $name ($text -match $reason) $text
  }
  Result $name $false 'it worked'
}
function Until([scriptblock]$condition, [int]$seconds = 60) {
  $end = (Get-Date).AddSeconds($seconds)
  while (-not (& $condition)) {
    if ((Get-Date) -gt $end) { throw "Nothing happened for $seconds seconds: $condition" }
    Start-Sleep -Milliseconds 100
  }
}
function Service-Starts {
  $script:begun = Get-Date
  & sc.exe start $service | Out-Null
  Until { (Get-Service $service).Status -in 'Running', 'Stopped' } 60
  (Get-Service $service).Status -eq 'Running'
}
function Set-Service-Words([string]$words) {
  & sc.exe config $service binPath= "\`"$installed\windows-check.exe\`" $words" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "sc.exe config: $LASTEXITCODE" }
}
function Why-Not {
  if ((Get-Service $service).Status -eq 'Running') { return 'running' }
  $last = Get-WinEvent -MaxEvents 1 -ErrorAction SilentlyContinue -FilterHashtable @{
    LogName = 'Application'; ProviderName = $service; StartTime = $script:begun
  }
  "error $((Get-CimInstance Win32_Service -Filter "Name='$service'").ExitCode): $($last.Message)"
}
function Stop-It {
  & sc.exe stop $service | Out-Null
  Until { (Get-Service $service).Status -eq 'Stopped' } 60
}

function Refuses-To-Start([string]$name, [int]$code, [string]$reason) {
  $started = Service-Starts
  $why = Why-Not
  Result $name (-not $started -and $why -match "^error ${code}: .*$reason") $why
  if ($started) { Stop-It }
}

function Install-Files {
  New-Item -ItemType Directory $installed | Out-Null
  Copy-Item $args $installed
  # Swift's own libraries, which an installer will bring along.
  Copy-Item "$(Split-Path (Get-Command swiftCore.dll).Source)\*.dll" $installed
}
$log = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$service"
function Install-Service([string]$words) {
  # So that Windows' log shows the text of an error. The installer will do the same.
  New-Item $log | Out-Null
  New-ItemProperty $log EventMessageFile -PropertyType ExpandString -Value '%SystemRoot%\System32\EventCreate.exe' | Out-Null
  New-ItemProperty $log TypesSupported -PropertyType DWord -Value 7 | Out-Null
  # Protected from its first moment. It must not exist yet, because any user can make one there first.
  if (Test-Path $data) { throw "$data exists already" }
  $access = New-Object Security.AccessControl.DirectorySecurity
  $access.SetSecurityDescriptorSddlForm("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$sid)")
  [IO.Directory]::CreateDirectory($data, $access) | Out-Null
  New-Service $service -StartupType Manual -BinaryPathName "`"$installed\windows-check.exe`" $words" | Out-Null
  & sc.exe config $service obj= "NT SERVICE\$service" | Write-Output
  & sc.exe sidtype $service restricted | Write-Output
  & sc.exe privs $service SeChangeNotifyPrivilege | Write-Output
}
# Runs one command as the service's account, which writes what it found and ends. It needs no answer for
# Windows, which waits half a minute for one.
function Begin-As-Service([string]$words) {
  if ((Get-Service $service).Status -eq 'Running') { Stop-It }
  Set-Service-Words $words
  $script:lines = @(Get-Content "$data\log.txt" -ErrorAction SilentlyContinue).Count
  Start-Process sc.exe "start $service" -WindowStyle Hidden | Out-Null
}
function End-As-Service([int]$seconds = 90) {
  try { Until { @(Get-Content "$data\log.txt" -ErrorAction SilentlyContinue).Count -gt $script:lines } $seconds } catch { return 'no answer' }
  Until { (Get-Service $service).Status -eq 'Stopped' } 60
  @(Get-Content "$data\log.txt")[-1]
}
function As-Service([string]$words, [int]$seconds = 90) { Begin-As-Service $words; End-As-Service $seconds }
# A normal user with a password that nobody sees.
function New-User([string]$name) {
  $random = New-Object byte[] 24
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
  $password = New-Object Security.SecureString
  foreach ($c in ('aA1!' + [Convert]::ToBase64String($random)).ToCharArray()) { $password.AppendChar($c) }
  New-LocalUser $name -Password $password | Out-Null
  Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
  New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\$name", $password)
}
