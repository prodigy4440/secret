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

# --- The person at the computer, who answers on the separate screen ---
$folder = 'C:\SecretPerson'
$out = 'C:\SecretOutput'
function Install-Person([string]$program) {
  New-Item -ItemType Directory $folder, $out | Out-Null
  & icacls.exe $folder /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
  Copy-Item $program "$folder\person.exe"
  & sc.exe create SecretPerson binPath= "\`"$folder\person.exe\`" service" obj= LocalSystem | Out-Null
  & sc.exe start SecretPerson | Out-Null
}
$script:number = 0
function Person([string]$command, [int]$seconds = 60) {
  $script:number++
  [IO.File]::WriteAllText("$folder\new", $command)
  Move-Item "$folder\new" "$folder\$($script:number).do"
  Until { Test-Path "$folder\$($script:number).done" } $seconds
  if (Test-Path "$folder\late.txt") {
    Write-Host "        $((Get-Content "$folder\late.txt") -join '; ')"
    Remove-Item "$folder\late.txt"
  }
  $reply = ([IO.File]::ReadAllText("$folder\$($script:number).done")).Trim()
  # Otherwise everything that follows would fail too, and blame secret.
  if ($reply -eq 'unknown command') { throw "The stand-in for the person did not understand: $($command.Split(' ')[0])" }
  $reply
}
function Key-Does([string]$mode) { [IO.File]::WriteAllText("$folder\key.txt", $mode) }
function Key-Log { if (Test-Path "$folder\key-log.txt") { (Get-Content "$folder\key-log.txt") -join '; ' } }
function Picture([string]$name) {
  Person 'picture' | Out-Null
  Add-Type -AssemblyName System.Drawing
  $picture = [Drawing.Image]::FromFile("$folder\picture.bmp")
  $picture.Save("$Pictures\$name.png", [Drawing.Imaging.ImageFormat]::Png)
  $picture.Dispose()
}
# --- Programs of the person ---
$script:started = 0
function Start-One([string]$file, [string]$words) {
  $script:started++
  $one = Start-Process $file $words -PassThru -NoNewWindow -RedirectStandardOutput "$out\$($script:started).txt" `
    -RedirectStandardError "$out\$($script:started)-errors.txt"
  $null = $one.Handle
  $one | Add-Member Output "$out\$($script:started).txt" -PassThru
}
function Finish($one, [int]$seconds = 60) {
  if (-not $one.WaitForExit($seconds * 1000)) { $one.Kill(); return 'did not end' }
  ((Get-Content $one.Output) -join "`n")
}

# --- A website with an authority of its own ---
$site = "$env:ProgramData\SecretSite"
# Sets $url and $ports for the caller, who runs it with a dot.
function Start-Site {
  New-Item -ItemType Directory $site | Out-Null
  $openssl = "$env:ProgramFiles\Git\usr\bin\openssl.exe"
  # An authority of its own, with a list of withdrawn certificates that Windows has to read.
  $list1 = 8089
  Set-Content -Encoding ASCII "$site\ca.cnf" "[ca]`ndefault_ca=d`n[d]`ndatabase=$($site -replace '\\', '/')/index`ndefault_md=sha256`n[req]`ndistinguished_name=n`n[n]`n"
  New-Item "$site\index" | Out-Null
  $new = 'req -x509 -newkey rsa:2048 -nodes -days 1'
  $name = "-CA $site\ca.crt -CAkey $site\ca.key -subj /CN=localhost -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE"
  foreach ($words in "$new -subj /CN=SecretCheck -keyout $site\ca.key -out $site\ca.crt",
    "$new $name -keyout $site\bare.key -out $site\bare.crt",
    "$new $name -addext crlDistributionPoints=URI:http://127.0.0.1:$list1/ca.crl -keyout $site\site.key -out $site\site.crt",
    "ca -config $site\ca.cnf -gencrl -crldays 1 -keyfile $site\ca.key -cert $site\ca.crt -out $site\ca.pem",
    "crl -in $site\ca.pem -outform DER -out $site\ca.crl") {
    & cmd /c "`"$openssl`" $words >nul 2>nul"
    if ($LASTEXITCODE -ne 0) { throw "openssl $words" }
  }
  $authority = Import-Certificate "$site\ca.crt" -CertStoreLocation Cert:\LocalMachine\Root
  $servers = @(Start-Process python "-I -m http.server $list1 --bind 127.0.0.1 --directory $site" -PassThru -NoNewWindow `
      -RedirectStandardOutput "$site\list-log" -RedirectStandardError "$site\list-errors")
  $ports = @{}
  foreach ($one in 'site', 'bare') {
    $servers += Start-Process python "-I $PSScriptRoot\linux\website.py $site\$one.crt $site\$one.key" -PassThru -NoNewWindow `
      -RedirectStandardOutput "$site\$one-log" -RedirectStandardError "$site\$one-errors"
    Until { (Get-Content "$site\$one-log" -Raw) -match 'port \d+' }
    $ports[$one] = [regex]::Match((Get-Content "$site\$one-log" -Raw), 'port (\d+)').Groups[1].Value
  }
  $url = "https://localhost:$($ports.site)"
}
function Stop-Site {
  $servers | Stop-Process -Force
  Remove-Item "Cert:\LocalMachine\Root\$($authority.Thumbprint)"
  Remove-Item -Recurse -Force $site
}
