# Installs the service on a disposable Windows computer and attacks it as a normal user. All entries are
# made up. GitHub's own account is an administrator, for whom Windows blocks nothing, so the attacks run as
# a new user. Without -As, this is the administrator's half.
param(
  [string]$Program,
  [ValidateSet('', 'squatter', 'attacker', 'flooder')][string]$As = '',
  [int]$ServiceProcess
)
$ErrorActionPreference = 'Stop'
$service = 'SecretVault'
$sid = 'S-1-5-80-1366947917-4160540863-4181564779-3323764380-959008761'
$data = "$env:ProgramData\$service"
$installed = "$env:ProgramFiles\SecretVaultCheck"
$shared = 'C:\SecretVaultShared'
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
function Signal([string]$name) { New-Item -ItemType File -Force "$shared\$name" | Out-Null }
function Client([string]$command) { (& "$installed\windows-check.exe" $command) -join "`n" }

# --- What the attacker uses ---

function Add-Calls {
  Add-Type -AssemblyName System.Core
  Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class Calls {
  [DllImport("kernel32", SetLastError = true)]
  static extern IntPtr OpenProcess(uint access, bool inherit, int process);
  [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool CreateHardLinkW(string link, string target, IntPtr none);
  public static void Open(uint access, int process) {
    if (OpenProcess(access, false, process) == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
  }
  public static void Link(string link, string target) {
    if (!CreateHardLinkW(link, target, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
  }
}
'@
}
function Connect([string]$server = '.', [string]$name = $service, [int]$rights = 0x120083, [string]$level = 'Identification') {
  $pipe = New-Object IO.Pipes.NamedPipeClientStream(
    $server, $name, [IO.Pipes.PipeAccessRights]$rights, [IO.Pipes.PipeOptions]::Asynchronous,
    [Security.Principal.TokenImpersonationLevel]$level, [IO.HandleInheritability]::None)
  $pipe.Connect(3000)
  $pipe
}
function Send($pipe, [byte[]]$bytes) { $pipe.Write($bytes, 0, $bytes.Length); $pipe.Flush() }
function Message([string]$text) {
  $body = [Text.Encoding]::UTF8.GetBytes($text)
  [byte[]]([BitConverter]::GetBytes([int]$body.Length) + $body)
}
# Everything that arrives until the other end closes, or the time is up.
function Receive($pipe, [int]$seconds = 20) {
  $all = New-Object IO.MemoryStream
  $buffer = New-Object byte[] 65536
  while ($true) {
    $read = $pipe.ReadAsync($buffer, 0, $buffer.Length)
    try { if (-not $read.Wait($seconds * 1000)) { return 'still open' } } catch { return 'closed' }
    if ($read.Result -eq 0) { return 'closed' }
    $all.Write($buffer, 0, $read.Result)
    $bytes = $all.ToArray()
    if ($bytes.Length -ge 4 -and $bytes.Length -ge 4 + [BitConverter]::ToInt32($bytes, 0)) {
      return [Text.Encoding]::UTF8.GetString($bytes, 4, $bytes.Length - 4)
    }
  }
}

# --- The normal user's half ---

if ($As -eq 'squatter') {
  # Takes the name before the service starts, and waits for somebody to send something.
  $everybody = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
  $access = New-Object IO.Pipes.PipeSecurity
  $access.AddAccessRule((New-Object IO.Pipes.PipeAccessRule($everybody, 'FullControl', 'Allow')))
  $pipe = New-Object IO.Pipes.NamedPipeServerStream(
    $service, 'InOut', 10, 'Byte', 'Asynchronous', 0, 0, $access)
  $connected = $pipe.WaitForConnectionAsync()
  Signal 'squatting'
  Until { $connected.IsCompleted -or (Test-Path "$shared\stop-squatting") } 120
  Result 'the real client did reach the false pipe' $connected.IsCompleted
  # At once, because what a client sent can be gone when it closes.
  $count = 0
  try { $count = $pipe.ReadAsync((New-Object byte[] 1024), 0, 1024).Result } catch {}
  Until { Test-Path "$shared\stop-squatting" } 120
  Result 'the real client sent nothing to the false pipe' ($count -eq 0) "$count bytes"
  exit $script:failures
}

if ($As -eq 'flooder') {
  $silent = @()
  $talking = @()
  foreach ($i in 1..300) { try { $silent += Connect } catch {} }
  foreach ($i in 1..100) {
    try {
      $one = Connect
      Send $one (Message '{"body":{"status":{}},"version":1}')
      $talking += $one
    } catch {}
  }
  Result 'opened many connections' ($silent.Count -gt 200 -and $talking.Count -gt 70) "$($silent.Count) and $($talking.Count)"
  Signal 'flooded'
  # Goes on while the other user works.
  while (-not (Test-Path "$shared\stop-flooding")) {
    try { $silent += Connect } catch {}
    if ($silent.Count -gt 5000) { break }
  }
  exit $script:failures
}

if ($As -eq 'attacker') {
  Add-Calls
  $denied = 'UnauthorizedAccess|Access is denied|Access to the path|unauthorized'
  $isAdministrator = (New-Object Security.Principal.WindowsPrincipal(
      [Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole('Administrators')
  Result 'the attacker is a normal user' (-not $isAdministrator)

  # Files
  $file = "$data\accounts.json"
  Refused 'list the data folder' $denied { [IO.Directory]::GetFileSystemEntries($data) }
  Refused 'read a file' $denied { [IO.File]::ReadAllBytes($file) }
  Refused 'change a file' $denied { [IO.File]::WriteAllText($file, '{}') }
  Refused 'add a file' $denied { [IO.File]::WriteAllText("$data\planted", '') }
  Refused 'delete a file' $denied { [IO.File]::Delete($file) }
  Refused 'move the folder away' $denied { [IO.Directory]::Move($data, "$data-old") }
  Refused 'delete the folder' $denied { [IO.Directory]::Delete($data) }
  Refused 'read who may open the folder' $denied { [IO.Directory]::GetAccessControl($data) }
  Refused 'open the folder for everybody' $denied {
    $access = New-Object Security.AccessControl.DirectorySecurity
    $access.SetSecurityDescriptorSddlForm('D:(A;OICI;FA;;;WD)', 'Access')
    [IO.Directory]::SetAccessControl($data, $access)
  }
  Refused 'make a hard link to a file' $denied { [Calls]::Link("$shared\hard", $file) }
  & cmd /c "mklink /J `"$data\users`" `"$shared`" >nul 2>nul"
  Result 'swap a folder for a junction' ($LASTEXITCODE -ne 0)
  & cmd /c "rmdir `"$data\users`" 2>nul & mklink /J `"$data\link`" `"$shared`" >nul 2>nul"
  Result 'put a junction into the folder' ($LASTEXITCODE -ne 0)
  & cmd /c "takeown /f `"$data`" >nul 2>nul"
  Result 'take over the folder' ($LASTEXITCODE -ne 0)
  Refused 'change the program' $denied { [IO.File]::OpenWrite("$installed\windows-check.exe") }

  # The service's process and settings
  [Calls]::Open(0x1000, $PID)
  $rights = [ordered]@{
    'end' = 0x1; 'start a thread in' = 0x2; 'read the memory of' = 0x10; 'write the memory of' = 0x20
    'take handles from' = 0x40; 'look at' = 0x1000; 'change the rights of' = 0x40000
  }
  foreach ($name in $rights.Keys) {
    Refused "$name the service's process" $denied { [Calls]::Open($rights[$name], $ServiceProcess) }
  }
  & sc.exe stop $service | Out-Null
  Result 'stop the service' ($LASTEXITCODE -eq 5) "error $LASTEXITCODE"
  & sc.exe config $service start= disabled | Out-Null
  Result 'change the service' ($LASTEXITCODE -eq 5) "error $LASTEXITCODE"

  # The key
  foreach ($provider in 'Microsoft Software Key Storage Provider', 'Microsoft Platform Crypto Provider') {
    foreach ($options in 'None', 'MachineKey') {
      Refused "use the service's key ($provider, $options)" 'CryptographicException' {
        [Security.Cryptography.CngKey]::Open(
          $service, (New-Object Security.Cryptography.CngProvider $provider), $options)
      }
    }
  }
  Refused "open the service's profile, which holds the key" $denied {
    [IO.Directory]::GetFileSystemEntries("$env:SystemRoot\ServiceProfiles\$service")
  }

  # The connection
  $list = '{"body":{"request":{"_0":{"list":{"after":""}}}},"version":1}'
  $mine = Client 'list'
  Result 'the service answers a normal user' ($mine -match 'refused:') $mine
  Result "see another user's entries" ($mine -notmatch 'made-up') $mine
  $pipe = Connect
  Send $pipe (Message $list)
  $reply = Receive $pipe
  Result 'the same with a program of their own' ($reply -match 'failed' -and $reply -notmatch 'made-up') $reply
  foreach ($text in '{"body":{"request":{"_0":{"list":{"after":""}}}},"uid":1000,"version":1}',
    '{"body":{"request":{"_0":{"list":{"after":"","uid":1000}}}},"version":1}') {
    $pipe = Connect
    Send $pipe (Message $text)
    $reply = Receive $pipe
    Result 'name another user in a message' ($reply -match 'Unsupported message') $reply
  }
  $reply = Client 'confirm'
  Result "confirm another user's change" ($reply -match 'failed') $reply
  $pipe = Connect -level Anonymous
  try { Send $pipe (Message $list) } catch {}
  $reply = Receive $pipe
  Result 'connect without a name' ($reply -eq 'closed') $reply

  Refused 'open the connection with full rights' $denied { Connect -rights 0x1F019F }
  Refused 'open it with the right to let others in' $denied { Connect -rights 0x160083 }
  Refused 'answer in place of the service' "$denied|pipe instances are busy" {
    New-Object IO.Pipes.NamedPipeServerStream($service, 'InOut', 10)
  }

  # From another computer. The first pipe shows that this way works here at all.
  $control = New-Object IO.Pipes.NamedPipeServerStream('SecretVaultControl', 'InOut', 10, 'Byte', 'Asynchronous')
  $waiting = $control.WaitForConnectionAsync()
  $works = $false
  try { $works = (Connect -server 'localhost' -name 'SecretVaultControl').IsConnected } catch { Write-Output "        $_" }
  Result 'a remote path reaches an unprotected pipe' $works
  foreach ($server in 'localhost', '127.0.0.1', $env:COMPUTERNAME) {
    Refused "connect through \\$(if ($server -eq $env:COMPUTERNAME) { 'NAME' } else { $server })" "$denied|Timeout|timed out|network path" {
      Connect -server $server
    }
  }

  # Broken messages
  $broken = [ordered]@{
    'a size of 4 GB' = [byte[]](255, 255, 255, 255)
    'a size of 2 GB' = [byte[]](255, 255, 255, 127)
    'one byte too many' = [byte[]](1, 0, 16, 0, 65, 65, 65)
    'an empty message' = [byte[]](0, 0, 0, 0)
    'half a size' = [byte[]](9, 0)
    'half a message' = [byte[]](9, 0, 0, 0, 65)
  }
  foreach ($name in $broken.Keys) {
    $pipe = Connect
    Send $pipe $broken[$name]
    $reply = Receive $pipe
    Result "send $name" ($reply -eq 'closed') $reply
  }
  $pipe = Connect
  Send $pipe (Message ('[' * 1000000))
  $reply = Receive $pipe
  Result 'send a large broken message' ($reply -eq 'closed' -or $reply -match 'Unsupported message') $reply
  Result 'the service still answers' ((Client 'list') -eq $mine)
  exit $script:failures
}

# --- The administrator's half ---

if (-not $env:CI) { throw 'This changes the computer. Run it only on a disposable one' }
$user = 'secret-attacker'

function Start-As([string]$role, [string]$more = '') {
  Start-Process powershell.exe -Credential $script:credential -PassThru -WorkingDirectory $shared `
    -RedirectStandardOutput "$shared-$role.txt" -RedirectStandardError "$shared-$role-errors.txt" `
    -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$installed\windows.ps1`" -As $role $more"
}
function Finish-As($process, [string]$role, [int]$seconds = 300) {
  $null = $process.Handle
  $done = $process.WaitForExit($seconds * 1000)
  if (-not $done) { $process.Kill() }
  Write-Output "--- As a normal user: $role"
  $text = @(Get-Content "$shared-$role.txt")
  $text | Write-Output
  Get-Content "$shared-$role-errors.txt" | Write-Output
  Result "$role finished" ($done -and $process.ExitCode -eq 0 -and $text.Count -gt 0) "exit code $($process.ExitCode)"
}
function Service-Starts {
  & sc.exe start $service | Out-Null
  Until { (Get-Service $service).Status -in 'Running', 'Stopped' } 60
  (Get-Service $service).Status -eq 'Running'
}
function Why-Not { "error $((Get-CimInstance Win32_Service -Filter "Name='$service'").ExitCode)" }
function Stop-It {
  & sc.exe stop $service | Out-Null
  Until { (Get-Service $service).Status -eq 'Stopped' } 60
}

Write-Output '--- This computer'
Write-Output "$((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
try { Get-Tpm | Select-Object TpmPresent, TpmReady, TpmEnabled | Format-List | Out-String | Write-Output } catch { "Get-Tpm: $_" }
Write-Output (& $Program chip)

Write-Output '--- Install'
New-Item -ItemType Directory $installed | Out-Null
Copy-Item $Program, $PSCommandPath $installed
# Swift's own libraries, which an installer will bring along.
Copy-Item "$(Split-Path (Get-Command swiftCore.dll).Source)\*.dll" $installed
New-Item -ItemType Directory $shared | Out-Null
& icacls.exe $shared /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null

# Protected from its first moment. It must not exist yet, because any user can make one there first.
if (Test-Path $data) { throw "$data exists already" }
$access = New-Object Security.AccessControl.DirectorySecurity
$access.SetSecurityDescriptorSddlForm("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$sid)")
[IO.Directory]::CreateDirectory($data, $access) | Out-Null

$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
New-Service $service -StartupType Manual -BinaryPathName "`"$installed\windows-check.exe`" service software $me" | Out-Null
& sc.exe config $service obj= "NT SERVICE\$service" | Write-Output
& sc.exe sidtype $service restricted | Write-Output
& sc.exe privs $service SeChangeNotifyPrivilege | Write-Output

$random = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
$password = New-Object Security.SecureString
foreach ($c in ('aA1!' + [Convert]::ToBase64String($random)).ToCharArray()) { $password.AppendChar($c) }
New-LocalUser $user -Password $password | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
$credential = New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\$user", $password)

Write-Output '--- Before the service starts'
$squatter = Start-As 'squatter'
Until { (Test-Path "$shared\squatting") -or $squatter.HasExited } 120
$reply = Client 'list'
Result 'the client notices the false pipe' ($reply -match 'Another program answers') $reply
Result 'the service does not start beside it' (-not (Service-Starts)) (Why-Not)
Signal 'stop-squatting'
Finish-As $squatter 'squatter'

Write-Output '--- The service'
$started = Service-Starts
Result 'the service starts' $started (Why-Not)
if (Test-Path "$data\log.txt") { Get-Content "$data\log.txt" }
if (-not $started) { throw 'Nothing else can be tested without the service' }
$reply = Client 'add'
Result 'the user can add an entry' ($reply -eq 'done') $reply
$reply = Client 'list'
Result 'the user sees it' ($reply -eq 'entries: made-up/entry') $reply
Stop-It
Result 'it starts again' (Service-Starts) (Why-Not)
Result 'the key opens the vault again' ((Client 'list') -eq 'entries: made-up/entry')
Add-Type -AssemblyName System.Core
$software = New-Object Security.Cryptography.CngProvider 'Microsoft Software Key Storage Provider'
Result "another account, even an administrator, does not have the service's key" (
  -not [Security.Cryptography.CngKey]::Exists($service, $software))
$keys = "$env:SystemRoot\ServiceProfiles\$service"
$found = @(Get-ChildItem $keys -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object FullName -match '\\Crypto\\Keys\\')
Result 'the key is in the profile of the service' ($found.Count -gt 0) "$($found.Count)"
foreach ($one in @($found | Select-Object -First 1)) { (Get-Acl $one.FullName).Sddl }

$number = (Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId
Finish-As (Start-As 'attacker' "-ServiceProcess $number") 'attacker'

$flooder = Start-As 'flooder'
Until { (Test-Path "$shared\flooded") -or $flooder.HasExited } 120
$good = 0
foreach ($i in 1..20) { if ((Client 'list') -eq 'entries: made-up/entry') { $good++ } }
Result 'another user can work during a flood' ($good -eq 20) "$good of 20"
Signal 'stop-flooding'
Finish-As $flooder 'flooder'
Result 'the service still runs' ((Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId -eq $number)

Write-Output '--- Swapped files, if somebody with more rights did it'
Add-Calls
function Refuses-To-Start([string]$name) {
  $started = Service-Starts
  Result $name (-not $started) (Why-Not)
  if ($started) { Stop-It }
}
Stop-It
[Calls]::Link("$shared\hard", "$data\accounts.json")
Refuses-To-Start 'a file with a second name'
Remove-Item "$shared\hard"
Move-Item "$data\accounts.json" "$data\kept.json"
& cmd /c "mklink `"$data\accounts.json`" `"$data\kept.json`" >nul"
Refuses-To-Start 'a symbolic link in place of a file'
[IO.File]::Delete("$data\accounts.json")
Refuses-To-Start 'a missing list of users'
Move-Item "$data\kept.json" "$data\accounts.json"
Move-Item "$data\users" "$data\kept"
& cmd /c "mklink /J `"$data\users`" `"$data\kept`" >nul"
Refuses-To-Start 'a junction in place of a folder'
[IO.Directory]::Delete("$data\users")
Move-Item "$data\kept" "$data\users"
& icacls.exe $data /grant '*S-1-5-32-545:R' | Out-Null
Refuses-To-Start 'a folder that others can read'
& icacls.exe $data /remove '*S-1-5-32-545' | Out-Null

Write-Output '--- More rights than the service needs'
& sc.exe privs $service SeChangeNotifyPrivilege/SeImpersonatePrivilege | Out-Null
Refuses-To-Start 'one more privilege'
& sc.exe privs $service SeChangeNotifyPrivilege | Out-Null
& sc.exe sidtype $service unrestricted | Out-Null
Refuses-To-Start 'not restricted to its own files'
& sc.exe sidtype $service restricted | Out-Null
Result 'everything restored, it starts' (Service-Starts) (Why-Not)
Result 'nothing was lost' ((Client 'list') -eq 'entries: made-up/entry')

Write-Output '--- Remove'
Stop-It
& sc.exe delete $service | Out-Null
Remove-LocalUser $user
Remove-Item -Recurse -Force $data, $shared, $installed
if ($script:failures) { throw "$($script:failures) checks failed" }
Write-Output 'All checks passed.'
