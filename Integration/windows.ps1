# Installs the service on a disposable Windows computer and attacks it as a normal user. All entries are
# made up. GitHub's own account is an administrator, for whom Windows blocks nothing, so the attacks run as
# a new user. Without -As, this is the administrator's half.
param(
  [string]$Program,
  [ValidateSet('', 'squatter', 'attacker', 'flooder')][string]$As = '',
  [int]$ServiceProcess,
  [string]$Key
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
  Add-Type -ReferencedAssemblies System.Core -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;
public static class Calls {
  // Protection as text, for a pipe with the same settings as the service's own.
  [StructLayout(LayoutKind.Sequential)]
  struct Attributes { public int Size; public IntPtr Protection; public int Inherit; }
  [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text, int version, out IntPtr all, IntPtr none);
  [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern IntPtr CreateNamedPipeW(string name, uint open, uint mode, uint most, uint output, uint input, uint time, ref Attributes attributes);
  public static SafePipeHandle Listen(string name, string protection) {
    var attributes = new Attributes { Size = Marshal.SizeOf(typeof(Attributes)) };
    if (protection != null && !ConvertStringSecurityDescriptorToSecurityDescriptorW(protection, 1, out attributes.Protection, IntPtr.Zero))
      throw new Win32Exception(Marshal.GetLastWin32Error());
    IntPtr pipe = CreateNamedPipeW(@"\\.\pipe\" + name, 0x40000003, 8, 255, 65536, 65536, 0, ref attributes);
    if (pipe == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
    return new SafePipeHandle(pipe, true);
  }

  // With less than a normal user has: like a page in a browser, or an app from the Store.
  [DllImport("advapi32", SetLastError = true)]
  static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
  [DllImport("advapi32", SetLastError = true)]
  static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr none, int level, int kind, out IntPtr copy);
  [DllImport("advapi32", SetLastError = true)]
  static extern bool SetTokenInformation(IntPtr token, int kind, ref Capabilities label, int size);
  [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool ConvertStringSidToSidW(string text, out IntPtr sid);
  [DllImport("advapi32", SetLastError = true)]
  static extern bool ImpersonateLoggedOnUser(IntPtr token);
  [DllImport("advapi32", SetLastError = true)]
  static extern bool RevertToSelf();
  [DllImport("userenv", CharSet = CharSet.Unicode)]
  static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
  [DllImport("kernelbase", SetLastError = true)]
  static extern bool CreateAppContainerToken(IntPtr token, ref Capabilities capabilities, out IntPtr result);
  [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr none, uint how, uint flags, IntPtr none2);
  [DllImport("kernel32")]
  static extern bool CloseHandle(IntPtr handle);
  // Also has the layout of a label: a SID and a number.
  [StructLayout(LayoutKind.Sequential)]
  struct Capabilities { public IntPtr Sid; public IntPtr More; public uint Count; public uint Reserved; }
  static void Check(bool good) { if (!good) throw new Win32Exception(Marshal.GetLastWin32Error()); }
  public static void Visit(string name, bool isApp) {
    IntPtr own, copy, sid;
    Check(OpenProcessToken(new IntPtr(-1), 0xF01FF, out own));
    if (isApp) {
      if (DeriveAppContainerSidFromAppContainerName("SecretVaultCheck", out sid) != 0) throw new Exception("no app");
      var none = new Capabilities { Sid = sid };
      Check(CreateAppContainerToken(own, ref none, out copy));
      own = copy;
    }
    Check(DuplicateTokenEx(own, 0xF01FF, IntPtr.Zero, 2, 2, out copy));
    if (!isApp) {
      Check(ConvertStringSidToSidW("S-1-16-4096", out sid));
      var label = new Capabilities { Sid = sid, More = new IntPtr(0x20) };
      Check(SetTokenInformation(copy, 25, ref label, 16));
    }
    Check(ImpersonateLoggedOnUser(copy));
    IntPtr pipe = CreateFileW(@"\\.\pipe\" + name, 0x120083, 0, IntPtr.Zero, 3, 0, IntPtr.Zero);
    int error = Marshal.GetLastWin32Error();
    if (!RevertToSelf()) Environment.FailFast("Cannot go back");
    if (pipe == new IntPtr(-1)) throw new Win32Exception(error);
    CloseHandle(pipe);
  }

  // Opens a connection that follows whoever writes to it, and writes the second message as another user.
  // Only somebody who has that user's password can. Returns whether each message got an answer.
  [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool LogonUserW(string user, string domain, string password, int kind, int provider, out IntPtr token);
  [DllImport("kernel32", SetLastError = true)]
  static extern bool WriteFile(IntPtr file, byte[] data, int count, out int done, IntPtr none);
  [DllImport("kernel32", SetLastError = true)]
  static extern bool ReadFile(IntPtr file, byte[] data, int count, out int done, IntPtr none);
  static bool Ask(IntPtr pipe, byte[] message, IntPtr other) {
    int count;
    if (other != IntPtr.Zero) Check(ImpersonateLoggedOnUser(other));
    bool good = WriteFile(pipe, message, message.Length, out count, IntPtr.Zero);
    int error = Marshal.GetLastWin32Error();
    if (other != IntPtr.Zero && !RevertToSelf()) Environment.FailFast("Cannot go back");
    if (!good) throw new Win32Exception(error);
    var answer = new byte[65536];
    return ReadFile(pipe, answer, answer.Length, out count, IntPtr.Zero) && count > 0;
  }
  public static string PassOn(string name, byte[] message, string user, string password, bool really) {
    IntPtr other;
    Check(LogonUserW(user, ".", password, 3, 0, out other));
    IntPtr pipe = CreateFileW(@"\\.\pipe\" + name, 0x120083, 0, IntPtr.Zero, 3, 0x150000, IntPtr.Zero);
    if (pipe == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
    try { return Ask(pipe, message, IntPtr.Zero) + ", " + Ask(pipe, message, really ? other : IntPtr.Zero); }
    finally { CloseHandle(pipe); }
  }

  // Connects from eight threads as fast as Windows allows, and keeps the newest connections open.
  public static int Opened, Refused;
  public static volatile bool Stop;
  public static void Flood(string name) {
    for (int i = 0; i < 8; i++) {
      var thread = new Thread(() => {
        var open = new System.Collections.Generic.Queue<IntPtr>();
        while (!Stop) {
          IntPtr pipe = CreateFileW(@"\\.\pipe\" + name, 0x120083, 0, IntPtr.Zero, 3, 0, IntPtr.Zero);
          if (pipe == new IntPtr(-1)) { Interlocked.Increment(ref Refused); continue; }
          Interlocked.Increment(ref Opened);
          open.Enqueue(pipe);
          if (open.Count > 500) CloseHandle(open.Dequeue());
        }
      });
      thread.IsBackground = true;
      thread.Start();
    }
  }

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
  # Everybody may do everything with it, and its settings are those of the service, which could share it.
  Add-Calls
  $first = [Calls]::Listen($service, 'D:(A;;GA;;;WD)')
  $pipe = New-Object IO.Pipes.NamedPipeServerStream('InOut', $true, $false, $first)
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
  Add-Calls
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
  [Calls]::Flood($service)
  $time = Measure-Command { Until { Test-Path "$shared\stop-flooding" } 240 }
  [Calls]::Stop = $true
  Result 'went on fast' ([Calls]::Opened -gt 1000) "$([Calls]::Opened) opened, $([Calls]::Refused) refused in $([int]$time.TotalSeconds) s"
  exit $script:failures
}

if ($As -eq 'attacker') {
  Add-Calls
  $denied = 'UnauthorizedAccess|Access is denied|Access to the path|unauthorized'
  $isAdministrator = (New-Object Security.Principal.WindowsPrincipal(
      [Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole('Administrators')
  Result 'the attacker is a normal user' (-not $isAdministrator)

  # Files
  $file = "$data\users\1000.account"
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
  # First with a folder of their own, to see that this is how it is done.
  function Swap([string]$folder) {
    [IO.Directory]::Move("$folder\users", "$folder\old")
    & cmd /c "mklink /J `"$folder\users`" `"$shared`" >nul 2>nul"
    if ($LASTEXITCODE -ne 0) { throw 'no junction' }
  }
  [IO.Directory]::CreateDirectory("$shared\own\users") | Out-Null
  Swap "$shared\own"
  Result 'swapping a folder for a junction works elsewhere' ((Get-Item "$shared\own\users").LinkType -eq 'Junction')
  Refused 'swap a folder for a junction' $denied { Swap $data }
  & cmd /c "mklink /J `"$data\link`" `"$shared`" >nul 2>nul"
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

  # The key. The service has just used it with the same program.
  $reply = (& "$installed\windows-check.exe" use-key $Key) -join ' '
  Result "use the service's key by its name" ($reply -eq 'not opened, error 80090016') $reply
  foreach ($provider in 'Microsoft Software Key Storage Provider', 'Microsoft Platform Crypto Provider') {
    foreach ($options in 'None', 'MachineKey') {
      Refused "find the service's key ($provider, $options)" 'Keyset does not exist|not supported|device that is required' {
        [Security.Cryptography.CngKey]::Open(
          $Key, (New-Object Security.Cryptography.CngProvider $provider), $options)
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
  # Windows ignores the right to make another one when a client connects, so only making one shows it.
  $one = [Calls]::Listen('SecretVaultTwo', 'D:(A;;GA;;;WD)')
  $two = [Calls]::Listen('SecretVaultTwo', $null)
  Result 'a pipe that allows it can be shared' (-not $one.IsInvalid -and -not $two.IsInvalid)
  Refused 'answer in place of the service' $denied { [Calls]::Listen($service, $null) }

  # Programs that Windows gives less than a normal user has. The first pipe lets them in.
  $open = [Calls]::Listen('SecretVaultOpen', 'D:(A;;GA;;;WD)(A;;GA;;;AC)S:(ML;;NW;;;LW)')
  foreach ($isApp in $false, $true) {
    $kind = if ($isApp) { 'an app from the Store' } else { 'a program with low integrity' }
    $error1 = 'connected'
    try { [Calls]::Visit('SecretVaultOpen', $isApp) } catch { $error1 = "$_" }
    Result "$kind reaches a pipe that lets it in" ($error1 -eq 'connected') $error1
    $open.Dispose()
    $open = [Calls]::Listen('SecretVaultOpen', 'D:(A;;GA;;;WD)(A;;GA;;;AC)S:(ML;;NW;;;LW)')
    Refused "connect as $kind" $denied { [Calls]::Visit($service, $isApp) }
  }

  # From another computer. The first pipe shows that this way works here at all.
  $control = New-Object IO.Pipes.NamedPipeServerStream('SecretVaultControl', 'InOut', 10, 'Byte', 'Asynchronous')
  $waiting = $control.WaitForConnectionAsync()
  $works = $false
  try { $works = (Connect -server 'localhost' -name 'SecretVaultControl').IsConnected } catch { Write-Output "        $_" }
  Result 'a remote path reaches an unprotected pipe' $works
  foreach ($server in 'localhost', '127.0.0.1', $env:COMPUTERNAME) {
    Refused "connect through \\$(if ($server -eq $env:COMPUTERNAME) { 'NAME' } else { $server })" $denied {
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
    # A wrong size must end it at once. Only for the rest of a message, the service waits.
    $reply = Receive $pipe $(if ($name -match 'half') { 20 } else { 3 })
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

Write-Output '--- This computer'
Write-Output "$((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
try { Get-Tpm | Select-Object TpmPresent, TpmReady, TpmEnabled | Format-List | Out-String | Write-Output } catch { "Get-Tpm: $_" }
Write-Output (& $Program chip)

Write-Output '--- Install'
New-Item -ItemType Directory $installed | Out-Null
Copy-Item $Program, $PSCommandPath $installed
# Swift's own libraries, which an installer will bring along.
Copy-Item "$(Split-Path (Get-Command swiftCore.dll).Source)\*.dll" $installed
# So that Windows' log shows the text of an error. The installer will do the same.
$log = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$service"
New-Item $log | Out-Null
New-ItemProperty $log EventMessageFile -PropertyType ExpandString -Value '%SystemRoot%\System32\EventCreate.exe' | Out-Null
New-ItemProperty $log TypesSupported -PropertyType DWord -Value 7 | Out-Null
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
Refuses-To-Start 'the service does not start beside it' 231 'Another program uses the name'
Signal 'stop-squatting'
Finish-As $squatter 'squatter'

Write-Output '--- The service'
$started = Service-Starts
Result 'the service starts' $started (Why-Not)
if (-not $started) { throw 'Nothing else can be tested without the service' }
try { Until { (Get-Content "$data\log.txt" -Raw -ErrorAction SilentlyContinue) -match 'ready' } } catch {}
Get-Content "$data\log.txt"
$reply = Client 'add'
Result 'the user can add an entry' ($reply -eq 'done') $reply
$reply = Client 'list'
Result 'the user sees it' ($reply -eq 'entries: made-up/entry') $reply
Stop-It
Result 'it starts again' (Service-Starts) (Why-Not)
Result 'the key opens the vault again' ((Client 'list') -eq 'entries: made-up/entry')
# Windows starts the same program as the service's account, which writes what it found and ends.
Stop-It
Set-Service-Words 'find-key'
& sc.exe start $service | Out-Null
try { Until { (Get-Content "$data\log.txt" -Raw) -match "$service-" } } catch {}
$found = "$(Get-Content "$data\log.txt" | Select-String "^$service-" | Select-Object -Last 1)" -split ' ', 2
$key = $found[0]
Result "the service's account can use its key" ($key -match "^$service-[0-9a-f]{32}$" -and $found[1] -eq 'used') $found[1]
$reply = (& "$installed\windows-check.exe" use-key $key) -join ' '
Result "another account, even an administrator, does not have the service's key" ($reply -eq 'not opened, error 80090016') $reply
Until { (Get-Service $service).Status -eq 'Stopped' } 60
Set-Service-Words "service software $me"
Result 'it starts once more' (Service-Starts) (Why-Not)
$keys = "$env:SystemRoot\ServiceProfiles\$service"
$found = @(Get-ChildItem $keys -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object FullName -match '\\Crypto\\Keys\\')
Result 'the key is in the profile of the service' ($found.Count -gt 0) "$($found.Count)"
foreach ($one in @($found | Select-Object -First 1)) { (Get-Acl $one.FullName).Sddl }

$number = (Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId
Finish-As (Start-As 'attacker' "-ServiceProcess $number -Key $key") 'attacker'

Add-Calls
$list = Message '{"body":{"request":{"_0":{"list":{"after":""}}}},"version":1}'
$word = $credential.GetNetworkCredential().Password
$reply = [Calls]::PassOn($service, $list, $user, $word, $false)
Result 'one user can send two messages' ($reply -eq 'True, True') $reply
$reply = [Calls]::PassOn($service, $list, $user, $word, $true)
Result 'a connection does not pass to another user' ($reply -eq 'True, False') $reply

$flooder = Start-As 'flooder'
Until { (Test-Path "$shared\flooded") -or $flooder.HasExited } 120
$good = 0
$time = Measure-Command {
  foreach ($i in 1..20) { if ((Client 'list') -eq 'entries: made-up/entry') { $good++ } }
}
Result 'another user can work during a flood' ($good -eq 20) "$good of 20 in $([int]$time.TotalSeconds) s"
Signal 'stop-flooding'
Finish-As $flooder 'flooder'
Result 'the service still runs' ((Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId -eq $number)

Write-Output '--- Swapped files, if somebody with more rights did it'
Stop-It
$file = "$data\users\1000.account"
$damaged = '1000.account is damaged'
[Calls]::Link("$shared\hard", $file)
Refuses-To-Start 'a file with a second name' 1064 $damaged
Remove-Item "$shared\hard"
Move-Item $file "$data\kept.account"
& cmd /c "mklink `"$file`" `"$data\kept.account`" >nul"
Refuses-To-Start 'a symbolic link in place of a file' 1064 $damaged
[IO.File]::Delete($file)
Refuses-To-Start 'a vault without its user' 1064 'not known whose vault'
Move-Item "$data\kept.account" $file
Move-Item "$data\users" "$data\kept"
& cmd /c "mklink /J `"$data\users`" `"$data\kept`" >nul"
Refuses-To-Start 'a junction in place of a folder' 1064 'Unsafe service folder'
[IO.Directory]::Delete("$data\users")
Move-Item "$data\kept" "$data\users"
& icacls.exe $data /grant '*S-1-5-32-545:R' | Out-Null
Refuses-To-Start 'a folder that others can read' 1064 'Unsafe service folder'
& icacls.exe $data /remove '*S-1-5-32-545' | Out-Null

Write-Output '--- More rights than the service needs'
& sc.exe privs $service SeChangeNotifyPrivilege/SeImpersonatePrivilege | Out-Null
Refuses-To-Start 'one more privilege' 5 'more rights than it needs'
& sc.exe privs $service SeChangeNotifyPrivilege | Out-Null
& sc.exe sidtype $service unrestricted | Out-Null
Refuses-To-Start 'not restricted to its own files' 5 'more rights than it needs'
& sc.exe sidtype $service restricted | Out-Null
Result 'everything restored, it starts' (Service-Starts) (Why-Not)
Result 'nothing was lost' ((Client 'list') -eq 'entries: made-up/entry')
Stop-It
Set-Service-Words "service early-key $me"
Refuses-To-Start 'a key is not made while the service starts' 1064 'cannot keep a key'
Set-Service-Words "service software $me"

Write-Output '--- Stopped during a change'
$lost = 0
$saved = 0
foreach ($round in 1..6) {
  $null = Service-Starts
  $adding = Start-Process "$installed\windows-check.exe" "add-many round$round" -PassThru -NoNewWindow `
    -RedirectStandardOutput "$shared-many.txt" -RedirectStandardError "$shared-many-errors.txt"
  Until { (Get-Content "$shared-many.txt" -ErrorAction SilentlyContinue).Count -gt 2 }
  Start-Sleep -Milliseconds (37 * $round)
  Stop-It
  $null = $adding.WaitForExit(60000)
  $names = @(Get-Content "$shared-many.txt" | Where-Object { $_ -match "^round$round/" })
  $null = Service-Starts
  $all = (Client 'list') -split ' '
  $saved += $names.Count
  $lost += @($names | Where-Object { $_ -notin $all }).Count
  Stop-It
}
Result 'everything that was reported as saved is there' ($saved -gt 12 -and $lost -eq 0) "$lost of $saved lost"

Write-Output '--- Crashes'
$errors = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting'
$dumps = "$env:ProgramData\SecretVaultDumps"
New-Item -ItemType Directory $dumps | Out-Null
& icacls.exe $dumps /grant '*S-1-1-0:(OI)(CI)F' | Out-Null
New-Item "$errors\Consent", "$errors\LocalDumps" -Force | Out-Null
# Windows keeps its reports here and sends nothing.
foreach ($one in @{ Disabled = 0; DontShowUI = 1; ForceQueue = 1; DisableArchive = 0; BypassDataThrottling = 1 }.GetEnumerator()) {
  Set-ItemProperty $errors $one.Key $one.Value -Type DWord
}
Set-ItemProperty "$errors\Consent" DefaultConsent 4 -Type DWord
$latin = [Text.Encoding]::GetEncoding(28591)
# What a crash left on the disk, and which of the made-up texts are in it.
function Crash([scriptblock]$start) {
  $before = Get-Date
  & $start | Out-Null
  # Windows writes its report after the program has ended.
  foreach ($i in 1..20) {
    Start-Sleep -Milliseconds 500
    if (-not (Get-Process WerFault, windows-check -ErrorAction SilentlyContinue)) { break }
  }
  Start-Sleep 3
  $files = @(Get-ChildItem "$env:ProgramData\Microsoft\Windows\WER", "$env:LOCALAPPDATA\Microsoft\Windows\WER", $dumps `
      -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge $before)
  $found = @()
  foreach ($file in $files) {
    # Windows itself may still have it open.
    $stream = $null
    $end = (Get-Date).AddSeconds(30)
    while (-not $stream) {
      try { $stream = New-Object IO.FileStream($file.FullName, 'Open', 'Read', 'ReadWrite, Delete') } catch {
        if (-not (Test-Path -LiteralPath $file.FullName)) { break }
        if ((Get-Date) -gt $end) { throw }
        Start-Sleep -Milliseconds 500
      }
    }
    if (-not $stream) { continue }
    $bytes = New-Object byte[] $stream.Length
    $null = $stream.Read($bytes, 0, $bytes.Length)
    $stream.Dispose()
    $text = $latin.GetString($bytes)
    foreach ($place in 'MADE-UP-ON-HEAP', 'MADE-UP-ON-STACK', 'REGISTER') { if ($text.Contains($place)) { $found += $place } }
  }
  "$(@($files | Where-Object Extension -in '.dmp', '.mdmp').Count) dumps, $($files.Count) files, with: $(($found | Sort-Object -Unique) -join ', ')"
}
function As-Program([string]$words) {
  Start-Process "$installed\windows-check.exe" "crash $words" -Wait -NoNewWindow -RedirectStandardOutput "$shared-crash.txt"
}
foreach ($asked in $false, $true) {
  if ($asked) {
    Set-ItemProperty "$errors\LocalDumps" DumpFolder $dumps -Type ExpandString
    Set-ItemProperty "$errors\LocalDumps" DumpType 2 -Type DWord
  }
  $kind = if ($asked) { ' (an administrator asked for full dumps)' } else { '' }
  $seen = Crash { As-Program '' }
  Result "a crash without protection leaves values behind$kind" ($seen -match 'MADE-UP') $seen
  $seen = Crash { As-Program 'heap' }
  Write-Output "        only without the heap$kind`: $seen"
  $seen = Crash { As-Program 'protected' }
  Result "a protected program leaves nothing$kind" ($seen -match '^0 dumps.*with: $') $seen
  Set-Service-Words "service crash $me"
  $seen = Crash { $null = Service-Starts }
  Result "the service leaves nothing$kind" ($seen -match '^0 dumps.*with: $') "$seen, $(Why-Not)"
}
Remove-Item -Recurse "$errors\LocalDumps", $dumps
Set-Service-Words "service software $me"

Write-Output '--- Libraries'
$folder = "$shared\libraries"
New-Item -ItemType Directory $folder | Out-Null
Copy-Item "$env:SystemRoot\System32\version.dll" "$folder\secret-check.dll"
$env:PATH += ";$folder"
Result 'Windows looks for a library in PATH' ((& "$installed\windows-check.exe" library secret-check.dll) -eq 'found')
Result 'the program does not' ((& "$installed\windows-check.exe" protected-library secret-check.dll) -eq 'not found')

Write-Output '--- Remove'
Stop-It
& sc.exe delete $service | Out-Null
Remove-LocalUser $user
Remove-Item -Recurse -Force $data, $shared, $installed, $log
if ($script:failures) { throw "$($script:failures) checks failed" }
Write-Output 'All checks passed.'
