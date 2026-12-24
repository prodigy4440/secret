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
. "$PSScriptRoot\windows-tools.ps1"
$shared = 'C:\SecretVaultShared'

function Signal([string]$name) { New-Item -ItemType File -Force "$shared\$name" | Out-Null }
function Client([string]$command) { (& "$installed\windows-check.exe" $command) -join "`n" }
# The real program, with its errors too. The caller looks at the exit code.
function Secret {
  $ErrorActionPreference = 'Continue'
  (& "$installed\secret.exe" @args 2>&1 | ForEach-Object { "$_" }) -join "`n"
}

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
  # First those that say something, because one program can have only a few silent ones.
  foreach ($i in 1..100) {
    try {
      $one = Connect
      Send $one (Message '{"body":{"status":{}},"version":1}')
      $talking += $one
    } catch {}
  }
  foreach ($i in 1..300) { try { $silent += Connect } catch {} }
  Result 'opened many connections' ($silent.Count -gt 200 -and $talking.Count -gt 70) "$($silent.Count) and $($talking.Count)"
  Signal 'flooded'
  # Goes on while the other user works.
  [Calls]::Flood($service)
  $time = Measure-Command { Until { Test-Path "$shared\stop-flooding" } 600 }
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
  $reply = Secret doctor
  Result 'doctor does not call them an administrator' ($reply -match 'Vault: ' -and $reply -notmatch 'is an administrator') $reply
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

  Refused 'open the connection of the service for websites' $denied { Connect -name SecretWeb }
  Refused 'answer in its place' $denied { [Calls]::Listen('SecretWeb', $null) }

  # Setting up how somebody approves, for themselves or for others
  Refused 'open the connection for administrators' $denied { Connect -name "${service}Setup" }
  $own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $reply = (& "$installed\windows-check.exe" setup $own show) -join "`n"
  Result 'ask for a setup' ($reply -match 'Only an administrator') $reply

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
Write-Output '--- This computer'
Write-Output "$((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
try { Get-Tpm | Select-Object TpmPresent, TpmReady, TpmEnabled | Format-List | Out-String | Write-Output } catch { "Get-Tpm: $_" }
Write-Output (& $Program chip)

Write-Output '--- Install'
Install-Files $Program "$(Split-Path $Program)\secret.exe" "$PSScriptRoot\windows-tools.ps1" $PSCommandPath
New-Item -ItemType Directory $shared | Out-Null
& icacls.exe $shared /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Install-Service "service software $me"
$web = 'SecretWeb'
New-Service $web -StartupType Manual -BinaryPathName "`"$installed\windows-check.exe`" web-service web-helper 64" | Out-Null
& sc.exe config $web obj= "NT SERVICE\$web" | Write-Output
& sc.exe sidtype $web unrestricted | Write-Output
& sc.exe privs $web SeChangeNotifyPrivilege | Write-Output
function Web-Starts([string]$words = 'web-helper 64', [string]$command = 'web-service') {
  if ((Get-Service $web).Status -eq 'Running') { Stop-Service $web }
  & sc.exe config $web binPath= "\`"$installed\windows-check.exe\`" $command $words" | Out-Null
  & sc.exe start $web | Out-Null
  Until { (Get-Service $web).Status -in 'Running', 'Stopped' } 60
  (Get-Service $web).Status -eq 'Running'
}
$credential = New-User $user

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

Result 'the service for websites starts' (Web-Starts) "error $((Get-CimInstance Win32_Service -Filter "Name='$web'").ExitCode)"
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
Result 'another user can work during a flood' ($good -eq 20 -and $time.TotalSeconds -lt 120) "$good of 20 in $([int]$time.TotalSeconds) s"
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
& sc.exe config $service obj= 'NT AUTHORITY\LocalService' | Out-Null
Refuses-To-Start 'another account' 5 'Only Windows starts the service'
& sc.exe config $service obj= "NT SERVICE\$service" | Out-Null
Result 'everything restored, it starts' (Service-Starts) (Why-Not)
Result 'nothing was lost' ((Client 'list') -eq 'entries: made-up/entry')
Stop-It
Set-Service-Words "service early-key $me"
Refuses-To-Start 'a key is not made while the service starts' 1064 'cannot keep a key'

Write-Output '--- Websites'
$site = "$env:ProgramData\SecretSite"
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
function Expect([string]$name, [string]$expected, [string]$words) {
  $reply = As-Service "web $words"
  Result $name ($reply -match $expected) $reply
}
function Helpers {
  $host1 = (Get-CimInstance Win32_Service -Filter "Name='$web'").ProcessId
  @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$host1" | Where-Object Name -eq 'windows-check.exe')
}
Expect 'it reads' '^web: fetched 200 .*GET' "GET $url/ 1"
Expect 'it changes' 'succeeded.*POST' "POST $url/ 1"
Expect 'it refuses a website that nobody vouches for' '^web: refused: ' "GET https://127.0.0.1:$($ports.site)/ 1"
# The README says so.
Expect 'and one whose certificate does not say how to see whether it was withdrawn' '^web: refused: ' "GET https://localhost:$($ports.bare)/ 1"
Refused 'an administrator cannot use it' 'UnauthorizedAccess' { Connect -name $web }
Expect 'a redirect that ends the helper is a failure' '^web: refused: ' "GET $url/crash 1"
Expect 'and unknown after a change' 'unknown\(' "POST $url/crash 1"
Result 'it really was sent' ((Get-Content "$site\site-log" -Raw) -match 'POST /crash')
$start = Get-Date
Expect 'two at the same time' '^web: fetched 200 .* \| fetched 200 ' "GET $url/slow 2"
$time = [int]((Get-Date) - $start).TotalSeconds
Result 'neither waits for the other' ($time -lt 19) "$time s"
Expect 'an endless redirect has an unknown outcome' 'unknown\(' "POST $url/endless 1"
Expect 'the next one is not affected' '^web: fetched 200 ' "GET $url/ 1"
# The one with the endless redirect has a minute.
try { Until { @(Helpers).Count -eq 0 } 70 } catch {}
Result 'no helper stays' (@(Helpers).Count -eq 0) "$(@(Helpers).Count)"
Begin-As-Service "web POST $url/slow 1"
Until { @(Helpers).Count -eq 1 } 30
$left = @(Helpers)[0].ProcessId
Stop-Service $web
Start-Sleep 1
Result 'a helper ends with its service' (-not (Get-Process -Id $left -ErrorAction SilentlyContinue))
$reply = End-As-Service
Result 'and the outcome is unknown' ($reply -match 'unknown\(status: nil\)') $reply
Expect 'without the service, a change is not sent' '^web: notSent' "POST $url/ 1"
$null = Web-Starts 'web-helper 1'
Expect 'it refuses more than its limit' '^web: (fetched 200 .* \| refused: .*|refused: .* \| fetched 200 .*)$' "GET $url/slow 2"
Stop-Service $web
$false1 = New-Object IO.Pipes.NamedPipeServerStream($web, 'InOut', 5, 'Byte', 'Asynchronous')
$waiting = $false1.WaitForConnectionAsync()
Expect 'a change is not sent to a false one' '^web: notSent' "POST $url/ 1"
$count = 0
try { $count = $false1.ReadAsync((New-Object byte[] 100), 0, 100).Result } catch {}
Result 'which gets nothing' ($count -eq 0) "$count bytes"
$false1.Dispose()
# One that everybody may share, so that only being the first one matters.
$false1 = [Calls]::Listen($web, 'D:(A;;GA;;;WD)')
Result 'it does not start beside a false one' (-not (Web-Starts)) ''
$false1.Dispose()
# A helper that a website has taken over. Two of them, which also try each other.
$null = Web-Starts 'web-spy 64'
Expect 'a taken over helper reaches nothing else' '^web: (fetched 200 spied on \d\d+ programs and \d\d+ threads, found nothing( \| )?){2}$' "GET $url/ 2"
# The same without the protection of the service's own process, which only its number identifies.
$null = Web-Starts 'web-spy 64' 'open-web-service'
$itself = (Get-CimInstance Win32_Service -Filter "Name='$web'").ProcessId
Expect 'without its protection, that helper could end the service' "^web: fetched 200 spied on .*process $itself \S+ right 1(,|\s|$)" "GET $url/ 1"
Get-CimInstance Win32_Process | Where-Object SessionId -eq 0 | ForEach-Object { "$($_.ProcessId) $($_.Name)" } | Out-String -Width 500 | ForEach-Object { $_ -replace '\s*\n', '; ' }
Stop-Service $web
& sc.exe privs $web SeChangeNotifyPrivilege/SeImpersonatePrivilege | Out-Null
Result 'it does not start with more rights' (-not (Web-Starts)) ''
& sc.exe delete $web | Out-Null
$servers | Stop-Process -Force
Remove-Item "Cert:\LocalMachine\Root\$($authority.Thumbprint)"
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

Write-Output '--- Programs that it starts'
function Pings { @(Get-Process ping -ErrorAction SilentlyContinue).Count }
$one = Start-Process "$installed\windows-check.exe" 'run ping -n 60 127.0.0.1' -PassThru -WindowStyle Hidden
Until { (Pings) -eq 1 } 30
$one.Kill()
Start-Sleep 1
Result 'the program ends with the one that started it' ((Pings) -eq 0)
$one = Start-Process "$installed\windows-check.exe" 'run cmd /c "start /b ping -n 60 127.0.0.1"' -PassThru -WindowStyle Hidden
Until { $one.HasExited } 30
Result 'what that program leaves running goes on' ((Pings) -eq 1)
Get-Process ping -ErrorAction SilentlyContinue | Stop-Process -Force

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
        if ((Get-Date) -gt $end) { $found += 'UNREADABLE'; break }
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
  # Windows sometimes writes nothing at all.
  foreach ($i in 1..3) {
    $seen = Crash { As-Program '' }
    if ($seen -match 'MADE-UP') { break }
  }
  if (-not $asked -and $seen -notmatch 'MADE-UP') {
    # Windows' own reports can take minutes here. The second round proves the protection by itself.
    Write-Output "unsure  a crash without protection leaves values behind ($seen): proves nothing on this computer"
  } else { Result "a crash without protection leaves values behind$kind" ($seen -match 'MADE-UP') $seen }
  $seen = Crash { As-Program 'heap' }
  Write-Output "        only without the heap$kind`: $seen"
  $seen = Crash { foreach ($i in 1..3) { As-Program 'protected' } }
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

Write-Output '--- The real commands'
$null = Service-Starts
$reply = Secret doctor
Result 'doctor finds the vault' ($LASTEXITCODE -eq 0 -and $reply -notmatch 'Vault:') $reply
Result 'it warns an administrator' ($reply -match 'This account is an administrator of this computer') $reply
Result 'it says that nothing can approve yet' ($reply -match 'Approving with: nothing') $reply
$reply = Secret doctor --json
$facts = $reply | ConvertFrom-Json
Result 'and the same for programs' ($facts.accountWarning -match 'is an administrator' -and -not $facts.biometrics) $reply
$reply = Secret list
Result 'list' ($LASTEXITCODE -eq 0 -and $reply -match 'made-up/entry') $reply
$reply = Secret generate made-up/generated
Result 'generate, and check what was saved' ($LASTEXITCODE -eq 0) $reply
$null = Secret exists made-up/generated
Result 'it is there' ($LASTEXITCODE -eq 0) "exit code $LASTEXITCODE"
$null = Secret exists made-up/missing
Result 'another is not' ($LASTEXITCODE -eq 2) "exit code $LASTEXITCODE"
$reply = Secret get made-up/entry
Result 'get shows nothing without an approval' ($LASTEXITCODE -eq 1 -and $reply -match '^secret: ') $reply
$reply = Secret service export
Result 'export says that there is no keyring' ($LASTEXITCODE -eq 1 -and $reply -match "keyring isn't available on Windows") $reply
$reply = Secret approve
Result 'nothing is approved in a terminal' ($LASTEXITCODE -eq 1) "exit code $LASTEXITCODE"
$reply = Secret help
Result 'the help is about Windows' ($LASTEXITCODE -eq 0 -and $reply -match 'separate screen' -and $reply -notmatch 'sudo|keyring|secret approve|Touch ID') $reply
Stop-It
$reply = Secret doctor
Result 'doctor notices that the service does not run' ($LASTEXITCODE -eq 1 -and $reply -match 'Vault: The secret service is not running') $reply

Write-Output '--- Remove'
& sc.exe delete $service | Out-Null
Remove-LocalUser $user
Remove-Item -Recurse -Force $data, $shared, $installed, $log, $site
if ($script:failures) { throw "$($script:failures) checks failed" }
Write-Output 'All checks passed.'
