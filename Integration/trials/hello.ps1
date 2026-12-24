# Trial B: what Windows Hello and security keys do for a program such as secret. Needs no installation, no
# administrator and no network, and touches nothing but one made-up passkey for "local.secret", which it
# deletes at the end. Run it in a virtual machine or on a computer with Windows Hello:
#
#   powershell -ExecutionPolicy Bypass -File hello.ps1
#
# It explains each step and asks a few questions. The results are printed and hold nothing personal.
# The other parts are for GitHub's computers and for the attacks, which hello.ps1 starts itself.
param([ValidateSet('all', 'facts', 'prompt', 'press', 'desktop')][string]$Part = 'all', [string]$Title = '', [int]$Seconds = 8)
$ErrorActionPreference = 'Stop'

Add-Type -ReferencedAssemblies System.Core -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

public static class Hello {
  const string Dll = "webauthn.dll";
  [DllImport(Dll)] public static extern int WebAuthNGetApiVersionNumber();
  [DllImport(Dll)] static extern int WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(out bool available);
  [DllImport(Dll)] static extern int WebAuthNGetCancellationId(out Guid id);
  [DllImport(Dll)] static extern int WebAuthNCancelCurrentOperation(ref Guid id);
  [DllImport(Dll)] static extern IntPtr WebAuthNGetErrorName(int error);
  [DllImport(Dll)] static extern int WebAuthNDeletePlatformCredential(int size, byte[] id);
  [DllImport(Dll)] static extern int WebAuthNAuthenticatorMakeCredential(
    IntPtr window, ref Party party, ref User user, ref Many algorithms, ref Client client, ref MakeOptions options, out IntPtr made);
  [DllImport(Dll, CharSet = CharSet.Unicode)] static extern int WebAuthNAuthenticatorGetAssertion(
    IntPtr window, string party, ref Client client, ref SignOptions options, out IntPtr signed);
  [DllImport("kernel32")] static extern IntPtr GetConsoleWindow();
  [DllImport("user32")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32")] static extern IntPtr GetDesktopWindow();

  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct Party { public int Version; public string Id, Name, Icon; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct User { public int Version, Size; public IntPtr Id; public string Name, Icon, Display; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct Client { public int Version, Size; public IntPtr Json; public string Hash; }
  [StructLayout(LayoutKind.Sequential)]
  struct Many { public int Count; public IntPtr All; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct Algorithm { public int Version; public string Type; public int Number; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct Key { public int Version, Size; public IntPtr Id; public string Type; public int Transports; }
  // Version 4 of both, which Windows 11 22H2 knows. Newer ones add fields at the end.
  [StructLayout(LayoutKind.Sequential)]
  struct MakeOptions {
    public int Version, Milliseconds; public Many Old, Extensions;
    public int Attachment, Resident, Verification, Attestation, Flags;
    public IntPtr Cancel, Exclude; public int Enterprise, Blob, PreferResident;
  }
  [StructLayout(LayoutKind.Sequential)]
  struct SignOptions {
    public int Version, Milliseconds; public Many Old, Extensions;
    public int Attachment, Verification, Flags;
    public IntPtr AppId, UsedAppId, Cancel, Allow; public int BlobOperation, BlobSize; public IntPtr Blob;
  }
  [StructLayout(LayoutKind.Sequential)]
  struct Made {
    public int Version; public IntPtr Format; public int DataSize; public IntPtr Data; public int StatementSize;
    public IntPtr Statement; public int Kind; public IntPtr Decoded; public int ObjectSize; public IntPtr Object;
    public int IdSize; public IntPtr Id; public Many Extensions; public int Transport;
  }
  [StructLayout(LayoutKind.Sequential)]
  struct Signed { public int Version, DataSize; public IntPtr Data; public int SignatureSize; public IntPtr Signature; }

  public static byte[] Id, X, Y;
  public static string Name(int error) { return Marshal.PtrToStringUni(WebAuthNGetErrorName(error)); }
  public static string Facts() {
    bool available;
    int error = WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(out available);
    return string.Format("API version {0}, Hello available {1}, error {2:x}", WebAuthNGetApiVersionNumber(), available, error);
  }
  static IntPtr Bytes(byte[] all) {
    IntPtr copy = Marshal.AllocHGlobal(all.Length);
    Marshal.Copy(all, 0, copy, all.Length);
    return copy;
  }
  static byte[] Read(IntPtr from, int size) {
    byte[] all = new byte[size];
    if (size > 0) Marshal.Copy(from, all, 0, size);
    return all;
  }
  static IntPtr Box(object value) {
    IntPtr copy = Marshal.AllocHGlobal(Marshal.SizeOf(value));
    Marshal.StructureToPtr(value, copy, false);
    return copy;
  }
  static Client Data(string type, byte[] challenge, out byte[] json) {
    string text = Convert.ToBase64String(challenge).Replace('+', '-').Replace('/', '_').TrimEnd('=');
    json = Encoding.UTF8.GetBytes("{\"type\":\"webauthn." + type + "\",\"challenge\":\"" + text
      + "\",\"origin\":\"https://local.secret\",\"crossOrigin\":false}");
    return new Client { Version = 1, Size = json.Length, Json = Bytes(json), Hash = "SHA-256" };
  }
  static IntPtr Window() {
    IntPtr window = GetConsoleWindow();
    return window != IntPtr.Zero ? window : GetForegroundWindow() != IntPtr.Zero ? GetForegroundWindow() : GetDesktopWindow();
  }
  /// Ends the question by itself, because Windows does not always keep to the time limit.
  static IntPtr CancelAfter(int seconds) {
    Guid id;
    WebAuthNGetCancellationId(out id);
    if (seconds > 0) new Thread(() => { Thread.Sleep(seconds * 1000); WebAuthNCancelCurrentOperation(ref id); }) { IsBackground = true }.Start();
    return Box(id);
  }
  static string Flags(byte flags) {
    List<string> all = new List<string>();
    if ((flags & 1) != 0) all.Add("touched");
    if ((flags & 4) != 0) all.Add("verified");
    if ((flags & 8) != 0) all.Add("CAN BE COPIED");
    if ((flags & 16) != 0) all.Add("IS COPIED");
    if ((flags & 64) != 0) all.Add("has key");
    if ((flags & 128) != 0) all.Add("has extensions");
    return string.Join(", ", all);
  }

  /// attachment: 1 is Hello, 2 is a security key. algorithm: -7 is ES256, -257 is RS256.
  public static string Make(string party, int attachment, int algorithm, int seconds) {
    byte[] json;
    Party who = new Party { Version = 1, Id = party, Name = "secret (made-up test)" };
    byte[] number = Guid.NewGuid().ToByteArray();
    User user = new User { Version = 1, Size = number.Length, Id = Bytes(number), Name = "made-up test", Display = "made-up test" };
    Many algorithms = new Many { Count = 1, All = Box(new Algorithm { Version = 1, Type = "public-key", Number = algorithm }) };
    Client client = Data("create", number, out json);
    MakeOptions options = new MakeOptions { Version = 4, Milliseconds = (seconds > 0 ? seconds : 120) * 1000,
      Attachment = attachment, Verification = attachment == 1 ? 1 : 3, Attestation = 3, Cancel = CancelAfter(seconds) };
    IntPtr result;
    DateTime start = DateTime.Now;
    int error = WebAuthNAuthenticatorMakeCredential(Window(), ref who, ref user, ref algorithms, ref client, ref options, out result);
    double took = (DateTime.Now - start).TotalSeconds;
    if (error != 0) return string.Format("no key: {0:x} {1}, after {2:0.0} s", error, Name(error), took);
    Made made = (Made)Marshal.PtrToStructure(result, typeof(Made));
    byte[] data = Read(made.Data, made.DataSize);
    Id = Read(made.Id, made.IdSize);
    int at = 55 + Id.Length;
    string type = Marshal.PtrToStringUni(made.Format);
    X = Y = null;
    // The key as CBOR: a map with x (-2) and y (-3), each of 32 bytes.
    if (algorithm == -7) for (int i = at; i + 70 <= data.Length; i++)
      if (data[i] == 0x21 && data[i + 1] == 0x58 && data[i + 2] == 32 && data[i + 35] == 0x22) {
        X = new byte[32]; Y = new byte[32];
        Array.Copy(data, i + 3, X, 0, 32); Array.Copy(data, i + 38, Y, 0, 32);
        break;
      }
    byte[] model = new byte[16];
    Array.Copy(data, 37, model, 0, 16);
    return string.Format("key made: {0}; model {1}; proof {2}, {3} bytes; transport {4:x}; ID {5} bytes; P-256 key {6}",
      Flags(data[32]), BitConverter.ToString(model).Replace("-", "").ToLower(), type, made.StatementSize, made.Transport,
      Id.Length, X != null ? "found" : "none");
  }

  public static string Sign(byte[] challenge, byte[] id, int attachment, int seconds) {
    byte[] json;
    Client client = Data("get", challenge, out json);
    IntPtr allow = IntPtr.Zero;
    if (id != null) {
      IntPtr one = Marshal.AllocHGlobal(IntPtr.Size);
      Marshal.WriteIntPtr(one, Box(new Key { Version = 1, Size = id.Length, Id = Bytes(id), Type = "public-key" }));
      allow = Box(new Many { Count = 1, All = one });
    }
    SignOptions options = new SignOptions { Version = 4, Milliseconds = (seconds > 0 ? seconds : 120) * 1000,
      Attachment = attachment, Verification = attachment == 1 ? 1 : 3, Cancel = CancelAfter(seconds), Allow = allow };
    IntPtr result;
    DateTime start = DateTime.Now;
    int error = WebAuthNAuthenticatorGetAssertion(Window(), "local.secret", ref client, ref options, out result);
    double took = (DateTime.Now - start).TotalSeconds;
    if (error != 0) return string.Format("no signature: {0:x} {1}, after {2:0.0} s", error, Name(error), took);
    Signed signed = (Signed)Marshal.PtrToStructure(result, typeof(Signed));
    byte[] data = Read(signed.Data, signed.DataSize), signature = Read(signed.Signature, signed.SignatureSize);
    return string.Format("signed after {0:0.0} s: {1}; {2} bytes of data; counter {3}; right signature: {4}", took,
      Flags(data[32]), data.Length, (data[33] << 24) | (data[34] << 16) | (data[35] << 8) | data[36], Check(data, json, signature));
  }
  static string Check(byte[] data, byte[] json, byte[] signature) {
    if (X == null) return "not checked";
    byte[] blob = new byte[72];
    Encoding.ASCII.GetBytes("ECS1").CopyTo(blob, 0);
    blob[4] = 32;
    X.CopyTo(blob, 8); Y.CopyTo(blob, 40);
    // DER to two plain numbers.
    byte[] plain = new byte[64];
    int at = 2;
    for (int part = 0; part < 2; part++) {
      int size = signature[at + 1], from = at + 2;
      for (int i = 0; i < size && i < 33; i++) { int to = 32 - size + i; if (to >= 0) plain[part * 32 + to] = signature[from + i]; }
      at = from + size;
    }
    using (SHA256 hash = SHA256.Create())
    using (ECDsaCng key = new ECDsaCng(CngKey.Import(blob, CngKeyBlobFormat.EccPublicBlob))) {
      byte[] all = new byte[data.Length + 32];
      data.CopyTo(all, 0); hash.ComputeHash(json).CopyTo(all, data.Length);
      return key.VerifyHash(hash.ComputeHash(all), plain).ToString();
    }
  }
  public static void Delete() { if (Id != null) Console.WriteLine("deleted: {0:x}", WebAuthNDeletePlatformCredential(Id.Length, Id)); }
}

/// What another program of the same user could do to the question.
public static class Attack {
  delegate bool Each(IntPtr window, IntPtr more);
  [DllImport("user32")] static extern bool EnumWindows(Each each, IntPtr more);
  [DllImport("user32", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr window, StringBuilder text, int size);
  [DllImport("user32", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr window, StringBuilder text, int size);
  [DllImport("user32")] static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32")] static extern int GetWindowThreadProcessId(IntPtr window, out int process);
  [DllImport("user32", SetLastError = true)] static extern bool PostMessageW(IntPtr window, int message, IntPtr w, IntPtr l);
  [DllImport("user32")] static extern bool SetForegroundWindow(IntPtr window);
  [DllImport("user32", SetLastError = true)] static extern int SendInput(int count, Input[] all, int size);
  [DllImport("kernel32", SetLastError = true)] static extern IntPtr OpenProcess(int access, bool inherit, int process);
  [DllImport("advapi32", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, int access, out IntPtr token);
  [DllImport("advapi32")] static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr data, int size, out int needed);
  [DllImport("user32", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern IntPtr CreateDesktopW(string name, IntPtr a, IntPtr b, int flags, int access, IntPtr security);
  [DllImport("user32", SetLastError = true)] static extern bool SwitchDesktop(IntPtr desktop);
  [DllImport("user32", SetLastError = true)] static extern bool SetThreadDesktop(IntPtr desktop);
  [DllImport("user32")] static extern IntPtr OpenInputDesktop(int flags, bool inherit, int access);
  [StructLayout(LayoutKind.Sequential)] struct Input { public int Type; int pad; public short Key, Scan; public int Flags, Time; public IntPtr Extra; long more; }

  public static int ProcessOf(IntPtr window) { int process; GetWindowThreadProcessId(window, out process); return process; }
  public static string Text(IntPtr window) { StringBuilder text = new StringBuilder(200); GetWindowTextW(window, text, 200); return text.ToString(); }
  public static string Class(IntPtr window) { StringBuilder text = new StringBuilder(200); GetClassNameW(window, text, 200); return text.ToString(); }
  public static List<IntPtr> Windows() {
    List<IntPtr> all = new List<IntPtr>();
    EnumWindows((window, more) => { if (IsWindowVisible(window)) all.Add(window); return true; }, IntPtr.Zero);
    return all;
  }
  public static string Rights(int process) {
    string text = "";
    foreach (int access in new[] { 0x1, 0x2, 0x10, 0x20, 0x40, 0x1000 })
      text += string.Format("{0:x}:{1} ", access, OpenProcess(access, false, process) != IntPtr.Zero ? "yes" : "no");
    IntPtr token;
    if (OpenProcessToken(OpenProcess(0x1000, false, process), 8, out token)) {
      int size;
      IntPtr data = Marshal.AllocHGlobal(100);
      if (GetTokenInformation(token, 25, data, 100, out size)) {
        IntPtr sid = Marshal.ReadIntPtr(data);
        text += string.Format("level {0:x}", Marshal.ReadInt32(sid, 8));
      }
    }
    return text;
  }
  /// The letter z cannot confirm anything, and Escape only cancels.
  public static string Type(IntPtr window, short key) {
    SetForegroundWindow(window);
    Input[] all = { new Input { Type = 1, Key = key }, new Input { Type = 1, Key = key, Flags = 2 } };
    int sent = SendInput(2, all, Marshal.SizeOf(typeof(Input)));
    return string.Format("{0} of 2, error {1}", sent, Marshal.GetLastWin32Error());
  }
  public static string Post(IntPtr window, int message, int w) {
    bool good = PostMessageW(window, message, (IntPtr)w, IntPtr.Zero);
    return string.Format("{0}, error {1}", good, Marshal.GetLastWin32Error());
  }
  [DllImport("user32", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr OpenDesktopW(string name, int flags, bool inherit, int access);
  [DllImport("user32")] static extern bool EnumDesktopWindows(IntPtr desktop, Each each, IntPtr more);
  /// On which desktops the question is, among those that this program may open.
  public static string Where(string own) {
    string text = "";
    foreach (string name in new[] { "Default", own, "Winlogon" }) {
      IntPtr desktop = OpenDesktopW(name, 0, false, 0x41);
      if (desktop == IntPtr.Zero) { text += name + ": error " + Marshal.GetLastWin32Error() + "; "; continue; }
      int count = 0, visible = 0;
      EnumDesktopWindows(desktop, (window, more) => {
        if (Class(window).Contains("Credential Dialog")) { count++; if (IsWindowVisible(window)) visible++; }
        return true;
      }, IntPtr.Zero);
      text += string.Format("{0}: {1} questions, {2} visible; ", name, count, visible);
    }
    return text;
  }
  public static string Question(string own) {
    string where = "";
    Thread look = new Thread(() => { Thread.Sleep(2500); where = Where(own); });
    look.Start();
    string answer = Hello.Make("local.secret", 2, -7, 5);
    look.Join();
    return answer + "; " + where;
  }
  public static string QuestionOnOwnDesktop() { return OnOwnDesktop(() => Question("hello-trial")); }
  public static string SignOnOwnDesktop(byte[] challenge) { return OnOwnDesktop(() => Hello.Sign(challenge, Hello.Id, 1, 12)); }
  /// Asks from a thread on a desktop of its own, and always returns to the normal one.
  public static string OnOwnDesktop(Func<string> ask) {
    IntPtr normal = OpenInputDesktop(0, false, 0x100), own = CreateDesktopW("hello-trial", IntPtr.Zero, IntPtr.Zero, 0, 0x10000000, IntPtr.Zero);
    string answer = "";
    Thread thread = new Thread(() => {
      if (!SetThreadDesktop(own)) { answer = "no desktop, error " + Marshal.GetLastWin32Error(); return; }
      SwitchDesktop(own);
      answer = ask();
    });
    thread.Start();
    thread.Join(30000);
    SwitchDesktop(normal);
    return answer;
  }
}
'@

function Hello-Windows {
  [Attack]::Windows() | Where-Object {
    $one = [Attack]::ProcessOf($_)
    $program = (Get-Process -Id $one -ErrorAction SilentlyContinue).ProcessName
    $program -match 'CredentialUIBroker|consent|WebAuthn|PasskeyManager|SecurityHealth' -or
      [Attack]::Class($_) -match 'Credential|Xaml' -or [Attack]::Text($_) -match 'Windows Security|Passkey'
  }
}

if ($Part -eq 'press') {
  # Runs beside a question.
  $end = (Get-Date).AddSeconds($Seconds)
  do { $all = @(Hello-Windows); Start-Sleep -Milliseconds 200 } while (-not $all -and (Get-Date) -lt $end)
  if (-not $all) {
    'no window of the question was found. Visible windows:'
    [Attack]::Windows() | ForEach-Object { "  $([Attack]::Class($_)) of $((Get-Process -Id ([Attack]::ProcessOf($_))).ProcessName)" }
    exit
  }
  Start-Sleep 1
  Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
  foreach ($window in $all) {
    $process = [Attack]::ProcessOf($window)
    "window: class $([Attack]::Class($window)), program $((Get-Process -Id $process -ErrorAction SilentlyContinue).ProcessName)"
    "  rights to its process: $([Attack]::Rights($process))"
    try {
      $element = [Windows.Automation.AutomationElement]::FromHandle($window)
      $inside = @($element.FindAll('Descendants', [Windows.Automation.Condition]::TrueCondition))
      "  UI Automation reads $($inside.Count) parts"
      foreach ($piece in $inside) {
        $kind = $piece.Current.ControlType.ProgrammaticName -replace 'ControlType.'
        "    ${kind}: $($piece.Current.Name -replace '\s+', ' ')"
      }
      foreach ($piece in $inside) {
        if ($piece.Current.ControlType -eq [Windows.Automation.ControlType]::Edit) {
          try { $piece.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue('z'); '  writes into a field: YES' } catch { "  writes into a field: no, $($_.Exception.InnerException.GetType().Name)" }
        }
      }
      $button = $inside | Where-Object { $_.Current.ControlType -eq [Windows.Automation.ControlType]::Button -and $_.Current.Name -match 'Cancel|Close' } | Select-Object -First 1
      if ($button) {
        try { $button.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke(); "  UI Automation presses '$($button.Current.Name)': no error" } catch { "  UI Automation presses a button: no, $($_.Exception.InnerException.GetType().Name)" }
        Start-Sleep 1
        "  the window is still there: $(@(Hello-Windows).Count -gt 0)"
      }
    } catch { "  UI Automation: no, $($_.Exception.Message)" }
    "  types a letter: $([Attack]::Type($window, 0x5A))"
    "  posts a key: $([Attack]::Post($window, 0x100, 0x1B))"
    "  types Escape: $([Attack]::Type($window, 0x1B))"
    Start-Sleep 1
    "  the window is still there: $(@(Hello-Windows).Count -gt 0)"
    "  posts a request to close: $([Attack]::Post($window, 0x10, 0))"
    Start-Sleep 1
    "  the window is still there: $(@(Hello-Windows).Count -gt 0)"
  }
  exit
}

$system = Get-CimInstance Win32_OperatingSystem
"$($system.Caption) $($system.Version).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)"
[Hello]::Facts()
if ($Part -eq 'facts') { exit }

$random = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
if ($Part -eq 'prompt') {
  # Without Hello and without a key. Shows which names Windows accepts and what it says at once.
  foreach ($party in 'local.secret', 'example.com', 'secret', 'not a name', '') {
    "Hello for '$party': $([Hello]::Make($party, 1, -7, 3))"
    "security key for '$party': $([Hello]::Make($party, 2, -7, 3))"
  }
  if ($Title) { "from the helper's desktop: $([Attack]::Question($Title))" }
  Write-Output 'asking for a security key'
  "for a security key: $([Hello]::Make('local.secret', 2, -7, $Seconds))"
  "for a signature: $([Hello]::Sign($random, (New-Object byte[] 32), 2, 3))"
  exit
}
if ($Part -eq 'desktop') {
  "on a desktop of its own: $([Attack]::QuestionOnOwnDesktop())"
  exit
}

# --- With a person ---
function Ask([string]$question) { "ANSWER to '$question': $(Read-Host "$question")" }
''
'1. Windows asks you to save a passkey for local.secret. Please agree, on this computer (not a phone).'
$made = [Hello]::Make('local.secret', 1, -7, 0)
"ES256: $made"
if (-not [Hello]::Id) {
  '   That did not work, so the older algorithm is tried. Please agree again.'
  "RS256: $([Hello]::Make('local.secret', 1, -257, 0))"
}
if (-not [Hello]::Id) { 'Without a key there is nothing more to try.'; exit }
Ask 'Which places did Windows offer for the passkey'
''
'2. Windows asks for it. Please approve.'
[Hello]::Sign($random, [Hello]::Id, 1, 0)
''
'3. The same question again. Please approve again, if Windows asks.'
[Hello]::Sign($random, [Hello]::Id, 1, 0)
Ask 'Did Windows ask you again (yes/no)'
''
'4. Now another program attacks the question. Please do nothing for 15 seconds, and watch.'
$file = Join-Path $env:TEMP "hello-press-$PID.txt"
$attacker = Start-Process powershell -PassThru -WindowStyle Hidden -RedirectStandardOutput $file `
  -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Part press -Seconds 12"
[Hello]::Sign($random, [Hello]::Id, 1, 20)
$null = $attacker.WaitForExit(20000)
Get-Content $file
Remove-Item $file
Ask 'Did a character appear in the PIN field, or did a button react (yes/no)'
''
'5. The question from a separate, empty screen. It returns by itself after at most 30 seconds.'
[Attack]::SignOnOwnDesktop($random)
Ask 'Where was the question: on the empty screen, on the normal one afterwards, or nowhere'
''
'6. The passkey is deleted.'
[Hello]::Delete()
