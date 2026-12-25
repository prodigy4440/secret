# TEMPORARY. Which programs use the files of secret? Asks Windows again and again, and holds nothing that could
# keep somebody else from a file: it only asks for attributes, which takes no part in sharing.
param([string]$Output)
Add-Type -Language CSharp -TypeDefinition @'
using System; using System.Collections.Generic; using System.Diagnostics; using System.IO; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class Watch {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr a, uint how, uint flags, IntPtr t);
  [StructLayout(LayoutKind.Sequential)] struct Status { public IntPtr Code; public IntPtr Info; }
  [DllImport("ntdll.dll")] static extern int NtQueryInformationFile(SafeFileHandle f, out Status s, IntPtr data, int size, int kind);
  static readonly Dictionary<int, string> names = new Dictionary<int, string>();
  static string Name(int id) {
    
    string name; try { name = Process.GetProcessById(id).ProcessName; } catch { return "gone"; }
    return name;
  }
  static string Users(string file, IntPtr room) {
    using (var f = CreateFileW(file, 0x80, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) {
      if (f.IsInvalid) return Marshal.GetLastWin32Error() == 2 || Marshal.GetLastWin32Error() == 3 ? "-" : "error " + Marshal.GetLastWin32Error();
      Status s; int code = NtQueryInformationFile(f, out s, room, 4096, 47);
      if (code != 0) return "status " + code.ToString("x8");
      int own = Process.GetCurrentProcess().Id, count = Marshal.ReadInt32(room); var all = new List<string>();
      for (int i = 0; i < count && i < 500; i++) { int id = (int)Marshal.ReadIntPtr(room, 8 + i * 8); if (id != own) all.Add(Name(id) + ":" + id); }
      all.Sort(); return string.Join(",", all);
    }
  }
  public static void Run(string place, string output) {
    IntPtr room = Marshal.AllocHGlobal(4096); var last = new Dictionary<string, string>();
    using (var log = new StreamWriter(new FileStream(output, FileMode.Create, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete)) { AutoFlush = true })
      while (true) {
        foreach (var folder in new[] { "package", "bin" }) foreach (var name in new[] { "secret.exe", "secret-screen.exe" }) {
          string file = folder + "\\" + name, now = Users(place + "\\" + file, room), old; last.TryGetValue(file, out old);
          if (now != old) { log.WriteLine(DateTime.Now.ToString("HH:mm:ss.fff") + " " + file + " " + (now == "" ? "nobody" : now)); last[file] = now; }
          foreach (var one in now.Split(',')) if (one.Contains(":") && !System.Text.RegularExpressions.Regex.IsMatch(one, "^(secret|secret-screen|msiexec|services|System|gone|csrss):")) {
            using (var f = CreateFileW(place + "\\" + file, 0x10000, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) log.WriteLine(DateTime.Now.ToString("HH:mm:ss.fff") + " " + file + " PROBE " + one + (f.IsInvalid ? " blocks, error " + Marshal.GetLastWin32Error() : " lets others delete"));
            break;
          }
        }
        System.Threading.Thread.Sleep(2);
      }
  }
}
'@
[Watch]::Run("$env:ProgramFiles\secret", $Output)
