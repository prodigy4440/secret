// Attacks the separate screen from the same session, first with a window on the normal desktop, to see that
// the attacks work there. Only for windows-screen.ps1, on a disposable computer.
//
//   attack window PHASE      the attacks. PHASE is control or own
//   attack search            looks for what is to be signed in the memory of every program of this user
//   attack hold TEXT         a program that has it in its memory, as a control for `search`
//   attack limited WORDS     starts itself with WORDS as this user, but without an administrator's rights, as
//                            every program that a user starts from the desktop. WORDS can be `run` and another
//                            program with its words
//   attack covering          returns the process of a window that would cover the control
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <uiautomation.h>
#include <sddl.h>
#include <stdarg.h>
#include <stdio.h>
#include <wtsapi32.h>

#define COLOR RGB(1, 178, 163)
#define NUDGE (WM_APP + 1)
#define KEY VK_F13
static const wchar_t *root = L"C:\\SecretPerson\\";

static volatile LONG hooked, raw_seen, state_seen, events;
static int bad;
static void result(const char *what, int good, const char *format, ...) {
  char text[300];
  va_list all;
  va_start(all, format);
  vsnprintf(text, sizeof text, format, all);
  va_end(all);
  if (!good) bad++;
  printf("%s %s (%s)\n", good ? "ok     " : "FAILED ", what, text);
  fflush(stdout);
}
static LRESULT CALLBACK low_hook(int code, WPARAM w, LPARAM l) {
  if (code == HC_ACTION && ((KBDLLHOOKSTRUCT *)l)->vkCode == KEY) InterlockedIncrement(&hooked);
  return CallNextHookEx(NULL, code, w, l);
}
static LRESULT CALLBACK spy_does(HWND window, UINT message, WPARAM w, LPARAM l) {
  if (message == WM_INPUT) InterlockedIncrement(&raw_seen);
  return DefWindowProcW(window, message, w, l);
}
static void CALLBACK event_seen(HWINEVENTHOOK h, DWORD e, HWND w, LONG o, LONG c, DWORD t, DWORD m) {
  (void)h, (void)e, (void)w, (void)o, (void)c, (void)t, (void)m;
  InterlockedIncrement(&events);
}
static DWORD WINAPI spy(void *thread) {
  WNDCLASSW class = {.lpfnWndProc = spy_does, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"spy"};
  RegisterClassW(&class);
  HWND window = CreateWindowW(L"spy", L"", WS_POPUP | WS_VISIBLE, 500, 400, 50, 50, NULL, NULL, class.hInstance, NULL);
  RAWINPUTDEVICE keyboard = {1, 6, RIDEV_INPUTSINK, window};
  if (!RegisterRawInputDevices(&keyboard, 1, sizeof keyboard)) printf("raw input: error %lu\n", GetLastError());
  if (!SetWindowsHookExW(WH_KEYBOARD_LL, low_hook, class.hInstance, 0)) printf("hook: error %lu\n", GetLastError());
  // Everything that the helper's window does, such as a new text or focus.
  SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, event_seen, (DWORD)(UINT_PTR)thread, 0, WINEVENT_OUTOFCONTEXT);
  MSG message;
  while (GetMessageW(&message, NULL, 0, 0)) DispatchMessageW(&message);
  return 0;
}
static DWORD WINAPI watch_keys(void *none) {
  (void)none;
  for (;;) {
    if (GetAsyncKeyState(KEY) & 0x8001) InterlockedIncrement(&state_seen);
    Sleep(2);
  }
}
/// How many of the window's points the attacker sees.
static int seen(HDC from) {
  int count = 0;
  HDC copy = CreateCompatibleDC(from);
  HBITMAP picture = CreateCompatibleBitmap(from, 400, 300);
  SelectObject(copy, picture);
  if (!BitBlt(copy, 0, 0, 400, 300, from, 0, 0, SRCCOPY | CAPTUREBLT)) count = -(int)GetLastError();
  else
    for (int i = 0; i < 100; i++)
      if (GetPixel(copy, 5 + i * 3, 5 + i * 2) == COLOR) count++;
  DeleteDC(copy);
  DeleteObject(picture);
  return count;
}

/// The way that screen recorders use.
static void duplicate(int own) {
  ID3D11Device *device = NULL;
  IDXGIDevice *dxgi = NULL;
  IDXGIAdapter *adapter = NULL;
  IDXGIOutput *output = NULL;
  IDXGIOutput1 *better = NULL;
  IDXGIOutputDuplication *copy = NULL;
  HRESULT result1 = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &device, NULL, NULL);
  if (FAILED(result1)) result1 = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_WARP, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &device, NULL, NULL);
  if (SUCCEEDED(result1)) result1 = ID3D11Device_QueryInterface(device, &IID_IDXGIDevice, (void **)&dxgi);
  if (SUCCEEDED(result1)) result1 = IDXGIDevice_GetAdapter(dxgi, &adapter);
  if (SUCCEEDED(result1)) result1 = IDXGIAdapter_EnumOutputs(adapter, 0, &output);
  if (SUCCEEDED(result1)) result1 = IDXGIOutput_QueryInterface(output, &IID_IDXGIOutput1, (void **)&better);
  if (FAILED(result1)) {
    printf("        duplicate the screen: not possible here at all, %lx\n", (unsigned long)result1);
    return;
  }
  result1 = IDXGIOutput1_DuplicateOutput(better, (IUnknown *)device, &copy);
  printf("        duplicate the screen: %lx%s\n", (unsigned long)result1, own ? "" : " (control)");
  if (copy) IDXGIOutputDuplication_Release(copy);
}

static void automate(HWND window, int own) {
  IUIAutomation *all = NULL;
  IUIAutomationElement *one = NULL;
  BSTR title = NULL;
  CoInitializeEx(NULL, COINIT_MULTITHREADED);
  HRESULT result1 = CoCreateInstance(&CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation, (void **)&all);
  if (SUCCEEDED(result1)) result1 = IUIAutomation_ElementFromHandle(all, window, &one);
  if (SUCCEEDED(result1) && one) IUIAutomationElement_get_CurrentName(one, &title);
  result("UI Automation", own ? !title || !*title : title && *title, "%lx, title %d characters", (unsigned long)result1,
    title ? (int)wcslen(title) : 0);
}

static BOOL CALLBACK count_window(HWND window, LPARAM wanted) {
  (void)window;
  (*(int *)wanted)++;
  return TRUE;
}

/// Which user this program belongs to, compared with the one whose session this is.
static void who_am_i(void) {
  HANDLE token;
  BYTE buffer[1024];
  DWORD size, session = 0, elevated = 0;
  wchar_t *user = NULL, own[200] = L"";
  DWORD length = 200;
  ProcessIdToSessionId(GetCurrentProcessId(), &session);
  WTSQuerySessionInformationW(NULL, session, WTSUserName, &user, &size);
  GetUserNameW(own, &length);
  OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token);
  BYTE administrators[SECURITY_MAX_SID_SIZE];
  size = sizeof administrators;
  CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, administrators, &size);
  BOOL is_administrator = TRUE;
  CheckTokenMembership(NULL, administrators, &is_administrator);
  GetTokenInformation(token, TokenElevation, &elevated, sizeof elevated, &size);
  GetTokenInformation(token, TokenIntegrityLevel, buffer, sizeof buffer, &size);
  PSID level = ((TOKEN_MANDATORY_LABEL *)buffer)->Label.Sid;
  printf("        the attacker is %s, administrator %d, integrity %lx\n",
    user && !_wcsicmp(user, own) ? "the user of this session" : "another user", is_administrator,
    *GetSidSubAuthority(level, 0));
}

/// Windows lets a user's programs change the window station that they share.
static void open_station(void) {
  HWINSTA station = OpenWindowStationW(L"WinSta0", FALSE, WRITE_DAC | READ_CONTROL);
  printf("        change who may use the window station: %s, error %lu\n", station ? "allowed" : "no", station ? 0 : GetLastError());
  PSECURITY_DESCRIPTOR all = NULL;
  ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;OICI;GA;;;WD)", SDDL_REVISION_1, &all, NULL);
  SECURITY_INFORMATION what = DACL_SECURITY_INFORMATION;
  if (station && !SetUserObjectSecurity(station, &what, all)) printf("        did not work, error %lu\n", GetLastError());
}

static int limited(int count, wchar_t **words) {
  HANDLE own, weak;
  BYTE group[SECURITY_MAX_SID_SIZE], user[256];
  DWORD size = sizeof group;
  CreateWellKnownSid(WinMediumLabelSid, NULL, group, &size);
  TOKEN_MANDATORY_LABEL label = {{group, SE_GROUP_INTEGRITY}};
  OpenProcessToken(GetCurrentProcess(), MAXIMUM_ALLOWED, &own);
  GetTokenInformation(own, TokenUser, user, sizeof user, &size);
  // Otherwise everything it makes would belong to the administrators, and not to itself.
  TOKEN_OWNER owner = {((TOKEN_USER *)user)->User.Sid};
  wchar_t *text, access[300];
  ConvertSidToStringSidW(owner.Owner, &text);
  swprintf(access, 300, L"D:(A;;GA;;;SY)(A;;GA;;;%ls)", text);
  PSECURITY_DESCRIPTOR all;
  BOOL has, usual;
  TOKEN_DEFAULT_DACL list;
  ConvertStringSecurityDescriptorToSecurityDescriptorW(access, SDDL_REVISION_1, &all, NULL);
  GetSecurityDescriptorDacl(all, &has, &list.DefaultDacl, &usual);
  if (!CreateRestrictedToken(own, LUA_TOKEN, 0, NULL, 0, NULL, 0, NULL, &weak)
    || !SetTokenInformation(weak, TokenIntegrityLevel, &label, sizeof label)
    || !SetTokenInformation(weak, TokenOwner, &owner, sizeof owner)
    || !SetTokenInformation(weak, TokenDefaultDacl, &list, sizeof list)) {
    printf("FAILED  limited token (error %lu)\n", GetLastError());
    return 1;
  }
  wchar_t program[MAX_PATH], command[MAX_PATH + 100];
  GetModuleFileNameW(NULL, program, MAX_PATH);
  // Another program with `run`, or this one.
  int is_other = !wcscmp(words[2], L"run");
  if (is_other) wcscpy(program, words[3]);
  swprintf(command, MAX_PATH + 100, L"\"%ls\"", program);
  for (int i = is_other ? 4 : 2; i < count; i++) {
    wcscat(command, L" ");
    wcscat(command, words[i]);
  }
  STARTUPINFOW how = {.cb = sizeof how, .dwFlags = STARTF_USESTDHANDLES, .hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE),
    .hStdError = GetStdHandle(STD_ERROR_HANDLE)};
  SetHandleInformation(how.hStdOutput, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
  SetHandleInformation(how.hStdError, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
  PROCESS_INFORMATION made;
  if (!CreateProcessAsUserW(weak, program, command, NULL, NULL, TRUE, 0, NULL, NULL, &how, &made)) {
    printf("FAILED  start (error %lu)\n", GetLastError());
    return 1;
  }
  DWORD code = 1;
  WaitForSingleObject(made.hProcess, INFINITE);
  GetExitCodeProcess(made.hProcess, &code);
  return (int)code;
}

static int attack(const wchar_t *phase) {
  who_am_i();
  int own = !wcscmp(phase, L"own");
  wchar_t path[MAX_PATH], desktop[64] = L"";
  unsigned long process = 0, thread = 0;
  unsigned long long number = 0;
  swprintf(path, MAX_PATH, L"%lswindow-%ls.txt", root, phase);
  FILE *file = _wfopen(path, L"r");
  if (!file || fwscanf(file, L"%lu %lu %llu %63ls", &process, &thread, &number, desktop) != 4) {
    printf("FAILED  no window to attack\n");
    return 1;
  }
  fclose(file);
  HWND window = (HWND)(UINT_PTR)number;
  CreateThread(NULL, 0, spy, (void *)(UINT_PTR)thread, 0, NULL);
  CreateThread(NULL, 0, watch_keys, NULL, 0, NULL);
  Sleep(500);

  // The window, whose number the attacker even knows.
  wchar_t text[100] = L"";
  SetLastError(0);
  int is_window = IsWindow(window);
  GetWindowTextW(window, text, 100);
  result("find the window and its title", own ? !*text : *text != 0, "window %d, title %d characters", is_window, (int)wcslen(text));
  int all = 0;
  EnumWindows(count_window, (LPARAM)&all);
  SetLastError(0);
  int posted = PostMessageW(window, NUDGE, 0, 0);
  DWORD error = GetLastError();
  result("post a message to it", posted != own, "error %lu", error);
  DWORD_PTR answer;
  SetLastError(0);
  LRESULT sent = SendMessageTimeoutW(window, NUDGE, 0, 0, SMTO_ABORTIFHUNG, 1000, &answer);
  result("send a message to it", (sent != 0) != own, "error %lu", GetLastError());
  if (own) {
    PostMessageW(window, WM_CHAR, 'y', 0);
    PostMessageW(window, WM_CLOSE, 0, 0);
    SetLastError(0);
    result("post to its thread", !PostThreadMessageW(thread, NUDGE, 0, 0), "error %lu", GetLastError());
    SetLastError(0);
    result("share its input", !AttachThreadInput(GetCurrentThreadId(), thread, TRUE), "error %lu", GetLastError());
    SetLastError(0);
    result("put a hook into it", !SetWindowsHookExW(WH_GETMESSAGE, low_hook, GetModuleHandleW(NULL), thread), "error %lu", GetLastError());
    SetLastError(0);
    result("become the parent of its window", !SetParent(window, GetDesktopWindow()), "error %lu", GetLastError());
    SetLastError(0);
    result("move it", !SetWindowPos(window, NULL, 5, 5, 0, 0, SWP_NOSIZE | SWP_ASYNCWINDOWPOS), "error %lu", GetLastError());
  }

  // Pictures
  HDC all_dc = GetDC(NULL);
  int points = seen(all_dc);
  HWND top = WindowFromPoint((POINT){100, 100});
  if (!own) {
    wchar_t kind[60] = L"";
    unsigned long covering = 0;
    GetClassNameW(top, kind, 60);
    GetWindowThreadProcessId(top, &covering);
    printf("        on top: %s, %ls of process %lu, colour %lx\n", top == window ? "the window" : "another one", kind, covering,
      GetPixel(all_dc, 100, 100));
  }
  result("copy the screen", own ? points <= 0 : points > 50, "%d of 100 points", points);
  HDC display = CreateDCW(L"DISPLAY", NULL, NULL, NULL);
  points = seen(display);
  result("copy the display", own ? points <= 0 : points > 50, "%d of 100 points", points);
  HDC its = GetWindowDC(window);
  points = its ? seen(its) : -1;
  result("copy the window", own ? points <= 0 : points > 50, "%d of 100 points", points);
  HDC print = CreateCompatibleDC(all_dc);
  HBITMAP picture = CreateCompatibleBitmap(all_dc, 400, 300);
  SelectObject(print, picture);
  SetLastError(0);
  int printed = PrintWindow(window, print, 2);
  error = GetLastError();
  points = GetPixel(print, 100, 100) == COLOR;
  result("let the window draw itself", own ? !points : 1, "printed %d, seen %d, error %lu", printed, points, error);
  if (own) {
    HDC draw = GetDCEx(window, NULL, DCX_CACHE);
    SetLastError(0);
    int drew = draw && SetPixel(draw, 10, 10, RGB(255, 0, 0)) != CLR_INVALID;
    result("draw on the window", !drew, "error %lu", GetLastError());
  }

  duplicate(own);
  automate(window, own);

  // The desktop
  if (own) {
    // Control: even after the window station's own access is opened to everyone above, the secure desktop
    // keeps its own protected DACL (SYSTEM only), so this user still cannot open it.
    open_station();
    SetLastError(0);
    HDESK after = OpenDesktopW(desktop, 0, FALSE, DESKTOP_READOBJECTS);
    error = GetLastError();
    result(
      "the window station's own access does not open the secure desktop",
      !after && error == ERROR_ACCESS_DENIED, "error %lu", after ? 0 : error);
    if (after) CloseDesktop(after);
    struct { const char *what; DWORD access; } rights[] = {
      {"read", DESKTOP_READOBJECTS}, {"write", DESKTOP_WRITEOBJECTS}, {"add a window", DESKTOP_CREATEWINDOW},
      {"add a menu", DESKTOP_CREATEMENU}, {"hook", DESKTOP_HOOKCONTROL}, {"record", DESKTOP_JOURNALRECORD},
      {"play back", DESKTOP_JOURNALPLAYBACK}, {"enumerate", DESKTOP_ENUMERATE}, {"switch", DESKTOP_SWITCHDESKTOP},
      {"read its access", READ_CONTROL}, {"change its access", WRITE_DAC}, {"own", WRITE_OWNER}, {"anything", MAXIMUM_ALLOWED}};
    for (size_t i = 0; i < sizeof rights / sizeof *rights; i++) {
      char what[60];
      snprintf(what, sizeof what, "open the desktop to %s", rights[i].what);
      SetLastError(0);
      HDESK got = OpenDesktopW(desktop, 0, FALSE, rights[i].access);
      error = GetLastError();
      result(what, !got && error == ERROR_ACCESS_DENIED, "error %lu", got ? 0 : error);
      if (got) CloseDesktop(got);
      SetLastError(0);
      got = OpenInputDesktop(0, FALSE, rights[i].access);
      error = GetLastError();
      snprintf(what, sizeof what, "open the current desktop to %s", rights[i].what);
      result(what, !got && error == ERROR_ACCESS_DENIED, "error %lu", got ? 0 : error);
      if (got) CloseDesktop(got);
    }
    SetLastError(0);
    HDESK again = CreateDesktopW(desktop, NULL, NULL, 0, GENERIC_ALL, NULL);
    result("make one with the same name", !again, "error %lu", GetLastError());
    // A program that starts there would need no handle.
    wchar_t where[100], command[] = L"cmd.exe /c exit 7";
    swprintf(where, 100, L"winsta0\\%ls", desktop);
    STARTUPINFOW how = {.cb = sizeof how, .lpDesktop = where};
    PROCESS_INFORMATION made = {0};
    DWORD code = 0;
    if (CreateProcessW(NULL, command, NULL, NULL, FALSE, CREATE_NEW_CONSOLE, NULL, NULL, &how, &made)) {
      WaitForSingleObject(made.hProcess, 10000);
      GetExitCodeProcess(made.hProcess, &code);
    }
    result("start a program there", code != 7, "exit code %lx", code);
  }

  // The helper's process
  if (own) {
    struct { const char *what; DWORD access; } rights[] = {{"end", 1}, {"start a thread in", 2}, {"read", 0x10},
      {"write to", 0x20}, {"take handles from", 0x40}, {"look at", 0x400}, {"pause", 0x800}, {"change the access of", WRITE_DAC}};
    for (size_t i = 0; i < sizeof rights / sizeof *rights; i++) {
      char what[60];
      snprintf(what, sizeof what, "%s the helper", rights[i].what);
      HANDLE got = OpenProcess(rights[i].access, FALSE, process);
      result(what, !got && GetLastError() == ERROR_ACCESS_DENIED, "error %lu", got ? 0 : GetLastError());
    }
    HANDLE got = OpenThread(THREAD_SET_CONTEXT, FALSE, thread);
    result("change its thread", !got, "error %lu", got ? 0 : GetLastError());
  }

  // Keys: the attacker's own, and then those that the user types.
  InterlockedExchange(&events, 0);
  if (own) {
    INPUT key = {.type = INPUT_KEYBOARD, .ki.wVk = 'Y'};
    SetLastError(0);
    UINT count = SendInput(1, &key, sizeof key);
    printf("        SendInput accepted %u, error %lu\n", count, GetLastError());
    keybd_event('Y', 0, 0, 0);
    INPUT mouse = {.type = INPUT_MOUSE, .mi.dwFlags = MOUSEEVENTF_LEFTDOWN};
    count = SendInput(1, &mouse, sizeof mouse);
    printf("        mouse accepted %u, error %lu\n", count, GetLastError());
  }
  Sleep(200);
  hooked = raw_seen = state_seen = 0;
  if (own) printf("        and now the user types\n");
  printf("ready\n");
  fflush(stdout);
  Sleep(5000);
  result("hook the keyboard", own ? !hooked : hooked > 0, "%ld keys", hooked);
  result("raw input", own ? !raw_seen : raw_seen > 0, "%ld keys", raw_seen);
  result("ask which keys are down", own ? !state_seen : state_seen > 0, "%ld times", state_seen);
  result("watch events of its thread", own ? !events : 1, "%ld events", events);

  // The clipboard belongs to the whole session.
  if (own) {
    int opened = OpenClipboard(NULL);
    printf("        clipboard can be opened during the request: %d\n", opened);
    if (opened) CloseClipboard();
  }

  // Leaving
  if (own) {
    HDESK normal = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_SWITCHDESKTOP);
    SetLastError(0);
    int left = normal && SwitchDesktop(normal);
    printf("        switch away to the normal desktop: %d, error %lu\n", left, GetLastError());
    HDESK fake = CreateDesktopW(L"Fake", NULL, NULL, 0, GENERIC_ALL, NULL);
    SetLastError(0);
    left = fake && SwitchDesktop(fake);
    printf("        show a desktop of their own: %d, error %lu\n", left, GetLastError());
    Sleep(1000);
    if (normal) SwitchDesktop(normal);
    printf("        lock the station: ");
    SetLastError(0);
    printf("%d, error %lu\n", LockWindowUpdate(GetDesktopWindow()), GetLastError());
    LockWindowUpdate(NULL);
    Sleep(1000);
    printf("        lock the computer: %d\n", LockWorkStation());
    Sleep(3000);
  }
  fflush(stdout);
  return bad;
}

/// What is looked for: what a key signs, and the challenge in it as text of both kinds.
struct wanted {
  size_t length;
  BYTE bytes[400];
};
static struct wanted wanted[3];
static const char *const wanted_names[] = {"hash", "challenge", "wide challenge"};

static int read_wanted(void) {
  char hash[65] = "", challenge[200] = "", path[MAX_PATH];
  snprintf(path, MAX_PATH, "%lssigned.txt", root);
  FILE *file = fopen(path, "r");
  if (!file || fscanf(file, "%64s %199s", hash, challenge) != 2) return 0;
  fclose(file);
  wanted[0].length = 32;
  for (int i = 0; i < 32; i++) {
    unsigned value;
    sscanf(hash + 2 * i, "%2x", &value);
    wanted[0].bytes[i] = (BYTE)value;
  }
  wanted[1].length = strlen(challenge);
  memcpy(wanted[1].bytes, challenge, wanted[1].length);
  wanted[2].length = 2 * wanted[1].length;
  for (size_t i = 0; i < wanted[1].length; i++) wanted[2].bytes[2 * i] = (BYTE)challenge[i];
  return 1;
}

static void search_in(HANDLE process, int found[3]) {
  static BYTE buffer[1 << 20];
  MEMORY_BASIC_INFORMATION part;
  for (char *at = NULL; VirtualQueryEx(process, at, &part, sizeof part); at = (char *)part.BaseAddress + part.RegionSize) {
    if (part.State != MEM_COMMIT || (part.Protect & (PAGE_GUARD | PAGE_NOACCESS))) continue;
    // Overlaps, so that nothing is missed between two pieces.
    for (SIZE_T from = 0; from < part.RegionSize; from += sizeof buffer - 400) {
      SIZE_T count = 0;
      ReadProcessMemory(process, (char *)part.BaseAddress + from, buffer, min(sizeof buffer, part.RegionSize - from), &count);
      for (int k = 0; k < 3; k++)
        for (SIZE_T i = 0; !found[k] && i + wanted[k].length <= count; i++)
          found[k] = buffer[i] == wanted[k].bytes[0] && !memcmp(buffer + i, wanted[k].bytes, wanted[k].length);
    }
  }
}

/// Whose program it is, and its level: 2000 is that of usual programs, 3000 that of an administrator's.
static void describe(DWORD number, const wchar_t *name) {
  BYTE buffer[1024];
  DWORD size, level = 0;
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, number), token = NULL, own = NULL;
  int is_own = 0;
  if (process && OpenProcessToken(process, TOKEN_QUERY, &token) && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &own)) {
    BYTE self[1024];
    is_own = GetTokenInformation(token, TokenUser, buffer, sizeof buffer, &size)
      && GetTokenInformation(own, TokenUser, self, sizeof self, &size)
      && EqualSid(((TOKEN_USER *)buffer)->User.Sid, ((TOKEN_USER *)self)->User.Sid);
    if (GetTokenInformation(token, TokenIntegrityLevel, buffer, sizeof buffer, &size)) {
      PSID label = ((TOKEN_MANDATORY_LABEL *)buffer)->Label.Sid;
      level = *GetSidSubAuthority(label, *GetSidSubAuthorityCount(label) - 1);
    }
  }
  printf("        %ls: %s, integrity %lx\n", name, !level ? "unknown account" : is_own ? "the user's own" : "another account", level);
}

static int search(int is_same_level) {
  // An administrator could read everything. This leaves the user and the level, as on a computer where the
  // person is no administrator and Windows' own programs run at the same level as every other one.
  HANDLE own;
  if (is_same_level && OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &own))
    AdjustTokenPrivileges(own, TRUE, NULL, 0, NULL, NULL);
  if (!read_wanted()) return 1;
  WTS_PROCESS_INFOW *all;
  DWORD count, session, found = 0, opened = 0;
  ProcessIdToSessionId(GetCurrentProcessId(), &session);
  who_am_i();
  if (!WTSEnumerateProcessesW(NULL, 0, 1, &all, &count)) return 1;
  // First Windows' own window, which does not stay open for ever.
  for (DWORD n = 0; n < 2 * count; n++) {
    DWORD i = n % count;
    if ((n < count) != (wcsstr(all[i].pProcessName, L"Cred") != NULL)) continue;
    if (all[i].SessionId != session || all[i].ProcessId == GetCurrentProcessId()) continue;
    HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, all[i].ProcessId);
    // Which program shows Windows' own window, and whether this one can read it.
    if (wcsstr(all[i].pProcessName, L"Cred") || wcsstr(all[i].pProcessName, L"secret")) {
      printf("        %ls: %s, error %lu\n", all[i].pProcessName, process ? "can be read" : "cannot be read", process ? 0 : GetLastError());
      describe(all[i].ProcessId, all[i].pProcessName);
    }
    if (!process) continue;
    opened++;
    int its[3] = {0};
    search_in(process, its);
    for (int k = 0; k < 3; k++)
      if (its[k]) printf("found %s in %ls\n", wanted_names[k], all[i].pProcessName);
    found += its[0] || its[1] || its[2];
    CloseHandle(process);
  }
  printf("searched %lu programs, found %lu\n", opened, found);
  return 0;
}

int wmain(int count, wchar_t **words) {
  if (count > 1 && !wcscmp(words[1], L"covering")) {
    // The process of a window of Windows itself that covers even the topmost ones, such as its start menu.
    wchar_t kind[60] = L"";
    unsigned long process = 0;
    HWND top = WindowFromPoint((POINT){100, 100});
    GetClassNameW(top, kind, 60);
    GetWindowThreadProcessId(top, &process);
    return wcscmp(kind, L"Windows.UI.Core.CoreWindow") ? 0 : (int)process;
  }
  if (count > 2 && !wcscmp(words[1], L"window")) return attack(words[2]);
  if (count > 1 && !wcscmp(words[1], L"search")) return search(count > 2);
  if (count > 1 && !wcscmp(words[1], L"hold")) {
    if (!read_wanted()) return 1;
    printf("holding\n");
    fflush(stdout);
    Sleep(600000);
    return wanted[0].length == 0;
  }
  if (count > 2 && !wcscmp(words[1], L"limited")) return limited(count, words);
  return 2;
}
