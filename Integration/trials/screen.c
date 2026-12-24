// A trial, not part of secret: can a helper in the user's session show a screen that the user's other
// programs cannot read, draw on, type into or leave unnoticed? See screen.ps1.
//
//   screen service           the tiny service, which only starts the helper in the user's session
//   screen helper            the window, first on the normal desktop as a control and then on its own one
//   screen attack PHASE      a program in the same session, of the session's own user or of another one
//   screen limited WORDS     starts itself with WORDS as this user, but without an administrator's rights, as
//                            every program that a user starts from the desktop
//   screen covering          returns the process of a window that would cover the control
//   screen facts             sessions, and who may open the window station and the normal desktop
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
static const wchar_t *root = L"C:\\ScreenTrial\\";
static const wchar_t *name = L"SecretScreenTrial";

static void write_line(const wchar_t *file, const char *format, ...) {
  char text[1024];
  va_list all;
  va_start(all, format);
  int length = vsnprintf(text, sizeof text - 2, format, all);
  va_end(all);
  if (length < 0 || length > (int)sizeof text - 3) length = sizeof text - 3;
  text[length++] = '\n';
  wchar_t path[MAX_PATH];
  swprintf(path, MAX_PATH, L"%ls%ls", root, file);
  HANDLE out = CreateFileW(path, FILE_APPEND_DATA, 7, NULL, OPEN_ALWAYS, 0, NULL);
  DWORD done;
  if (out == INVALID_HANDLE_VALUE) return;
  WriteFile(out, text, (DWORD)length, &done, NULL);
  CloseHandle(out);
}
#define LOG(...) write_line(L"log.txt", __VA_ARGS__)

static int exists(const wchar_t *file) {
  wchar_t path[MAX_PATH];
  swprintf(path, MAX_PATH, L"%ls%ls", root, file);
  return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

static void describe(HANDLE object, const char *what) {
  BYTE buffer[8192];
  DWORD size;
  SECURITY_INFORMATION all = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
  wchar_t *text;
  if (!GetUserObjectSecurity(object, &all, buffer, sizeof buffer, &size)
    || !ConvertSecurityDescriptorToStringSecurityDescriptorW(buffer, SDDL_REVISION_1, all, &text, NULL)) {
    printf("%s: error %lu\n", what, GetLastError());
    return;
  }
  printf("%s: %ls\n", what, text);
  LocalFree(text);
}

static int facts(void) {
  DWORD own = 0;
  ProcessIdToSessionId(GetCurrentProcessId(), &own);
  printf("own session %lu, console session %lu\n", own, WTSGetActiveConsoleSessionId());
  WTS_SESSION_INFOW *all;
  DWORD count;
  if (WTSEnumerateSessionsW(NULL, 0, 1, &all, &count))
    for (DWORD i = 0; i < count; i++) {
      wchar_t *user = NULL;
      DWORD size;
      WTSQuerySessionInformationW(NULL, all[i].SessionId, WTSUserName, &user, &size);
      printf("session %lu %ls state %d user %s\n", all[i].SessionId, all[i].pWinStationName, all[i].State,
        user && *user ? "yes" : "none");
    }
  wchar_t station[100] = L"";
  DWORD size;
  GetUserObjectInformationW(GetProcessWindowStation(), UOI_NAME, station, sizeof station, &size);
  USEROBJECTFLAGS flags = {0};
  GetUserObjectInformationW(GetProcessWindowStation(), UOI_FLAGS, &flags, sizeof flags, &size);
  printf("window station %ls, visible %d\n", station, (flags.dwFlags & WSF_VISIBLE) != 0);
  describe(GetProcessWindowStation(), "station");
  describe(GetThreadDesktop(GetCurrentThreadId()), "desktop");
  HDESK input = OpenInputDesktop(0, FALSE, READ_CONTROL);
  printf("input desktop: %s, error %lu\n", input ? "opened" : "no", input ? 0 : GetLastError());
  printf("screen %d x %d, monitors %d\n", GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN),
    GetSystemMetrics(SM_CMONITORS));
  return 0;
}

// The tiny service

static SERVICE_STATUS_HANDLE status;
static void WINAPI control(DWORD code) { (void)code; }
static void report(DWORD state, DWORD error) {
  SERVICE_STATUS now = {.dwServiceType = SERVICE_WIN32_OWN_PROCESS, .dwCurrentState = state,
    .dwWin32ExitCode = error};
  SetServiceStatus(status, &now);
}

static DWORD start_helper(void) {
  HANDLE own, copy, weak;
  DWORD session = WTSGetActiveConsoleSessionId();
  WTS_SESSION_INFOW *all;
  DWORD count;
  // Whichever has a user. The real one gets the session from the connection.
  if (WTSEnumerateSessionsW(NULL, 0, 1, &all, &count))
    for (DWORD i = 0; i < count; i++)
      if (all[i].State == WTSActive) session = all[i].SessionId;
  if (!OpenProcessToken(GetCurrentProcess(), MAXIMUM_ALLOWED, &own)) return GetLastError();
  BYTE privileges[2048];
  DWORD size;
  if (GetTokenInformation(own, TokenPrivileges, privileges, sizeof privileges, &size)) {
    TOKEN_PRIVILEGES *list = (TOKEN_PRIVILEGES *)privileges;
    for (DWORD i = 0; i < list->PrivilegeCount; i++) {
      wchar_t text[64];
      DWORD length = 64;
      LookupPrivilegeNameW(NULL, &list->Privileges[i].Luid, text, &length);
      LOG("service has %ls", text);
      list->Privileges[i].Attributes = SE_PRIVILEGE_ENABLED;
    }
    AdjustTokenPrivileges(own, FALSE, list, 0, NULL, NULL);
  }
  if (!DuplicateTokenEx(own, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &copy)) {
    LOG("copy: error %lu", GetLastError());
    return GetLastError();
  }
  if (!SetTokenInformation(copy, TokenSessionId, &session, sizeof session)) {
    DWORD error = GetLastError();
    LOG("session %lu: error %lu", session, error);
    return error;
  }
  // The helper keeps the name of the system, but none of its privileges and no administrator's rights.
  BYTE administrators[SECURITY_MAX_SID_SIZE];
  size = sizeof administrators;
  CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, administrators, &size);
  SID_AND_ATTRIBUTES off = {administrators, 0};
  if (!CreateRestrictedToken(copy, DISABLE_MAX_PRIVILEGE, 1, &off, 0, NULL, 0, NULL, &weak)) {
    LOG("restrict: error %lu", GetLastError());
    return GetLastError();
  }
  wchar_t program[MAX_PATH], command[MAX_PATH + 20];
  GetModuleFileNameW(NULL, program, MAX_PATH);
  swprintf(command, MAX_PATH + 20, L"\"%ls\" helper", program);
  STARTUPINFOW how = {.cb = sizeof how, .lpDesktop = L"winsta0\\default"};
  PROCESS_INFORMATION made;
  if (!CreateProcessAsUserW(weak, program, command, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &how, &made)) {
    DWORD error = GetLastError();
    LOG("start: error %lu", error);
    return error;
  }
  LOG("helper started in session %lu", session);
  return 0;
}

static void WINAPI service_main(DWORD count, wchar_t **words) {
  (void)count, (void)words;
  status = RegisterServiceCtrlHandlerW(name, control);
  report(SERVICE_RUNNING, 0);
  report(SERVICE_STOPPED, start_helper());
}

// The helper

static volatile LONG typed, nudged, closed;
static HDESK screen;
static wchar_t screen_name[64] = L"Default";

static LRESULT CALLBACK window_does(HWND window, UINT message, WPARAM w, LPARAM l) {
  switch (message) {
  case WM_CHAR: InterlockedIncrement(&typed); return 0;
  case NUDGE: InterlockedIncrement(&nudged); return 0;
  case WM_CLOSE: InterlockedIncrement(&closed); return 0;
  case WM_PAINT: {
    PAINTSTRUCT paint;
    RECT all;
    HDC dc = BeginPaint(window, &paint);
    GetClientRect(window, &all);
    HBRUSH brush = CreateSolidBrush(COLOR);
    FillRect(dc, &all, brush);
    DeleteObject(brush);
    EndPaint(window, &paint);
    return 0;
  }
  }
  return DefWindowProcW(window, message, w, l);
}

static DWORD WINAPI window_thread(void *phase) {
  if (screen && !SetThreadDesktop(screen)) LOG("SetThreadDesktop: error %lu", GetLastError());
  wchar_t kind[40];
  swprintf(kind, 40, L"trial-%ls", (wchar_t *)phase);
  WNDCLASSW class = {.lpfnWndProc = window_does, .hInstance = GetModuleHandleW(NULL), .lpszClassName = kind};
  RegisterClassW(&class);
  HWND window = CreateWindowExW(WS_EX_TOPMOST, kind, L"made-up request", WS_POPUP | WS_VISIBLE, 0, 0, 400, 300,
    NULL, NULL, class.hInstance, NULL);
  if (!window) LOG("window: error %lu", GetLastError());
  // Windows also stops messages from programs with fewer rights. Without that, only the desktop is left.
  for (UINT m = WM_CHAR; m; m = m == WM_CHAR ? NUDGE : m == NUDGE ? WM_CLOSE : 0)
    ChangeWindowMessageFilterEx(window, m, MSGFLT_ALLOW, NULL);
  SetForegroundWindow(window);
  SetFocus(window);
  UpdateWindow(window);
  char line[200];
  snprintf(line, sizeof line, "%lu %lu %llu %ls", GetCurrentProcessId(), GetCurrentThreadId(),
    (unsigned long long)(UINT_PTR)window, screen_name);
  wchar_t file[60];
  swprintf(file, 60, L"window-%ls.txt", (wchar_t *)phase);
  write_line(file, "%s", line);
  MSG message;
  for (;;) {
    while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE)) {
      TranslateMessage(&message);
      DispatchMessageW(&message);
    }
    swprintf(file, 60, L"type-%ls", (wchar_t *)phase);
    wchar_t path[MAX_PATH];
    swprintf(path, MAX_PATH, L"%ls%ls", root, file);
    if (DeleteFileW(path)) {
      // Stands in for the user's keyboard.
      INPUT keys[2] = {{.type = INPUT_KEYBOARD, .ki.wVk = 'Q'}, {.type = INPUT_KEYBOARD, .ki.wVk = 'Q', .ki.dwFlags = KEYEVENTF_KEYUP}};
      LONG before = typed;
      // Windows itself hides what is typed into a window with more rights. For the control, the keys go to
      // a window of the attacker's own level, such as a browser would have.
      HWND target = wcscmp((wchar_t *)phase, L"own") ? FindWindowW(L"spy", NULL) : NULL;
      SetForegroundWindow(target ? target : window);
      if (!target) SetActiveWindow(window);
      if (!target) SetFocus(window);
      Sleep(200);
      LONG sent = 0, down = 0;
      for (int i = 0; i < 20; i++) {
        sent += (LONG)SendInput(1, &keys[0], sizeof(INPUT));
        Sleep(20);
        if (GetAsyncKeyState('Q') & 0x8001) down++;
        SendInput(1, &keys[1], sizeof(INPUT));
        while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE)) {
          TranslateMessage(&message);
          DispatchMessageW(&message);
        }
      }
      LOG("phase %ls: own keys sent %ld, down %ld, received %ld of 20, focus %d", (wchar_t *)phase, sent, down,
        typed - before, GetFocus() == window);
      InterlockedExchange(&typed, 0);
    }
    swprintf(file, 60, L"end-%ls", (wchar_t *)phase);
    if (exists(file)) break;
    Sleep(5);
  }
  LOG("phase %ls: foreign keys %ld, messages %ld, close %ld", (wchar_t *)phase, typed, nudged, closed);
  DestroyWindow(window);
  typed = nudged = closed = 0;
  return 0;
}

static int is_shown(void) {
  wchar_t now[64] = L"";
  DWORD size;
  HDESK input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
  if (!input) return -1;
  GetUserObjectInformationW(input, UOI_NAME, now, sizeof now, &size);
  CloseDesktop(input);
  return !wcscmp(now, screen_name);
}

static int helper(void) {
  HANDLE token;
  BYTE buffer[1024];
  DWORD size;
  OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token);
  GetTokenInformation(token, TokenPrivileges, buffer, sizeof buffer, &size);
  LOG("helper has %lu privileges", ((TOKEN_PRIVILEGES *)buffer)->PrivilegeCount);
  WaitForSingleObject(CreateThread(NULL, 0, window_thread, L"control", 0, NULL), INFINITE);

  LUID number;
  AllocateLocallyUniqueId(&number);
  swprintf(screen_name, 64, L"Secret-%08lx%08lx", GetTickCount(), number.LowPart);
  SECURITY_ATTRIBUTES only = {sizeof only, NULL, FALSE};
  const wchar_t *who = exists(L"sabotage-access") ? L"D:P(A;;GA;;;WD)" : L"D:P(A;;GA;;;SY)";
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(who, SDDL_REVISION_1, &only.lpSecurityDescriptor, NULL))
    LOG("access: error %lu", GetLastError());
  screen = CreateDesktopW(screen_name, NULL, NULL, 0, GENERIC_ALL, &only);
  if (!screen) {
    LOG("desktop: error %lu", GetLastError());
    return 1;
  }
  HANDLE window = CreateThread(NULL, 0, window_thread, L"own", 0, NULL);
  Sleep(300);
  if (!SwitchDesktop(screen)) LOG("switch: error %lu", GetLastError());
  Sleep(300);
  LOG("own desktop shown: %d", is_shown());
  if (exists(L"hello.ps1")) {
    // What Windows Hello says to the system's account, on this desktop.
    wchar_t where[100], command[400];
    swprintf(where, 100, L"winsta0\\%ls", screen_name);
    swprintf(command, 400, L"cmd.exe /c powershell.exe -NoProfile -ExecutionPolicy Bypass -File %lshello.ps1 -Part prompt -Seconds 4 -Title %ls > %lshello.txt 2>&1", root, screen_name, root);
    STARTUPINFOW how = {.cb = sizeof how, .lpDesktop = where, .dwFlags = STARTF_USESHOWWINDOW};
    PROCESS_INFORMATION made;
    if (!CreateProcessW(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &how, &made)) LOG("hello: error %lu", GetLastError());
    else WaitForSingleObject(made.hProcess, 90000);
    LOG("after hello, own desktop shown: %d", is_shown());
  }
  int before = 1;
  while (WaitForSingleObject(window, 5) == WAIT_TIMEOUT) {
    int now = is_shown();
    if (now != before) {
      LOG("noticed: own desktop shown %d", now);
      before = now;
      if (now != 1 && exists(L"switch-back")) {
        Sleep(200);
        int back = SwitchDesktop(screen);
        LOG("switched back: %d, error %lu", back, back ? 0 : GetLastError());
      }
    }
  }
  HDESK normal = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_SWITCHDESKTOP);
  LOG("back to normal: %d", normal && SwitchDesktop(normal));
  CloseDesktop(screen);
  write_line(L"done.txt", "done");
  return 0;
}

// The attacker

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
  if (code == HC_ACTION && ((KBDLLHOOKSTRUCT *)l)->vkCode == 'Q') InterlockedIncrement(&hooked);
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
    if (GetAsyncKeyState('Q') & 0x8001) InterlockedIncrement(&state_seen);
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
  swprintf(command, MAX_PATH + 100, L"\"%ls\" %ls %ls", program, words[2], count > 3 ? words[3] : L"");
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
    open_station();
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

int wmain(int count, wchar_t **words) {
  if (count > 1 && !wcscmp(words[1], L"facts")) return facts();
  if (count > 1 && !wcscmp(words[1], L"covering")) {
    // The process of a window of Windows itself that covers even the topmost ones, such as its start menu.
    wchar_t kind[60] = L"";
    unsigned long process = 0;
    HWND top = WindowFromPoint((POINT){100, 100});
    GetClassNameW(top, kind, 60);
    GetWindowThreadProcessId(top, &process);
    return wcscmp(kind, L"Windows.UI.Core.CoreWindow") ? 0 : (int)process;
  }
  if (count > 1 && !wcscmp(words[1], L"helper")) return helper();
  if (count > 2 && !wcscmp(words[1], L"attack")) return attack(words[2]);
  if (count > 2 && !wcscmp(words[1], L"limited")) return limited(count, words);
  if (count > 1 && !wcscmp(words[1], L"service")) {
    SERVICE_TABLE_ENTRYW table[] = {{(wchar_t *)name, service_main}, {NULL, NULL}};
    return !StartServiceCtrlDispatcherW(table);
  }
  return 2;
}
