// Stands in for the person at the computer: sees the separate screen, types and clicks there. Only the
// system's account can, so this runs as it. Only for windows-screen.ps1, on a disposable computer.
//
//   person service           starts `person here` in the session of the person at the computer
//   person here              carries out the commands that the script writes to C:\SecretPerson
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wtsapi32.h>
#include <bcrypt.h>

#define COLOR RGB(1, 178, 163)
#define NUDGE (WM_APP + 1)
#define FOLDER L"C:\\SecretPerson\\"

static FILE *out;
static volatile LONG typed, nudged, closed;
static HANDLE ending;
static HDESK first;

static HWND find(wchar_t *desktop) {
  HDESK now = OpenInputDesktop(0, FALSE, GENERIC_ALL);
  DWORD size;
  desktop[0] = 0;
  if (!now) return NULL;
  GetUserObjectInformationW(now, UOI_NAME, desktop, 64 * sizeof(wchar_t), &size);
  // Commands run in their own thread, which has no window yet. The one before is closed, because an open one
  // would keep the separate screen alive after its program ended.
  HDESK before = GetThreadDesktop(GetCurrentThreadId());
  if (SetThreadDesktop(now) && before != first) CloseDesktop(before);
  return FindWindowW(L"secret-question", NULL);
}

static HWND wait_for(int number, int seconds) {
  wchar_t desktop[64];
  for (int i = 0; i < seconds * 20; i++, Sleep(50)) {
    HWND window = find(desktop);
    if (!window) continue;
    HWND one = GetDlgItem(window, number);
    if (number && one && IsWindowEnabled(one)) return one;
    for (int k = 107; !number && k <= 110; k++)
      if ((one = GetDlgItem(window, k)) && IsWindowEnabled(one)) return window;
  }
  fprintf(out, "no question\n");
  return NULL;
}

static void print_text(HWND window, const char *what) {
  static wchar_t text[8192];
  static char bytes[32768];
  if (!window) return;
  // Asks the window itself, because GetWindowText does not cross programs for boxes.
  SendMessageW(window, WM_GETTEXT, 8192, (LPARAM)text);
  WideCharToMultiByte(CP_UTF8, 0, text, -1, bytes, sizeof bytes, NULL, NULL);
  if (bytes[0]) fprintf(out, "%s: %s\n", what, bytes);
}

static void press(WORD key, int up) {
  INPUT one = {.type = INPUT_KEYBOARD, .ki = {.wVk = key, .dwFlags = up ? KEYEVENTF_KEYUP : 0}};
  if (!SendInput(1, &one, sizeof one)) fprintf(out, "key: error %lu\n", GetLastError());
  Sleep(20);
}

static LRESULT CALLBACK window_does(HWND window, UINT message, WPARAM w, LPARAM l) {
  switch (message) {
  case WM_CHAR: InterlockedIncrement(&typed); return 0;
  case NUDGE: InterlockedIncrement(&nudged); return 0;
  case WM_CLOSE: InterlockedIncrement(&closed); return 0;
  }
  return DefWindowProcW(window, message, w, l);
}

/// A window with a colour that a copy of the screen shows, on the desktop that is shown now.
static DWORD WINAPI color(void *is_control) {
  wchar_t desktop[64];
  HWND question = find(desktop);
  WNDCLASSW class = {.lpfnWndProc = window_does, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"person",
    .hbrBackground = CreateSolidBrush(COLOR)};
  RegisterClassW(&class);
  HWND window = CreateWindowExW(WS_EX_TOPMOST | (is_control ? 0 : WS_EX_NOACTIVATE), L"person", L"made-up request",
    WS_POPUP | WS_VISIBLE, 0, 0, 400, 300, NULL, NULL, class.hInstance, NULL);
  // Windows also stops messages from programs with fewer rights. Without that, only the desktop is left.
  UINT all[] = {WM_CHAR, NUDGE, WM_CLOSE};
  for (int i = 0; i < 3; i++) ChangeWindowMessageFilterEx(window, all[i], MSGFLT_ALLOW, NULL);
  UpdateWindow(window);
  if (is_control) question = window;
  unsigned long process, thread = GetWindowThreadProcessId(question, &process);
  FILE *file = _wfopen(is_control ? FOLDER L"window-control.txt" : FOLDER L"window-own.txt", L"w");
  fprintf(file, "%lu %lu %llu %ls\n", process, thread, (unsigned long long)(UINT_PTR)question, desktop);
  fclose(file);
  MSG message;
  while (MsgWaitForMultipleObjects(1, &ending, FALSE, INFINITE, QS_ALLINPUT) != WAIT_OBJECT_0)
    while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE)) {
      TranslateMessage(&message);
      DispatchMessageW(&message);
    }
  DestroyWindow(window);
  return 0;
}

/// A picture of what is shown now.
static void picture(void) {
  wchar_t desktop[64];
  find(desktop);
  int width = GetSystemMetrics(SM_CXSCREEN), height = GetSystemMetrics(SM_CYSCREEN);
  HDC all = GetDC(NULL), copy = CreateCompatibleDC(all);
  BITMAPINFO info = {.bmiHeader = {.biSize = sizeof info.bmiHeader, .biWidth = width, .biHeight = height, .biPlanes = 1, .biBitCount = 24}};
  void *points;
  HBITMAP bitmap = CreateDIBSection(copy, &info, DIB_RGB_COLORS, &points, NULL, 0);
  SelectObject(copy, bitmap);
  BitBlt(copy, 0, 0, width, height, all, 0, 0, SRCCOPY);
  DWORD size = ((width * 3 + 3) & ~3) * height;
  BITMAPFILEHEADER start = {0x4D42, sizeof start + sizeof info.bmiHeader + size, 0, 0, sizeof start + sizeof info.bmiHeader};
  FILE *file = _wfopen(FOLDER L"picture.bmp", L"wb");
  fwrite(&start, sizeof start, 1, file);
  fwrite(&info.bmiHeader, sizeof info.bmiHeader, 1, file);
  fwrite(points, size, 1, file);
  fclose(file);
  fprintf(out, "%d x %d\n", width, height);
}

/// What Windows signs at this moment, read from the memory of the screen's program: the challenge as text, and
/// the SHA-256 of the whole. So the script can look for both in the programs of the person.
static int read_signed(HANDLE process) {
  static char buffer[1 << 20];
  const char start[] = "{\"type\":\"webauthn.get\",\"challenge\":\"";
  const size_t length = sizeof start - 1;
  MEMORY_BASIC_INFORMATION part;
  for (char *at = NULL; VirtualQueryEx(process, at, &part, sizeof part); at = (char *)part.BaseAddress + part.RegionSize) {
    if (part.State != MEM_COMMIT || (part.Protect & (PAGE_GUARD | PAGE_NOACCESS))) continue;
    for (SIZE_T from = 0; from < part.RegionSize; from += sizeof buffer - 1000) {
      SIZE_T count = 0;
      ReadProcessMemory(process, (char *)part.BaseAddress + from, buffer, min(sizeof buffer, part.RegionSize - from), &count);
      for (SIZE_T i = 0; i + 1000 <= count; i++) {
        if (memcmp(buffer + i, start, length)) continue;
        char *end = memchr(buffer + i, '}', 900), *quote = memchr(buffer + i + length, '"', 900);
        if (!end || !quote || quote > end || quote - (buffer + i + length) < 20) continue;
        UCHAR hash[32];
        BCryptHash(BCRYPT_SHA256_ALG_HANDLE, NULL, 0, (PUCHAR)buffer + i, (ULONG)(end + 1 - (buffer + i)), hash, 32);
        FILE *file = _wfopen(FOLDER L"signed.txt", L"w");
        for (int k = 0; k < 32; k++) fprintf(file, "%02x", hash[k]);
        fprintf(file, " %.*s", (int)(quote - (buffer + i + length)), buffer + i + length);
        fclose(file);
        return 1;
      }
    }
  }
  return 0;
}

static void one_command(wchar_t *line) {
  wchar_t *command = line, *rest = wcschr(command, L' '), desktop[64];
  if (rest) *rest++ = 0;
  if (!wcscmp(command, L"question")) {
    HWND window = wait_for(0, rest ? _wtoi(rest) : 20);
    const char *names[] = {"text", "note", "", "", "", "", "", "Hello", "key", "passphrase", "confirm"};
    for (int i = 0; window && i < 11; i++)
      if (names[i][0]) print_text(GetDlgItem(window, 100 + i), names[i]);
  } else if (!wcscmp(command, L"click")) {
    HWND button = wait_for(_wtoi(rest), 20);
    if (button) PostMessageW(button, BM_CLICK, 0, 0);
  } else if (!wcscmp(command, L"early")) {
    // As soon as the button is there, and not only once it may be pressed.
    for (int i = 0; i < 2000; i++, Sleep(5)) {
      HWND window = find(desktop), button = window ? GetDlgItem(window, _wtoi(rest)) : NULL;
      if (!button) continue;
      fprintf(out, "enabled %d\n", IsWindowEnabled(button));
      PostMessageW(window, WM_COMMAND, _wtoi(rest), (LPARAM)button);
      break;
    }
  } else if (!wcscmp(command, L"type")) {
    find(desktop);
    for (wchar_t *c = rest; *c; c++) {
      INPUT both[2] = {{.type = INPUT_KEYBOARD, .ki = {.wScan = *c, .dwFlags = KEYEVENTF_UNICODE}},
        {.type = INPUT_KEYBOARD, .ki = {.wScan = *c, .dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP}}};
      if (SendInput(2, both, sizeof(INPUT)) != 2) fprintf(out, "typing: error %lu\n", GetLastError());
      Sleep(10);
      // How much has arrived in the box that has the keyboard.
      GUITHREADINFO now = {.cbSize = sizeof now};
      GetGUIThreadInfo(GetWindowThreadProcessId(FindWindowW(L"secret-question", NULL), NULL), &now);
      fprintf(out, "%d:%d ", now.hwndFocus ? GetDlgCtrlID(now.hwndFocus) : -1, (int)SendMessageW(now.hwndFocus, WM_GETTEXTLENGTH, 0, 0));
    }
  } else if (!wcscmp(command, L"press")) {
    find(desktop);
    press((WORD)_wtoi(rest), 0);
    press((WORD)_wtoi(rest), 1);
  } else if (!wcscmp(command, L"control-press")) {
    find(desktop);
    press(VK_CONTROL, 0);
    press((WORD)_wtoi(rest), 0);
    press((WORD)_wtoi(rest), 1);
    press(VK_CONTROL, 1);
  } else if (!wcscmp(command, L"paste")) {
    // Without the keyboard, as a menu would.
    HWND box = wait_for(_wtoi(rest), 5);
    if (box) SendMessageW(box, WM_PASTE, 0, 0);
  } else if (!wcscmp(command, L"count")) {
    HWND box = wait_for(_wtoi(rest), 5);
    if (box) fprintf(out, "%d\n", (int)SendMessageW(box, WM_GETTEXTLENGTH, 0, 0));
  } else if (!wcscmp(command, L"keys")) {
    find(desktop);
    int down = 0;
    for (int i = 0; i < 20; i++) {
      press(VK_F13, 0);
      if (GetAsyncKeyState(VK_F13) & 0x8001) down++;
      press(VK_F13, 1);
    }
    fprintf(out, "%d of 20 keys\n", down);
  } else if (!wcscmp(command, L"focus")) {
    HWND window = find(desktop);
    GUITHREADINFO now = {.cbSize = sizeof now};
    GetGUIThreadInfo(GetWindowThreadProcessId(window, NULL), &now);
    fprintf(out, "focus %d, active %d\n", now.hwndFocus ? GetDlgCtrlID(now.hwndFocus) : -1, window && now.hwndActive == window);
  } else if (!wcscmp(command, L"front")) {
    // Windows itself hides what is typed into a window with more rights, so for the control the keys go to
    // a window of the attacker's own level, such as a browser would have.
    find(desktop);
    HWND window = FindWindowW(L"spy", NULL);
    fprintf(out, "front %d\n", window && SetForegroundWindow(window));
  } else if (!wcscmp(command, L"color")) {
    ResetEvent(ending);
    CreateThread(NULL, 0, color, rest && *rest ? (void *)1 : NULL, 0, NULL);
    Sleep(500);
  } else if (!wcscmp(command, L"end-color")) {
    SetEvent(ending);
    Sleep(200);
    fprintf(out, "foreign keys %ld, messages %ld, close %ld\n", typed, nudged, closed);
    typed = nudged = closed = 0;
  } else if (!wcscmp(command, L"shown")) {
    find(desktop);
    fprintf(out, "%ls\n", desktop);
  } else if (!wcscmp(command, L"away")) {
    HDESK normal = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_SWITCHDESKTOP);
    fprintf(out, "switched %d\n", SwitchDesktop(normal));
  } else if (!wcscmp(command, L"helper")) {
    // What the screen's own program may do. There is one in this session, and the service in another.
    WTS_PROCESS_INFOW *all;
    DWORD count, session, size;
    static BYTE buffer[65536];
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    WTSEnumerateProcessesW(NULL, 0, 1, &all, &count);
    for (DWORD i = 0; i < count; i++) {
      HANDLE process, token;
      if (all[i].SessionId != session || wcscmp(all[i].pProcessName, L"secret-screen.exe")) continue;
      process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, all[i].ProcessId);
      BYTE administrators[SECURITY_MAX_SID_SIZE];
      size = sizeof administrators;
      CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, administrators, &size);
      if (!process || !OpenProcessToken(process, TOKEN_QUERY, &token)
        || !GetTokenInformation(token, TokenPrivileges, buffer, sizeof buffer, &size)) {
        fprintf(out, "error %lu\n", GetLastError());
        continue;
      }
      DWORD privileges = ((TOKEN_PRIVILEGES *)buffer)->PrivilegeCount, is_on = 0;
      GetTokenInformation(token, TokenGroups, buffer, sizeof buffer, &size);
      TOKEN_GROUPS *groups = (TOKEN_GROUPS *)buffer;
      for (DWORD k = 0; k < groups->GroupCount; k++)
        if (EqualSid(groups->Groups[k].Sid, administrators) && (groups->Groups[k].Attributes & SE_GROUP_ENABLED)) is_on = 1;
      BOOL is_in_job = FALSE;
      IsProcessInJob(process, NULL, &is_in_job);
      fprintf(out, "helper: %lu privileges, administrator %lu, job %d\n", privileges, is_on, is_in_job);
    }
  } else if (!wcscmp(command, L"signed")) {
    WTS_PROCESS_INFOW *all;
    DWORD count, session;
    int good = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    WTSEnumerateProcessesW(NULL, 0, 1, &all, &count);
    for (DWORD i = 0; i < count && !good; i++)
      if (all[i].SessionId == session && !wcscmp(all[i].pProcessName, L"secret-screen.exe")) {
        HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, all[i].ProcessId);
        good = process && read_signed(process);
      }
    fprintf(out, "signed %d\n", good);
  } else if (!wcscmp(command, L"windows")) {
    // Which windows are on the normal desktop, and whose they are.
    find(desktop);
    for (HWND one = GetTopWindow(NULL); one; one = GetWindow(one, GW_HWNDNEXT)) {
      wchar_t kind[60] = L"";
      unsigned long process;
      GetClassNameW(one, kind, 60);
      GetWindowThreadProcessId(one, &process);
      if (IsWindowVisible(one)) fprintf(out, "window %ls of process %lu\n", kind, process);
    }
  } else if (!wcscmp(command, L"picture")) picture();
  else fprintf(out, "unknown command\n");
}

static DWORD WINAPI carry_out(void *line) {
  one_command(line);
  // Not the one that the whole program began with.
  HDESK last = GetThreadDesktop(GetCurrentThreadId());
  if (last != first && SetThreadDesktop(first)) CloseDesktop(last);
  return 0;
}

static int here(void) {
  ending = CreateEventW(NULL, TRUE, FALSE, NULL);
  first = GetThreadDesktop(GetCurrentThreadId());
  for (int number = 1;; number++) {
    wchar_t path[100], done[100], line[2000] = L"";
    char bytes[2000] = "";
    swprintf(path, 100, FOLDER L"%d.do", number);
    swprintf(done, 100, FOLDER L"%d.part", number);
    while (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) Sleep(20);
    FILE *in = _wfopen(path, L"rb");
    if (in) fread(bytes, 1, sizeof bytes - 1, in), fclose(in);
    MultiByteToWideChar(CP_UTF8, 0, bytes, -1, line, 2000);
    if (!wcscmp(line, L"end")) return 0;
    out = _wfopen(done, L"wb");
    HANDLE thread = CreateThread(NULL, 0, carry_out, line, 0, NULL);
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
    fclose(out);
    swprintf(path, 100, FOLDER L"%d.done", number);
    MoveFileW(done, path);
  }
}

static SERVICE_STATUS_HANDLE status;
static void WINAPI control(DWORD code) { (void)code; }
static void report(DWORD state, DWORD error) {
  SERVICE_STATUS now = {.dwServiceType = SERVICE_WIN32_OWN_PROCESS, .dwCurrentState = state, .dwWin32ExitCode = error};
  SetServiceStatus(status, &now);
}
static void WINAPI service_main(DWORD count, wchar_t **words) {
  (void)count, (void)words;
  status = RegisterServiceCtrlHandlerW(L"SecretPerson", control);
  report(SERVICE_RUNNING, 0);
  HANDLE own, copy;
  DWORD session = WTSGetActiveConsoleSessionId();
  wchar_t program[MAX_PATH], command[MAX_PATH + 10];
  GetModuleFileNameW(NULL, program, MAX_PATH);
  swprintf(command, MAX_PATH + 10, L"\"%ls\" here", program);
  STARTUPINFOW how = {.cb = sizeof how, .lpDesktop = L"winsta0\\default"};
  PROCESS_INFORMATION made;
  int good = OpenProcessToken(GetCurrentProcess(), MAXIMUM_ALLOWED, &own)
    && DuplicateTokenEx(own, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &copy)
    && SetTokenInformation(copy, TokenSessionId, &session, sizeof session)
    && CreateProcessAsUserW(copy, program, command, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &how, &made);
  report(SERVICE_STOPPED, good ? 0 : GetLastError());
}

int wmain(int count, wchar_t **words) {
  if (count > 1 && !wcscmp(words[1], L"here")) return here();
  SERVICE_TABLE_ENTRYW table[] = {{L"SecretPerson", service_main}, {NULL, NULL}};
  return !StartServiceCtrlDispatcherW(table);
}
