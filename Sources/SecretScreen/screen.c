#include "screen.h"

#include <commctrl.h>
#include <imm.h>
#include <objbase.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// The question itself, on a desktop that only the system's account can open. Whoever types or clicks there is
// a person at the computer. If Windows shows another screen meanwhile, the question ends.
//
// A key signs only after the click, on the normal desktop, where Windows asks for the finger or the PIN. What
// it signs arrives only then, and goes to nobody but Windows.

#define LARGEST 65536
#define LINES 2048

struct question {
  uint8_t ways;
  uint32_t seconds;
  wchar_t text[LARGEST / 2];
  /// What went wrong before.
  wchar_t note[512];
};

static win_pipe *pipe;
static struct question question;
static HDESK screen;
static wchar_t screen_name[64];
static HWND window;
static HANDLE shown, answered;
/// What the user did, and what they typed as UTF-8.
static uint8_t outcome;
static char typed[4096];
static int typed_count;
static ULONGLONG deadline, usable;

enum { TEXT_BOX = 100, NOTE, FIRST, SECOND, FIRST_NAME, SECOND_NAME, TIME, HELLO, KEY, PASSPHRASE, CONFIRM };
enum { NEW_QUESTION = WM_APP + 1 };

static int is_new(void) { return (question.ways & WAY_NEW_PASSPHRASE) != 0; }
static int takes_text(void) { return (question.ways & (WAY_PASSPHRASE | WAY_NEW_PASSPHRASE)) != 0; }

// MARK: Messages

static int read_message(uint32_t milliseconds, uint8_t **data, uint32_t *count) {
  uint8_t size[4];
  if (win_pipe_read(pipe, size, 4, milliseconds)) return 0;
  *count = size[0] | size[1] << 8 | size[2] << 16 | (uint32_t)size[3] << 24;
  if (*count == 0 || *count > LARGEST) return 0;
  *data = calloc(1, *count);
  if (*data && !win_pipe_read(pipe, *data, *count, 10000)) return 1;
  free(*data);
  return 0;
}

/// Text as the service sends it: its length in two bytes, then UTF-16.
static int take_text(const uint8_t **from, const uint8_t *end, wchar_t *to, uint32_t room) {
  if (end - *from < 2) return 0;
  uint32_t count = (*from)[0] | (*from)[1] << 8;
  *from += 2;
  if ((uint32_t)(end - *from) < count * 2 || count >= room) return 0;
  memcpy(to, *from, count * 2);
  to[count] = 0;
  *from += count * 2;
  return wcslen(to) == count;
}

static int read_question(uint32_t milliseconds) {
  uint8_t *data;
  uint32_t count;
  if (!read_message(milliseconds, &data, &count)) return 0;
  const uint8_t *next = data + 4, *end = data + count;
  int good = count >= 4 && data[0] == SHOW;
  if (good) {
    question.ways = data[1];
    question.seconds = data[2] | data[3] << 8;
    good = question.ways && question.ways < 32 && question.seconds >= 1 && question.seconds <= 200
      && take_text(&next, end, question.text, LARGEST / 2) && question.text[0]
      && take_text(&next, end, question.note, 512) && next == end;
  }
  free(data);
  return good;
}

// MARK: The window

static HFONT font, large;
static int scale(int size) { return MulDiv(size, (int)GetDpiForWindow(window), 96); }

static HWND control(int number) { return GetDlgItem(window, number); }

static void finish(uint8_t how) {
  if (outcome) return;
  outcome = how;
  // Shows that it was accepted, until the next question.
  for (int i = HELLO; i <= CONFIRM; i++)
    if (control(i)) EnableWindow(control(i), FALSE);
  SetEvent(answered);
}

static HWND add(const wchar_t *kind, const wchar_t *text, DWORD style, int number) {
  return CreateWindowExW(
    !wcscmp(kind, L"EDIT") ? WS_EX_CLIENTEDGE : 0, kind, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, window,
    (HMENU)(INT_PTR)number, GetModuleHandleW(NULL), NULL);
}

/// Nothing comes in from the clipboard, which every program can fill, and nothing leaves by it.
static LRESULT CALLBACK box_does(HWND box, UINT message, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR none) {
  (void)id, (void)none;
  switch (message) {
  case WM_PASTE: case WM_COPY: case WM_CUT: case WM_CONTEXTMENU: case WM_DROPFILES: case EM_UNDO: return 0;
  }
  return DefSubclassProc(box, message, w, l);
}

static void fill(void) {
  for (int i = TEXT_BOX; i <= CONFIRM; i++)
    if (control(i)) DestroyWindow(control(i));
  // Tab goes through these in this order. A screen reader reads each name before its box.
  HWND text = add(L"EDIT", question.text, WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_READONLY, TEXT_BOX);
  SetWindowSubclass(text, box_does, 1, 0);
  add(L"STATIC", question.note, SS_NOPREFIX, NOTE);
  if (takes_text()) {
    for (int i = 0; i <= is_new(); i++) {
      add(L"STATIC", i ? L"Type it again:" : is_new() ? L"New passphrase:" : L"Passphrase:", 0, i ? SECOND_NAME : FIRST_NAME);
      HWND box = add(L"EDIT", L"", WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL, i ? SECOND : FIRST);
      SendMessageW(box, EM_SETLIMITTEXT, 1024, 0);
      SetWindowSubclass(box, box_does, 1, 0);
    }
  }
  const DWORD button = WS_TABSTOP | WS_DISABLED;
  if (question.ways & WAY_HELLO) add(L"BUTTON", L"Continue with Windows &Hello", button, HELLO);
  if (question.ways & WAY_KEY) add(L"BUTTON", L"Continue with a security &key", button, KEY);
  if (takes_text()) add(L"BUTTON", L"Use this &passphrase", button | BS_DEFPUSHBUTTON, PASSPHRASE);
  if (question.ways & WAY_CONFIRM) add(L"BUTTON", L"C&ontinue", button, CONFIRM);
  add(L"BUTTON", L"&Cancel", WS_TABSTOP, IDCANCEL);
  add(L"STATIC", L"", 0, TIME);
}

/// From top to bottom, in a window in the middle of the first monitor.
static void place(void) {
  RECT all = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
  NONCLIENTMETRICSW usual = {.cbSize = sizeof usual};
  SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof usual, &usual, 0, GetDpiForWindow(window));
  if (font) DeleteObject(font);
  if (large) DeleteObject(large);
  font = CreateFontIndirectW(&usual.lfMessageFont);
  usual.lfMessageFont.lfHeight = usual.lfMessageFont.lfHeight * 5 / 4;
  large = CreateFontIndirectW(&usual.lfMessageFont);
  int edge = scale(24), line = scale(26), gap = scale(10);
  int width = min(scale(680), all.right - 2 * edge), inner = width - 2 * edge;
  int order[] = {TEXT_BOX, NOTE, FIRST_NAME, FIRST, SECOND_NAME, SECOND, HELLO, KEY, PASSPHRASE, CONFIRM, IDCANCEL, TIME};
  int count = sizeof order / sizeof *order, needed = 2 * edge;
  for (int i = 1; i < count; i++)
    if (control(order[i])) needed += line + (order[i] >= HELLO || order[i] == IDCANCEL ? scale(8) : 0) + gap;
  int height = min(needed + scale(400), all.bottom - 2 * edge), y = edge;
  for (int i = 0; i < count; i++) {
    HWND one = control(order[i]);
    if (!one) continue;
    int tall = order[i] == TEXT_BOX ? height - needed - gap : line + (order[i] >= HELLO || order[i] == IDCANCEL ? scale(8) : 0);
    SetWindowPos(one, NULL, edge, y, inner, tall, SWP_NOZORDER | SWP_NOACTIVATE);
    SendMessageW(one, WM_SETFONT, (WPARAM)(order[i] == TEXT_BOX ? large : font), TRUE);
    y += tall + gap;
  }
  SetWindowPos(window, HWND_TOP, (all.right - width) / 2, (all.bottom - height) / 2, width, height, SWP_SHOWWINDOW);
}

/// -1 while Windows shows a screen that belongs to itself, such as the one for signing in.
static int is_shown(void) {
  wchar_t now[64] = L"";
  DWORD size;
  HDESK input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
  if (!input) return -1;
  int good = GetUserObjectInformationW(input, UOI_NAME, now, sizeof now, &size) && !wcscmp(now, screen_name);
  CloseDesktop(input);
  return good;
}

static void take_passphrase(void) {
  wchar_t first[1025] = L"", second[1025] = L"";
  int count = GetWindowTextW(control(FIRST), first, 1025);
  if (is_new()) GetWindowTextW(control(SECOND), second, 1025);
  const wchar_t *problem = NULL;
  if (count == 0) problem = L"Type the passphrase first.";
  else if (is_new() && wcscmp(first, second)) problem = L"They were different. Type both again.";
  if (problem) {
    SetWindowTextW(control(NOTE), problem);
    SetWindowTextW(control(FIRST), L"");
    if (is_new()) SetWindowTextW(control(SECOND), L"");
    SetFocus(control(FIRST));
  } else {
    typed_count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, first, count, typed, sizeof typed, NULL, NULL);
    SetWindowTextW(control(NOTE), L"Checking the passphrase\x2026");
    finish(typed_count > 0 ? TYPED : CANCELLED);
  }
  SecureZeroMemory(first, sizeof first);
  SecureZeroMemory(second, sizeof second);
}

static void look_around(void) {
  ULONGLONG now = GetTickCount64();
  static int left = -1;
  if (is_shown() != 1) finish(SWITCHED_AWAY);
  if (now >= deadline) finish(TIME_IS_UP);
  if (usable && now >= usable) {
    usable = 0;
    for (int i = HELLO; i <= CONFIRM; i++)
      if (control(i)) EnableWindow(control(i), TRUE);
    if (takes_text()) SetFocus(control(FIRST));
  }
  int seconds = now < deadline ? (int)((deadline - now + 999) / 1000) : 0;
  if (seconds != left) {
    wchar_t text[60];
    swprintf(text, 60, L"This closes in %d seconds.", left = seconds);
    SetWindowTextW(control(TIME), text);
  }
}

static LRESULT CALLBACK window_does(HWND its, UINT message, WPARAM w, LPARAM l) {
  switch (message) {
  case WM_COMMAND:
    // Not for what was typed before the screen appeared.
    if (outcome || (usable && LOWORD(w) != IDCANCEL)) return 0;
    switch (LOWORD(w)) {
    case HELLO: finish(CHOSE_HELLO); break;
    case KEY: finish(CHOSE_KEY); break;
    case CONFIRM: finish(CONFIRMED); break;
    case PASSPHRASE: case IDOK:
      if (takes_text()) take_passphrase();
      break;
    case IDCANCEL: finish(CANCELLED); break;
    }
    return 0;
  case WM_CLOSE: finish(CANCELLED); return 0;
  case WM_TIMER: look_around(); return 0;
  case WM_DISPLAYCHANGE: case WM_DPICHANGED: case WM_SETTINGCHANGE: place(); return 0;
  case NEW_QUESTION:
    window = its;
    fill();
    place();
    usable = GetTickCount64() + 1000;
    SetForegroundWindow(its);
    SetFocus(control(TEXT_BOX));
    // Otherwise the whole text would be marked.
    SendMessageW(control(TEXT_BOX), EM_SETSEL, 0, 0);
    // Not before the new question is there, or a late click on the old one would answer it.
    outcome = 0;
    return 0;
  }
  return DefWindowProcW(its, message, w, l);
}

/// Nothing else is on this desktop, so every monitor gets an empty window.
static BOOL CALLBACK cover(HMONITOR monitor, HDC none, LPRECT all, LPARAM data) {
  (void)monitor, (void)none, (void)data;
  CreateWindowExW(WS_EX_NOACTIVATE, L"secret-behind", L"", WS_POPUP | WS_VISIBLE | WS_DISABLED, all->left, all->top,
    all->right - all->left, all->bottom - all->top, NULL, NULL, GetModuleHandleW(NULL), NULL);
  return TRUE;
}

static DWORD WINAPI run_window(void *layout) {
  if (!SetThreadDesktop(screen)) return 1;
  // The keys that the user has in front of them. Without this, they would be those of the system's account.
  if (layout) ActivateKeyboardLayout(layout, KLF_SETFORPROCESS);
  HINSTANCE own = GetModuleHandleW(NULL);
  WNDCLASSW behind = {.lpfnWndProc = DefWindowProcW, .hInstance = own, .lpszClassName = L"secret-behind",
    .hbrBackground = GetSysColorBrush(COLOR_DESKTOP), .hCursor = LoadCursorW(NULL, IDC_ARROW)};
  WNDCLASSW front = {.lpfnWndProc = window_does, .hInstance = own, .lpszClassName = L"secret-question",
    .hbrBackground = GetSysColorBrush(COLOR_BTNFACE), .hCursor = LoadCursorW(NULL, IDC_ARROW)};
  if (!RegisterClassW(&behind) || !RegisterClassW(&front)) return 1;
  EnumDisplayMonitors(NULL, NULL, cover, 0);
  window = CreateWindowExW(WS_EX_CONTROLPARENT | WS_EX_DLGMODALFRAME, L"secret-question", L"secret",
    WS_POPUP | WS_CAPTION | WS_CLIPCHILDREN, 0, 0, 100, 100, NULL, NULL, own, NULL);
  if (!window || !SetTimer(window, 1, 100, NULL)) return 1;
  SendMessageW(window, NEW_QUESTION, 0, 0);
  if (!SwitchDesktop(screen)) return 1;
  SetEvent(shown);
  MSG message;
  while (GetMessageW(&message, NULL, 0, 0) > 0) {
    if (IsDialogMessageW(window, &message)) continue;
    TranslateMessage(&message);
    DispatchMessageW(&message);
  }
  return 0;
}

// MARK: The normal desktop

static HDESK normal;

static uint32_t milliseconds_left(void) {
  ULONGLONG now = GetTickCount64();
  return now < deadline ? (uint32_t)(deadline - now) : 1;
}

/// Only from the own screen. If the user went to another one, nobody takes them away from there.
static void leave(void) {
  if (normal && is_shown() == 1) SwitchDesktop(normal);
}

struct wait {
  HANDLE done;
  uint8_t cancellation[16];
};
static DWORD WINAPI watch_service(void *data) {
  struct wait *wait = data;
  // The service closes the connection when nobody needs the answer any more.
  if (win_pipe_wait(pipe, wait->done)) win_credential_cancel(wait->cancellation);
  return 0;
}

/// What to sign, with its length in two bytes, and then the number of the key.
static uint32_t sign(HWND parent, int is_hello, const uint8_t *data, uint32_t count) {
  static win_bytes authenticator, signature;
  uint32_t signs = count > 3 ? data[1] | data[2] << 8 : 0;
  struct wait wait = {.done = CreateEventW(NULL, TRUE, FALSE, NULL)};
  if (!wait.done || signs == 0 || signs >= count - 3) return ERROR_INVALID_DATA;
  uint32_t error = win_credential_cancellation(wait.cancellation);
  if (error) return error;
  HANDLE watching = CreateThread(NULL, 0, watch_service, &wait, 0, NULL);
  error = win_credential_sign(parent, is_hello, (win_text)L"local.secret", data + 3, signs, data + 3 + signs,
    count - 3 - signs, milliseconds_left(), wait.cancellation, &authenticator, &signature);
  SetEvent(wait.done);
  if (watching) WaitForSingleObject(watching, 5000);
  if (error) return error;
  static uint8_t both[2 + 2 * sizeof authenticator.data];
  both[0] = (uint8_t)authenticator.count;
  both[1] = (uint8_t)(authenticator.count >> 8);
  memcpy(both + 2, authenticator.data, authenticator.count);
  memcpy(both + 2 + authenticator.count, signature.data, signature.count);
  send_message(pipe, SIGNED, both, 2 + authenticator.count + signature.count);
  return 0;
}

/// The name of the account, which Windows shows and keeps with the key. Nothing here is a secret.
static uint32_t make(HWND parent, int is_hello, const uint8_t *data, uint32_t count) {
  static win_bytes made;
  wchar_t user[300];
  const uint8_t *next = data + 1;
  int available = 1;
  if (!take_text(&next, data + count, user, 300) || next != data + count) return ERROR_INVALID_DATA;
  if (is_hello && (win_hello_available(&available) || !available)) return (uint32_t)NTE_DEVICE_NOT_FOUND;
  uint32_t error = win_credential_new(parent, is_hello, (win_text)L"local.secret", (win_text)user, "{}", 2,
    milliseconds_left(), &made);
  if (!error) send_message(pipe, MADE, made.data, made.count);
  return error;
}

static void use_key(int is_hello) {
  leave();
  // The window that Windows needs for its own one. It belongs to this program, so others cannot use it.
  HWND parent = CreateWindowExW(WS_EX_TOOLWINDOW, L"STATIC", L"secret", WS_POPUP | WS_VISIBLE,
    GetSystemMetrics(SM_CXSCREEN) / 2, GetSystemMetrics(SM_CYSCREEN) / 3, 1, 1, NULL, NULL, GetModuleHandleW(NULL), NULL);
  if (parent) SetForegroundWindow(parent);
  uint8_t *data = NULL;
  uint32_t count = 0, error = ERROR_INVALID_DATA;
  // Only now does the service say what to sign.
  if (send_message(pipe, is_hello ? CHOSE_HELLO : CHOSE_KEY, NULL, 0) && read_message(10000, &data, &count)) {
    if (data[0] == SIGN) error = sign(parent, is_hello, data, count);
    if (data[0] == MAKE) error = make(parent, is_hello, data, count);
    SecureZeroMemory(data, count);
    free(data);
  }
  if (parent) DestroyWindow(parent);
  if (error) send_message(pipe, KEY_FAILED, &error, sizeof error);
}

/// Returns 0 when nobody has another question.
static int answer(void) {
  if (win_pipe_wait(pipe, answered)) return 0;
  uint8_t how = outcome;
  if (how == TYPED) {
    send_message(pipe, TYPED, typed, (uint32_t)typed_count);
    SecureZeroMemory(typed, sizeof typed);
  } else if (how == CHOSE_KEY || how == CHOSE_HELLO) use_key(how == CHOSE_HELLO);
  else send_message(pipe, how, NULL, 0);
  // Otherwise the service closes the connection.
  if (!read_question(60000) || (is_shown() != 1 && !SwitchDesktop(screen))) return 0;
  ResetEvent(answered);
  deadline = GetTickCount64() + question.seconds * 1000ULL;
  SendMessageW(window, NEW_QUESTION, 0, 0);
  return 1;
}

static int show_question(void) {
  uint8_t random[16];
  GUID number;
  if (FAILED(CoCreateGuid(&number))) return 0;
  memcpy(random, &number, sizeof random);
  wcscpy(screen_name, L"secret-");
  for (int i = 0; i < 16; i++) swprintf(screen_name + 7 + 2 * i, 3, L"%02x", random[i]);
  SECURITY_ATTRIBUTES only = {.nLength = sizeof only};
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;;GA;;;SY)", SDDL_REVISION_1, &only.lpSecurityDescriptor, NULL)) return 0;
  normal = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_SWITCHDESKTOP | DESKTOP_READOBJECTS);
  screen = CreateDesktopW(screen_name, NULL, NULL, 0, GENERIC_ALL, &only);
  LocalFree(only.lpSecurityDescriptor);
  shown = CreateEventW(NULL, TRUE, FALSE, NULL);
  answered = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (!normal || !screen || !shown || !answered) return 0;
  deadline = GetTickCount64() + question.seconds * 1000ULL;
  HKL layout = GetKeyboardLayout(GetWindowThreadProcessId(GetForegroundWindow(), NULL));
  HANDLE both[2] = {shown, CreateThread(NULL, 0, run_window, layout, 0, NULL)};
  if (!both[1] || WaitForMultipleObjects(2, both, FALSE, 10000) != WAIT_OBJECT_0) return 0;
  while (answer()) {}
  return 1;
}

int show(HANDLE handle) {
  pipe = win_pipe_adopt(handle);
  // No input method of another maker comes into this process.
  ImmDisableIME((DWORD)-1);
  if (!pipe || GetSystemMetrics(SM_REMOTESESSION)) return 1;
  SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
  INITCOMMONCONTROLSEX all = {sizeof all, ICC_STANDARD_CLASSES};
  InitCommonControlsEx(&all);
  if (!read_question(10000)) return 1;
  if (!show_question()) send_message(pipe, BROKEN, NULL, 0);
  leave();
  return 0;
}
