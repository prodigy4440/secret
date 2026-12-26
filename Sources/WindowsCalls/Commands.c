#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define UNICODE
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#include "Commands.h"

#define TEXT16(text) ((const wchar_t *)(text))

static uint32_t failed(void) {
  DWORD error = GetLastError();
  return error ? error : ERROR_GEN_FAILURE;
}

// The console

static HANDLE stream_handle(win_stream stream) {
  const DWORD all[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
  return GetStdHandle(all[stream]);
}

int win_is_console(win_stream stream) {
  DWORD mode;
  return GetConsoleMode(stream_handle(stream), &mode) != 0;
}

uint32_t win_console_write(win_text text, uint32_t length) {
  HANDLE console = CreateFileW(
    L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
  if (console == INVALID_HANDLE_VALUE) return failed();
  DWORD done;
  uint32_t error = WriteConsoleW(console, text, length, &done, NULL) ? 0 : failed();
  CloseHandle(console);
  return error;
}

/// A key that is held down counts several times.
static win_press last;
static WORD held;

void win_discard_input(void) {
  held = 0;
  FlushConsoleInputBuffer(stream_handle(win_input));
}

uint32_t win_keys_begin(uint32_t *former) {
  // Without the third one, Ctrl-C is a key like the others.
  const DWORD off = ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT;
  HANDLE input = stream_handle(win_input);
  DWORD mode, now;
  if (!GetConsoleMode(input, &mode)) return failed();
  *former = mode;
  if (!SetConsoleMode(input, mode & ~off)) return failed();
  // Nothing may be typed before it is certain that it is not shown.
  if (!GetConsoleMode(input, &now) || (now & off)) {
    SetConsoleMode(input, mode);
    return ERROR_NOT_SUPPORTED;
  }
  win_discard_input();
  return 0;
}

void win_keys_end(uint32_t former) {
  win_discard_input();
  SetConsoleMode(stream_handle(win_input), former);
}

uint32_t win_next_key(uint32_t milliseconds, win_press *press) {
  HANDLE input = stream_handle(win_input);
  ULONGLONG end = GetTickCount64() + milliseconds;
  while (!held) {
    ULONGLONG now = GetTickCount64();
    DWORD left = milliseconds == INFINITE ? INFINITE : now < end ? (DWORD)(end - now) : 0;
    DWORD state = WaitForSingleObject(input, left);
    if (state == WAIT_TIMEOUT) return WAIT_TIMEOUT;
    if (state != WAIT_OBJECT_0) return failed();
    INPUT_RECORD event;
    DWORD count;
    if (!ReadConsoleInputW(input, &event, 1, &count)) return failed();
    if (count == 0 || event.EventType != KEY_EVENT) continue;
    KEY_EVENT_RECORD *key = &event.Event.KeyEvent;
    // A sign typed by its number appears when Alt is let go.
    if (!key->bKeyDown && !(key->wVirtualKeyCode == VK_MENU && key->uChar.UnicodeChar)) continue;
    last = (win_press){key->wVirtualKeyCode, key->uChar.UnicodeChar};
    held = key->wRepeatCount ? key->wRepeatCount : 1;
  }
  held--;
  *press = last;
  return 0;
}

uint32_t win_read_line(uint16_t *text, uint32_t length, uint32_t *count) {
  DWORD done = 0;
  if (!ReadConsoleW(stream_handle(win_input), text, length, &done, NULL)) return failed();
  *count = done;
  return 0;
}

static volatile LONG interrupted;

static BOOL WINAPI note_interruption(DWORD what) {
  InterlockedExchange(&interrupted, 1);
  // Windows ends this program as soon as this returns, unless it was a key. A little time to clean up is left.
  if (what != CTRL_C_EVENT && what != CTRL_BREAK_EVENT) Sleep(4000);
  return TRUE;
}

void win_stay_alive(int on) {
  InterlockedExchange(&interrupted, 0);
  SetConsoleCtrlHandler(note_interruption, on != 0);
}

int win_was_interrupted(void) { return interrupted != 0; }

static UINT former_text;

void win_former_text(void) {
  if (former_text) SetConsoleOutputCP(former_text);
  former_text = 0;
}

void win_use_utf8(void) {
  if (former_text || GetConsoleOutputCP() == CP_UTF8) return;
  // Zero without a console.
  former_text = GetConsoleOutputCP();
  if (former_text && SetConsoleOutputCP(CP_UTF8)) atexit(win_former_text);
}

void win_erase(void *data, size_t count) { SecureZeroMemory(data, count); }

// The clipboard

/// Another program can have it open for a moment.
static uint32_t open_clipboard(HWND window) {
  for (int i = 0; i < 20; i++) {
    if (OpenClipboard(window)) return 0;
    Sleep(50);
  }
  return failed();
}

/// The clipboard owns the memory afterwards.
static uint32_t put(UINT format, const void *data, size_t size) {
  HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, size);
  void *place = memory ? GlobalLock(memory) : NULL;
  if (!place) return ERROR_OUTOFMEMORY;
  memcpy(place, data, size);
  GlobalUnlock(memory);
  if (SetClipboardData(format, memory)) return 0;
  uint32_t error = failed();
  GlobalFree(memory);
  return error;
}

static uint32_t fill(win_text text, uint32_t length) {
  const DWORD no = 0;
  const wchar_t *kept_out[] = {
    L"ExcludeClipboardContentFromMonitorProcessing", L"CanIncludeInClipboardHistory", L"CanUploadToCloudClipboard"};
  if (!EmptyClipboard()) return failed();
  // First of all, so that the text is never there without them.
  for (int i = 0; i < 3; i++) {
    UINT format = RegisterClipboardFormatW(kept_out[i]);
    uint32_t error = format ? put(format, &no, sizeof no) : failed();
    if (error) return error;
  }
  wchar_t *copy = calloc(length + 1, sizeof *copy);
  if (!copy) return ERROR_OUTOFMEMORY;
  memcpy(copy, text, length * sizeof *copy);
  uint32_t error = put(CF_UNICODETEXT, copy, (length + 1) * sizeof *copy);
  SecureZeroMemory(copy, length * sizeof *copy);
  free(copy);
  return error;
}

uint32_t win_copy(win_text text, uint32_t length) {
  // Windows wants an owner. It goes away again at once, because it would not answer other programs.
  HWND window = CreateWindowExW(0, L"STATIC", NULL, 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
  if (!window) return failed();
  uint32_t error = open_clipboard(window);
  if (!error) {
    error = fill(text, length);
    if (error) EmptyClipboard();
    CloseClipboard();
  }
  DestroyWindow(window);
  return error;
}

uint32_t win_uncopy(win_text text, uint32_t length) {
  uint32_t error = open_clipboard(NULL);
  if (error) return error;
  HANDLE memory = GetClipboardData(CF_UNICODETEXT);
  const wchar_t *now = memory ? GlobalLock(memory) : NULL;
  if (now) {
    size_t most = GlobalSize(memory) / sizeof *now;
    int same = wcsnlen(now, most) == length && !wmemcmp(now, TEXT16(text), length);
    GlobalUnlock(memory);
    if (same && !EmptyClipboard()) error = failed();
  }
  CloseClipboard();
  return error;
}

// Files of the user

uint32_t win_follow(win_text path, win_handle *file) {
  // The flag is needed for folders, and skips no check without an administrator's rights.
  HANDLE handle = CreateFileW(
    TEXT16(path), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
    OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
  if (handle == INVALID_HANDLE_VALUE) return failed();
  *file = handle;
  return 0;
}

uint32_t win_full_path(win_handle file, uint16_t *path, uint32_t length) {
  DWORD count = GetFinalPathNameByHandleW(
    file, (wchar_t *)path, length, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  if (count == 0) return failed();
  return count < length ? 0 : ERROR_INSUFFICIENT_BUFFER;
}

uint32_t win_absolute(win_text name, uint16_t *path, uint32_t length) {
  DWORD count = GetFullPathNameW(TEXT16(name), length, (wchar_t *)path, NULL);
  if (count == 0) return failed();
  return count < length ? 0 : ERROR_INSUFFICIENT_BUFFER;
}

uint32_t win_hold(win_text path, win_text sddl, win_handle *file) {
  SECURITY_ATTRIBUTES attributes = {.nLength = sizeof attributes};
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        TEXT16(sddl), SDDL_REVISION_1, &attributes.lpSecurityDescriptor, NULL)) return failed();
  HANDLE handle = CreateFileW(
    TEXT16(path), GENERIC_READ | GENERIC_WRITE, 0, &attributes, OPEN_ALWAYS,
    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  uint32_t error = handle == INVALID_HANDLE_VALUE ? failed() : 0;
  LocalFree(attributes.lpSecurityDescriptor);
  if (!error) *file = handle;
  return error;
}

// Programs

uint32_t win_system_folder(uint16_t *path, uint32_t length) {
  UINT count = GetSystemDirectoryW((wchar_t *)path, length);
  if (count == 0) return failed();
  return count < length ? 0 : ERROR_INSUFFICIENT_BUFFER;
}

uint32_t win_variable(win_text name, uint16_t *value, uint32_t length, uint32_t *count) {
  SetLastError(0);
  *count = GetEnvironmentVariableW(TEXT16(name), (wchar_t *)value, length);
  if (*count == 0) return GetLastError();
  return *count < length ? 0 : ERROR_INSUFFICIENT_BUFFER;
}

uint32_t win_set_variable(win_text name, win_text value) {
  return SetEnvironmentVariableW(TEXT16(name), TEXT16(value)) ? 0 : failed();
}

static HANDLE new_job(DWORD flags, uint64_t memory) {
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {
    .BasicLimitInformation = {
      .LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | flags, .ActiveProcessLimit = 1},
    .ProcessMemoryLimit = (SIZE_T)memory};
  HANDLE job = CreateJobObjectW(NULL, NULL);
  if (job && SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits)) return job;
  if (job) CloseHandle(job);
  return NULL;
}

/// What the command may inherit: only what it reads and writes. Windows takes none that is missing, and none twice.
static DWORD inherited(const STARTUPINFOW *how, HANDLE list[3]) {
  const HANDLE all[] = {how->hStdInput, how->hStdOutput, how->hStdError};
  DWORD count = 0;
  for (int i = 0; i < 3; i++) {
    if (!all[i] || all[i] == INVALID_HANDLE_VALUE) continue;
    if ((count > 0 && list[0] == all[i]) || (count > 1 && list[1] == all[i])) continue;
    // Also fails for one that was closed.
    if (SetHandleInformation(all[i], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) list[count++] = all[i];
  }
  return count;
}

uint32_t win_run(win_text program, uint16_t *command, const uint16_t *environment, uint32_t *code) {
  uint8_t space[256];
  SIZE_T size = sizeof space;
  HANDLE handles[3];
  STARTUPINFOEXW how = {
    .StartupInfo = {
      .cb = sizeof how, .dwFlags = STARTF_USESTDHANDLES, .hStdInput = stream_handle(win_input),
      .hStdOutput = stream_handle(win_output), .hStdError = stream_handle(win_errors)},
    .lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)space};
  PROCESS_INFORMATION made;
  DWORD result, count = inherited(&how.StartupInfo, handles);
  if (!InitializeProcThreadAttributeList(how.lpAttributeList, 1, 0, &size)) return failed();
  // Windows takes no empty list, and without one the command would inherit everything.
  BOOL is_made = (count == 0 || UpdateProcThreadAttribute(
      how.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, count * sizeof *handles, NULL, NULL))
    && CreateProcessW(
      TEXT16(program), (wchar_t *)command, NULL, NULL, count > 0,
      CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT, (void *)environment, NULL,
      &how.StartupInfo, &made);
  uint32_t error = is_made ? 0 : failed();
  DeleteProcThreadAttributeList(how.lpAttributeList);
  if (error) return error;
  // On a Mac, the program takes the place of this one, so ending the one ends the other.
  HANDLE job = new_job(JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, 0);
  if (job) AssignProcessToJobObject(job, made.hProcess);
  if (ResumeThread(made.hThread) == (DWORD)-1) error = failed();
  CloseHandle(made.hThread);
  if (error) TerminateProcess(made.hProcess, 1);
  WaitForSingleObject(made.hProcess, INFINITE);
  if (!error && !GetExitCodeProcess(made.hProcess, &result)) error = failed();
  CloseHandle(made.hProcess);
  if (job) CloseHandle(job);
  if (!error) *code = result;
  return error;
}

/// Only the system may open the helper or its threads. Without the last part, its account could always
/// change this.
static const wchar_t closed[] = L"D:P(A;;GA;;;SY)(A;;0x100000;;;OW)";
/// The same for what the helper itself makes, such as its other threads. It must be able to look at its own
/// tokens, or Windows makes no safe connection for it. For a thread, this only shows registers.
static const wchar_t closed_later[] = L"D:P(A;;GA;;;SY)(A;;0x100008;;;OW)";

/// This account at the lowest level. Windows does not let it change, read or stand in for anything of this
/// program, although both have the same account. The service has no privileges that it could hand on.
static uint32_t helper_token(HANDLE *token) {
  uint8_t sid[SECURITY_MAX_SID_SIZE];
  DWORD size = sizeof sid;
  TOKEN_MANDATORY_LABEL level = {.Label = {.Sid = sid, .Attributes = SE_GROUP_INTEGRITY}};
  PSECURITY_DESCRIPTOR access;
  TOKEN_DEFAULT_DACL usual;
  BOOL present, is_default;
  const DWORD rights = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
  HANDLE own;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(closed_later, SDDL_REVISION_1, &access, NULL))
    return failed();
  uint32_t error = 0;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &own)) {
    error = failed();
    LocalFree(access);
    return error;
  }
  if (!DuplicateTokenEx(own, rights, NULL, SecurityAnonymous, TokenPrimary, token)) {
    error = failed();
    *token = NULL;
  } else if (!CreateWellKnownSid(WinLowLabelSid, NULL, sid, &size)
    || !SetTokenInformation(*token, TokenIntegrityLevel, &level, sizeof level)
    || !GetSecurityDescriptorDacl(access, &present, &usual.DefaultDacl, &is_default)
    || !SetTokenInformation(*token, TokenDefaultDacl, &usual, sizeof usual)) {
    error = failed();
    CloseHandle(*token);
    *token = NULL;
  }
  CloseHandle(own);
  LocalFree(access);
  return error;
}

uint32_t win_run_helper(
  win_pipe *pipe, win_text words, uint32_t milliseconds, uint64_t memory, win_handle stop)
{
  uint8_t space[256];
  SIZE_T size = sizeof space;
  wchar_t program[MAX_PATH], command[MAX_PATH + 100];
  LPPROC_THREAD_ATTRIBUTE_LIST list = (LPPROC_THREAD_ATTRIBUTE_LIST)space;
  STARTUPINFOEXW how = {.StartupInfo = {.cb = sizeof how}, .lpAttributeList = list};
  SECURITY_ATTRIBUTES access = {.nLength = sizeof access};
  PROCESS_INFORMATION made;
  win_handle its = NULL;
  HANDLE token = NULL;
  DWORD length = GetModuleFileNameW(NULL, program, MAX_PATH);
  if (length == 0 || length >= MAX_PATH) return ERROR_INSUFFICIENT_BUFFER;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        closed, SDDL_REVISION_1, &access.lpSecurityDescriptor, NULL)) return failed();
  HANDLE job = new_job(JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY, memory);
  uint32_t error = job ? win_pipe_copy(pipe, &its) : failed();
  if (!error) error = helper_token(&token);
  if (!error && !InitializeProcThreadAttributeList(list, 1, 0, &size)) error = failed();
  if (!error) {
    swprintf(
      command, MAX_PATH + 100, L"\"%ls\" %ls %llu", program, TEXT16(words), (unsigned long long)(uintptr_t)its);
    if (UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &its, sizeof its, NULL, NULL)
      && CreateProcessAsUserW(token, program, command, &access, &access, TRUE,
        // At this level, even an invisible console would stop it.
        CREATE_SUSPENDED | DETACHED_PROCESS | EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &how.StartupInfo, &made)) {
      if (AssignProcessToJobObject(job, made.hProcess) && ResumeThread(made.hThread) == 1) {
        HANDLE both[] = {made.hProcess, stop};
        // Otherwise the other end would not notice when the helper ends.
        CloseHandle(its);
        its = NULL;
        win_pipe_let_go(pipe);
        WaitForMultipleObjects(2, both, FALSE, milliseconds);
      } else {
        error = failed();
      }
      TerminateProcess(made.hProcess, 1);
      CloseHandle(made.hThread);
      CloseHandle(made.hProcess);
    } else {
      error = failed();
    }
    DeleteProcThreadAttributeList(list);
  }
  if (its) CloseHandle(its);
  if (token) CloseHandle(token);
  if (job) CloseHandle(job);
  LocalFree(access.lpSecurityDescriptor);
  return error;
}
