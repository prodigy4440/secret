#include "screen.h"

#include <sddl.h>
#include <stdio.h>
#include <string.h>
#include <wtsapi32.h>

// Accepts one thing: the vault's service names a user, and this starts a screen in the session where that
// user sits at the computer. The screen then gets the connection itself, so what it shows never comes by
// here. One screen at a time. The service can also only ask whether the user sits there.

static const wchar_t name[] = L"SecretScreen";
static const wchar_t pipe_name[] = L"\\\\.\\pipe\\SecretScreen";
/// Only the vault's service may connect. Windows makes its number from its name, and only an administrator can
/// install a service with that name.
static const wchar_t access[] =
  L"O:SYD:P(A;;0x120083;;;S-1-5-80-1366947917-4160540863-4181564779-3323764380-959008761)(A;;FA;;;SY)";
/// Longer than any question. The screen ends by itself long before.
static const DWORD longest = 260000;

static win_pipe *next;
static HANDLE stopping, thread;
/// Held while a screen is shown.
static HANDLE turn;

/// Has exactly the rights that it needs, so that a wrong installation shows.
static int check_rights(void) {
  const wchar_t *needed[] = {L"SeTcbPrivilege", L"SeAssignPrimaryTokenPrivilege", L"SeChangeNotifyPrivilege"};
  uint8_t buffer[2048];
  TOKEN_PRIVILEGES *all = (TOKEN_PRIVILEGES *)buffer;
  HANDLE own;
  DWORD size;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &own)) return 0;
  int good = GetTokenInformation(own, TokenPrivileges, all, sizeof buffer, &size) && all->PrivilegeCount == 3;
  for (int i = 0; good && i < 3; i++) {
    LUID one;
    int found = 0;
    good = LookupPrivilegeValueW(NULL, needed[i], &one);
    for (DWORD k = 0; good && k < all->PrivilegeCount; k++)
      if (all->Privileges[k].Luid.LowPart == one.LowPart && all->Privileges[k].Luid.HighPart == one.HighPart) {
        all->Privileges[k].Attributes = SE_PRIVILEGE_ENABLED;
        found = 1;
      }
    good = good && found;
  }
  good = good && AdjustTokenPrivileges(own, FALSE, all, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
  CloseHandle(own);
  return good;
}

static int is_user(DWORD session, PSID user) {
  HANDLE token;
  uint8_t buffer[256];
  DWORD size;
  if (!WTSQueryUserToken(session, &token)) return 0;
  int same = GetTokenInformation(token, TokenUser, buffer, sizeof buffer, &size)
    && EqualSid(((TOKEN_USER *)buffer)->User.Sid, user);
  CloseHandle(token);
  return same;
}

/// Zero if the user sits at the computer and its screen is not locked. Otherwise the answer for the service.
static uint8_t find_session(PSID user, DWORD *session) {
  *session = WTSGetActiveConsoleSessionId();
  if (*session == 0xFFFFFFFF || !is_user(*session, user)) {
    WTS_SESSION_INFOW *all;
    DWORD count;
    uint8_t answer = NOT_HERE;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &all, &count)) return answer;
    for (DWORD i = 0; i < count; i++)
      if (all[i].State == WTSActive && is_user(all[i].SessionId, user)) answer = REMOTE;
    WTSFreeMemory(all);
    return answer;
  }
  USHORT *protocol;
  WTSINFOEXW *more;
  DWORD size;
  if (!WTSQuerySessionInformationW(NULL, *session, WTSClientProtocolType, (LPWSTR *)&protocol, &size)) return REMOTE;
  int is_local = *protocol == 0;
  WTSFreeMemory(protocol);
  if (!is_local) return REMOTE;
  if (!WTSQuerySessionInformationW(NULL, *session, WTSSessionInfoEx, (LPWSTR *)&more, &size)) return LOCKED;
  int is_open = more->Level == 1 && more->Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_UNLOCK;
  WTSFreeMemory(more);
  return is_open ? 0 : LOCKED;
}

/// The system's account, because the user's programs cannot open its processes, but in the user's session and
/// without any privilege or an administrator's rights.
static HANDLE token_for(DWORD session) {
  HANDLE own = NULL, copy = NULL, weak = NULL;
  uint8_t administrators[SECURITY_MAX_SID_SIZE];
  DWORD size = sizeof administrators;
  SID_AND_ATTRIBUTES off = {administrators, 0};
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &own)
    && DuplicateTokenEx(own, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &copy)
    && SetTokenInformation(copy, TokenSessionId, &session, sizeof session)
    && CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, administrators, &size)
    && !CreateRestrictedToken(copy, DISABLE_MAX_PRIVILEGE, 1, &off, 0, NULL, 0, NULL, &weak))
    weak = NULL;
  if (own) CloseHandle(own);
  if (copy) CloseHandle(copy);
  return weak;
}

/// Ends with this process, and cannot start another program.
static HANDLE new_job(void) {
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {
    .BasicLimitInformation = {
      .LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS, .ActiveProcessLimit = 1}};
  HANDLE job = CreateJobObjectW(NULL, NULL);
  if (job && SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits)) return job;
  if (job) CloseHandle(job);
  return NULL;
}

/// Starts the screen with the connection as its only handle, and waits for its end.
static int run_screen(win_pipe *pipe, DWORD session) {
  int good = 0;
  uint8_t memory[256];
  SIZE_T size = sizeof memory;
  wchar_t program[MAX_PATH], command[MAX_PATH + 40];
  LPPROC_THREAD_ATTRIBUTE_LIST list = (LPPROC_THREAD_ATTRIBUTE_LIST)memory;
  STARTUPINFOEXW how = {.StartupInfo = {.cb = sizeof how, .lpDesktop = (wchar_t[]){L"winsta0\\default"}}};
  PROCESS_INFORMATION made;
  HANDLE token = token_for(session), job = new_job(), its = NULL;
  DWORD length = GetModuleFileNameW(NULL, program, MAX_PATH);
  if (token && job && length > 0 && length < MAX_PATH && !win_pipe_copy(pipe, &its)
    && InitializeProcThreadAttributeList(list, 1, 0, &size)) {
    swprintf(command, MAX_PATH + 40, L"\"%ls\" show %llu", program, (unsigned long long)(uintptr_t)its);
    how.lpAttributeList = list;
    if (UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &its, sizeof its, NULL, NULL)
      && CreateProcessAsUserW(token, program, command, NULL, NULL, TRUE,
        CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &how.StartupInfo, &made)) {
      if (AssignProcessToJobObject(job, made.hProcess) && ResumeThread(made.hThread) == 1) {
        HANDLE both[] = {made.hProcess, stopping};
        good = 1;
        CloseHandle(its);
        its = NULL;
        WaitForMultipleObjects(2, both, FALSE, longest);
      }
      TerminateProcess(made.hProcess, 1);
      CloseHandle(made.hThread);
      CloseHandle(made.hProcess);
    }
    DeleteProcThreadAttributeList(list);
  }
  if (its) CloseHandle(its);
  if (job) CloseHandle(job);
  if (token) CloseHandle(token);
  return good;
}

/// One byte with the length of the user's number, and the number itself as text. No number is as short as
/// `IS_HERE`, which can come first.
static PSID read_user(win_pipe *pipe, int *only_asks) {
  uint8_t count, text[184];
  wchar_t wide[185];
  PSID user = NULL;
  if (win_pipe_read(pipe, &count, 1, 5000)) return NULL;
  *only_asks = count == IS_HERE;
  if (*only_asks && win_pipe_read(pipe, &count, 1, 5000)) return NULL;
  if (count < 5 || count > sizeof text) return NULL;
  if (win_pipe_read(pipe, text, count, 5000)) return NULL;
  for (int i = 0; i < count; i++) {
    // Windows would also take two letters for some groups.
    int is_digit = text[i] >= '0' && text[i] <= '9';
    if (i == 0 ? text[i] != 'S' : !is_digit && text[i] != '-') return NULL;
    wide[i] = text[i];
  }
  wide[count] = 0;
  return ConvertStringSidToSidW(wide, &user) ? user : NULL;
}

static void serve(win_pipe *pipe) {
  DWORD session;
  int only_asks;
  PSID user = read_user(pipe, &only_asks);
  if (!user) return;
  uint8_t problem = CANNOT_START;
  if (only_asks) {
    problem = find_session(user, &session);
    if (!problem) problem = HERE;
  } else {
    HANDLE both[] = {turn, stopping};
    if (WaitForMultipleObjects(2, both, FALSE, longest) == WAIT_OBJECT_0) {
      // The user may have left while another screen was shown.
      problem = find_session(user, &session);
      if (!problem && !run_screen(pipe, session)) problem = CANNOT_START;
      SetEvent(turn);
    }
  }
  LocalFree(user);
  // The other end reads it before this closes the connection.
  if (problem && send_message(pipe, problem, NULL, 0)) win_pipe_read(pipe, &(uint8_t){0}, 1, 5000);
}

static int is_stopping(void) { return WaitForSingleObject(stopping, 0) == WAIT_OBJECT_0; }

/// On a thread of its own, so that the question whether a user is here never waits for a screen.
static DWORD WINAPI serve_one(void *pipe) {
  serve(pipe);
  win_pipe_free(pipe);
  return 0;
}

static DWORD WINAPI accept_all(void *none) {
  (void)none;
  while (!is_stopping()) {
    win_pipe *now = next;
    uint32_t error = win_pipe_accept(now);
    // There is always one that belongs to this service, so that no other program can take the name.
    while (win_pipe_listen((win_text)pipe_name, (win_text)access, 0, &next)) Sleep(100);
    HANDLE worker = error || is_stopping() ? NULL : CreateThread(NULL, 0, serve_one, now, 0, NULL);
    if (worker) CloseHandle(worker);
    else win_pipe_free(now);
  }
  return 0;
}

static uint32_t start(void) {
  if (!check_rights()) return ERROR_ACCESS_DENIED;
  stopping = CreateEventW(NULL, TRUE, FALSE, NULL);
  // Lets one thread go on, and closes again by itself.
  turn = CreateEventW(NULL, FALSE, TRUE, NULL);
  if (!stopping || !turn) return GetLastError();
  uint32_t error = win_pipe_listen((win_text)pipe_name, (win_text)access, 1, &next);
  if (error) return ERROR_PIPE_BUSY;
  thread = CreateThread(NULL, 0, accept_all, NULL, 0, NULL);
  return thread ? 0 : GetLastError();
}

static void stop(void) {
  // The job ends the screen when this process ends, right afterwards.
  SetEvent(stopping);
}

int launch(void) { return (int)win_service_run((win_text)name, start, stop); }
