// Which way of starting a helper works for a service with few rights. Uses the real function, and changes
// only how it calls Windows.
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
static int level, detached, desktop, way;
static DWORD last_code;
static char steps[300];
static BOOL step(const char *name, BOOL good) {
  if (!good) {
    DWORD error = GetLastError();
    sprintf(steps + strlen(steps), " %s %lu", name, error);
    SetLastError(error);
  }
  return good;
}
static BOOL restrict_token(HANDLE own, DWORD flags, DWORD a, PSID_AND_ATTRIBUTES b, DWORD c, PLUID_AND_ATTRIBUTES d,
  DWORD e, PSID_AND_ATTRIBUTES f, PHANDLE token) {
  if (way == 2) return step("duplicate", DuplicateTokenEx(own, MAXIMUM_ALLOWED, NULL, SecurityAnonymous, TokenPrimary, token));
  return step("restrict", CreateRestrictedToken(own, flags | (way ? WRITE_RESTRICTED : 0), a, b, c, d, e, f, token));
}
static const wchar_t *urls[] = {L"https://localhost:8444/", L"https://example.com/", NULL};
static int url, number;
static BOOL create(HANDLE token, LPCWSTR a, LPWSTR b, LPSECURITY_ATTRIBUTES c, LPSECURITY_ATTRIBUTES d, BOOL e,
  DWORD flags, LPVOID g, LPCWSTR h, LPSTARTUPINFOW how, LPPROCESS_INFORMATION made) {
  wchar_t line[600];
  (void)a; (void)b;
  swprintf(line, 600, L"curl.exe -v --ssl-no-revoke --stderr C:\\SecretTrial\\low\\%d.txt -o NUL %ls", number, urls[url]);
  { wchar_t *at = wcsstr(line, L"--ssl-no-revoke"); for (int i = 0; i < 15; i++) at[i] = L' '; }
  a = L"C:\\Windows\\System32\\curl.exe";
  flags = (flags & ~CREATE_NO_WINDOW) | DETACHED_PROCESS;
  if (desktop) c = d = NULL;
  if (level == 3) return step("start plainly", CreateProcessW(a, line, NULL, NULL, FALSE, flags & ~EXTENDED_STARTUPINFO_PRESENT, g, h, how, made));
  return step("start", CreateProcessAsUserW(token, a, line, c, d, e, flags, g, h, how, made));
}
static BOOL end(HANDLE process, UINT code) {
  GetExitCodeProcess(process, &last_code);
  return TerminateProcess(process, code);
}
static const char *masks[] = {"0x100000", "0x100008", "0x10000e", "0x100001", "0x10000f", "0x12000f", "GA", NULL};
static int mask;
static BOOL set(HANDLE token, TOKEN_INFORMATION_CLASS what, LPVOID data, DWORD size) {
  if (what == TokenDefaultDacl) {
    wchar_t text[100];
    PSECURITY_DESCRIPTOR access;
    BOOL a, b;
    swprintf(text, 100, L"D:P(A;;GA;;;SY)(A;;%hs;;;OW)", masks[mask]);
    ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1, &access, NULL);
    GetSecurityDescriptorDacl(access, &a, &((TOKEN_DEFAULT_DACL *)data)->DefaultDacl, &b);
  }
  if (what == TokenIntegrityLevel && level > 0) {
    if (level > 1) return TRUE;
    CreateWellKnownSid(WinMediumLabelSid, NULL, ((TOKEN_MANDATORY_LABEL *)data)->Label.Sid, &(DWORD){SECURITY_MAX_SID_SIZE});
  }
  return step(what == TokenIntegrityLevel ? "level" : "usual protection", SetTokenInformation(token, what, data, size));
}
#define CreateProcessAsUserW create
#define TerminateProcess end
#define SetTokenInformation set
#define CreateRestrictedToken restrict_token
#define SetInformationJobObject(a, b, c, d) step("job", SetInformationJobObject(a, b, c, d))
#define InitializeProcThreadAttributeList(a, b, c, d) step("list", InitializeProcThreadAttributeList(a, b, c, d))
#define UpdateProcThreadAttribute(a, b, c, d, e, f, g) step("add", UpdateProcThreadAttribute(a, b, c, d, e, f, g))
#include "../../Sources/WindowsCalls/Commands.c"
#undef CreateProcessAsUserW

static void note(const char *text) {
  FILE *file = fopen("C:\\SecretTrial\\log.txt", "a");
  if (file) { fprintf(file, "%s\n", text); fclose(file); }
}
static DWORD WINAPI work(void *none) {
  (void)none;
  const wchar_t *name = L"\\\\.\\pipe\\SecretWebTrial";
  char line[600];
  HANDLE own;
  BOOL opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &own);
  sprintf(line, "own token: %lu", opened ? 0 : GetLastError());
  note(line);
  const char *levels[] = {"low", "medium", "its own level", "plain"};
  way = 2; detached = 1;
  for (mask = 0; masks[mask]; mask++) for (level = 0; level < 4; level += 2) for (desktop = 0; desktop < 2; desktop++) for (url = 0; urls[url]; url++) {
    win_pipe *a = NULL, *b = NULL;
    uint8_t answer = 0;
    wchar_t sid[200] = L"";
    HANDLE token;
    uint8_t buffer[256];
    DWORD size;
    LPWSTR text;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token);
    GetTokenInformation(token, TokenUser, buffer, sizeof buffer, &size);
    ConvertSidToStringSidW(((TOKEN_USER *)buffer)->User.Sid, &text);
    wcscpy(sid, text);
    uint32_t e1 = win_pipe_listen((win_text)name, (win_text)L"D:P(A;;FA;;;WD)", 1, &a);
    uint32_t e2 = e1 ? 0 : win_pipe_connect((win_text)name, (win_text)sid, 5000, &b);
    if (e1 || e2) { sprintf(line, "pipes: %u %u", e1, e2); note(line); if (a) win_pipe_free(a); continue; }
    win_pipe_accept(a);
    number++;
    last_code = 9999;
    steps[0] = 0;
    uint32_t error = win_run_helper(a, (win_text)L"child", 20000, 200 << 20, CreateEventW(NULL, TRUE, FALSE, NULL));
    uint32_t read = win_pipe_read(b, &answer, 1, 1000);
    sprintf(line, "%d: %-14s detached %d, open process %d, mask %s, url %d: error %u, ended with %lx, reading %u, answer %u,%s", number, levels[level], detached, desktop, masks[mask], url, error, last_code, read, answer, steps);
    note(line);
    win_pipe_free(a);
    win_pipe_free(b);
  }
  note("done");
  return 0;
}
static uint32_t start(void) { CloseHandle(CreateThread(NULL, 0, work, NULL, 0, NULL)); return 0; }
static void stop(void) {}
int main(int count, char **words) {
  if (count == 3 && !strcmp(words[1], "child")) {
    win_pipe *pipe = win_pipe_adopt((win_handle)(uintptr_t)strtoull(words[2], NULL, 10));
    // Which level it has, and whether Windows' functions for windows work.
    uint8_t answer = 7, more;
    uint32_t error = win_pipe_write(pipe, &answer, 1, 1000);
    if (!error) win_pipe_read(pipe, &more, 1, 1000);
    return (int)error;
  }
  return (int)win_service_run((win_text)L"SecretWeb", start, stop);
}
