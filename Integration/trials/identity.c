// A trial, not part of secret: can a normal user look like somebody else to a service that learns its
// clients by impersonating them, without the right to do so fully? See identity.ps1.
//
//   identity server SID      a service without SeImpersonatePrivilege. The second pipe is only for SID
//   identity attack NAME     a normal user, who first lures the user NAME to a pipe of their own
//   identity visit           that user, whose program connects to a pipe that it should not trust
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ntsecapi.h>
#include <sddl.h>
#include <stdio.h>

#define SERVICE L"\\\\.\\pipe\\trial-service"
#define ONLY L"\\\\.\\pipe\\trial-only"
#define ADMIN L"\\\\.\\pipe\\trial-admin"
#define TRAP L"\\\\.\\pipe\\trial-trap"

static HANDLE listen_on(const wchar_t *name, const wchar_t *who) {
  SECURITY_ATTRIBUTES access = {sizeof access, NULL, FALSE};
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(who, SDDL_REVISION_1, &access.lpSecurityDescriptor, NULL))
    printf("access: error %lu\n", GetLastError());
  return CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, &access);
}

/// Who the thread is now, as a service would find out.
static void who(char *text, size_t size) {
  HANDLE token;
  BYTE buffer[512];
  DWORD length;
  wchar_t *sid = NULL;
  SECURITY_IMPERSONATION_LEVEL level = 0;
  TOKEN_ELEVATION raised = {0};
  BOOL administrator = FALSE;
  BYTE group[SECURITY_MAX_SID_SIZE];
  DWORD group_size = sizeof group;
  if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
    snprintf(text, size, "nobody, error %lu", GetLastError());
    return;
  }
  GetTokenInformation(token, TokenUser, buffer, sizeof buffer, &length);
  ConvertSidToStringSidW(((TOKEN_USER *)buffer)->User.Sid, &sid);
  GetTokenInformation(token, TokenImpersonationLevel, &level, sizeof level, &length);
  GetTokenInformation(token, TokenElevation, &raised, sizeof raised, &length);
  CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, group, &group_size);
  CheckTokenMembership(token, group, &administrator);
  // Only the last part, because the rest names the computer.
  wchar_t *end = sid ? wcsrchr(sid, L'-') : NULL;
  snprintf(text, size, "user %ls, level %d, elevated %lu, administrator %d", end ? end : L"?", level,
    raised.TokenIsElevated, administrator);
  CloseHandle(token);
}

static DWORD WINAPI serve(void *pipe) {
  char text[200] = "";
  DWORD count;
  if (ReadFile(pipe, text, 1, &count, NULL)) {
    if (ImpersonateNamedPipeClient(pipe)) who(text, sizeof text);
    else snprintf(text, sizeof text, "no impersonation, error %lu", GetLastError());
    RevertToSelf();
    WriteFile(pipe, text, (DWORD)strlen(text) + 1, &count, NULL);
    FlushFileBuffers(pipe);
  }
  CloseHandle(pipe);
  return 0;
}
static DWORD WINAPI serve_only(void *access) {
  for (;;) {
    // Only for an administrator whose program was started as one.
    HANDLE pipe = access ? listen_on(ONLY, access) : listen_on(ADMIN, L"D:P(A;;GRGW;;;BA)");
    ConnectNamedPipe(pipe, NULL);
    serve(pipe);
  }
}
static int server(const wchar_t *sid) {
  static wchar_t access[300];
  swprintf(access, 300, L"D:P(A;;GRGW;;;%ls)", sid);
  HANDLE self;
  TOKEN_PRIVILEGES none = {1, {{{0}, SE_PRIVILEGE_REMOVED}}};
  LookupPrivilegeValueW(NULL, L"SeImpersonatePrivilege", &none.Privileges[0].Luid);
  OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &self);
  AdjustTokenPrivileges(self, FALSE, &none, 0, NULL, NULL);
  CreateThread(NULL, 0, serve_only, access, 0, NULL);
  CreateThread(NULL, 0, serve_only, NULL, 0, NULL);
  printf("serving\n");
  fflush(stdout);
  for (;;) {
    HANDLE pipe = listen_on(SERVICE, L"D:P(A;;GRGW;;;WD)");
    if (pipe == INVALID_HANDLE_VALUE) return 1;
    ConnectNamedPipe(pipe, NULL);
    CreateThread(NULL, 0, serve, pipe, 0, NULL);
  }
}

static void ask(const char *what, const wchar_t *name, DWORD tracking, HANDLE open_as, HANDLE write_as) {
  char text[200] = "";
  DWORD count;
  SetThreadToken(NULL, open_as);
  HANDLE pipe = INVALID_HANDLE_VALUE;
  for (int i = 0; i < 50 && pipe == INVALID_HANDLE_VALUE; i++) {
    pipe = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
      SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | tracking, NULL);
    if (pipe != INVALID_HANDLE_VALUE || (GetLastError() != ERROR_PIPE_BUSY && GetLastError() != ERROR_FILE_NOT_FOUND)) break;
    Sleep(20);
  }
  DWORD error = GetLastError();
  SetThreadToken(NULL, NULL);
  if (pipe == INVALID_HANDLE_VALUE) {
    printf("%s: not opened, error %lu\n", what, error);
    return;
  }
  SetThreadToken(NULL, write_as);
  BOOL wrote = WriteFile(pipe, "?", 1, &count, NULL);
  error = GetLastError();
  SetThreadToken(NULL, NULL);
  if (!wrote) printf("%s: not written, error %lu\n", what, error);
  else if (!ReadFile(pipe, text, sizeof text - 1, &count, NULL)) printf("%s: closed\n", what);
  else printf("%s: the service sees %s\n", what, text);
  CloseHandle(pipe);
}

/// Asks Windows for a token of another user without a password. For a normal user it can only identify.
static HANDLE without_password(const wchar_t *user) {
  HANDLE lsa, token = NULL;
  ULONG package, size;
  LSA_STRING name = {4, 5, "NTLM"}, origin = {5, 6, "trial"};
  name.Buffer = "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0";
  name.Length = (USHORT)strlen(name.Buffer);
  name.MaximumLength = name.Length + 1;
  if (LsaConnectUntrusted(&lsa) || LsaLookupAuthenticationPackage(lsa, &name, &package)) return NULL;
  struct { MSV1_0_S4U_LOGON logon; wchar_t text[300]; } ask = {0};
  wchar_t domain[] = L".";
  ask.logon.MessageType = MsV1_0S4ULogon;
  wcscpy(ask.text, user);
  wcscpy(ask.text + 200, domain);
  ask.logon.UserPrincipalName.Buffer = ask.text;
  ask.logon.UserPrincipalName.Length = ask.logon.UserPrincipalName.MaximumLength = (USHORT)(wcslen(user) * 2);
  ask.logon.DomainName.Buffer = ask.text + 200;
  ask.logon.DomainName.Length = ask.logon.DomainName.MaximumLength = 2;
  TOKEN_SOURCE source = {"trial", {0}};
  AllocateLocallyUniqueId(&source.SourceIdentifier);
  void *profile;
  LUID logon;
  QUOTA_LIMITS quotas;
  NTSTATUS more;
  NTSTATUS result = LsaLogonUser(lsa, &origin, Network, package, &ask, sizeof ask, NULL, &source, &profile, &size,
    &logon, &token, &quotas, &more);
  printf("a token without a password: status %lx\n", (unsigned long)result);
  return result ? NULL : token;
}

static int attack(const wchar_t *user) {
  HANDLE trap = listen_on(TRAP, L"D:(A;;GA;;;WD)"), stolen = NULL;
  char text[200];
  DWORD count;
  printf("trap\n");
  fflush(stdout);
  ConnectNamedPipe(trap, NULL);
  ReadFile(trap, text, 1, &count, NULL);
  if (!ImpersonateNamedPipeClient(trap)) printf("impersonate: error %lu\n", GetLastError());
  who(text, sizeof text);
  printf("lured: %s\n", text);
  OpenThreadToken(GetCurrentThread(), TOKEN_ALL_ACCESS, TRUE, &stolen)
    || OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, TRUE, &stolen);
  RevertToSelf();
  if (!stolen) printf("keep the token: error %lu\n", GetLastError());

  ask("as oneself", SERVICE, 0, NULL, NULL);
  ask("static, written as the other", SERVICE, 0, NULL, stolen);
  ask("dynamic, written as the other", SERVICE, SECURITY_CONTEXT_TRACKING, NULL, stolen);
  ask("static, opened as the other", SERVICE, 0, stolen, NULL);
  ask("dynamic, opened and written as the other", SERVICE, SECURITY_CONTEXT_TRACKING, stolen, stolen);
  ask("the pipe for one user, as oneself", ONLY, 0, NULL, NULL);
  ask("the pipe for one user, as the other", ONLY, SECURITY_CONTEXT_TRACKING, stolen, stolen);
  ask("the administrators' pipe, as oneself", ADMIN, 0, NULL, NULL);
  ask("the administrators' pipe, as the administrator", ADMIN, SECURITY_CONTEXT_TRACKING, stolen, stolen);
  HANDLE made = without_password(user);
  if (made) ask("the administrators' pipe, with a token without a password", ADMIN, SECURITY_CONTEXT_TRACKING, made, made);
  if (made) ask("dynamic, with that token", SERVICE, SECURITY_CONTEXT_TRACKING, NULL, made);
  return 0;
}

static int visit(void) {
  DWORD count;
  ask("the other user on the pipe for one user", ONLY, 0, NULL, NULL);
  ask("the administrators' pipe, started as an administrator", ADMIN, 0, NULL, NULL);
  // What User Account Control gives the programs of an administrator: the same user, without the rights.
  HANDLE own = NULL, weak = NULL, copy = NULL;
  BYTE group[SECURITY_MAX_SID_SIZE];
  DWORD size = sizeof group;
  CreateWellKnownSid(WinMediumLabelSid, NULL, group, &size);
  TOKEN_MANDATORY_LABEL label = {{group, SE_GROUP_INTEGRITY}};
  OpenProcessToken(GetCurrentProcess(), MAXIMUM_ALLOWED, &own);
  if (!CreateRestrictedToken(own, LUA_TOKEN, 0, NULL, 0, NULL, 0, NULL, &weak)
    || !SetTokenInformation(weak, TokenIntegrityLevel, &label, sizeof label)
    || !DuplicateTokenEx(weak, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenImpersonation, &copy))
    printf("limited token: error %lu\n", GetLastError());
  ask("the administrators' pipe, same user without the rights", ADMIN, 0, copy, copy);
  ask("the normal pipe, same user without the rights", SERVICE, 0, copy, copy);
  // What any program does that says nothing about impersonation.
  HANDLE pipe = CreateFileW(TRAP, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
  if (pipe == INVALID_HANDLE_VALUE) return printf("visit: error %lu\n", GetLastError());
  WriteFile(pipe, "?", 1, &count, NULL);
  Sleep(3000);
  return 0;
}

int wmain(int count, wchar_t **words) {
  if (count > 2 && !wcscmp(words[1], L"server")) return server(words[2]);
  if (count > 2 && !wcscmp(words[1], L"attack")) return attack(words[2]);
  if (count > 1 && !wcscmp(words[1], L"visit")) return visit();
  return 2;
}
