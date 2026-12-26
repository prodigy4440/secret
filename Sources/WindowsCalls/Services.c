#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define UNICODE
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>

#include "WindowsCalls.h"

#define TEXT16(text) ((const wchar_t *)(text))

static uint32_t failed(void) {
  DWORD error = GetLastError();
  return error ? error : ERROR_GEN_FAILURE;
}

int win_is_administrator(void) {
  uint8_t administrators[SECURITY_MAX_SID_SIZE];
  DWORD size = sizeof administrators;
  BOOL is = FALSE;
  return CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, administrators, &size)
    && CheckTokenMembership(NULL, administrators, &is) && is;
}

uint32_t win_own_program(uint16_t *path, uint32_t length) {
  DWORD count = GetModuleFileNameW(NULL, (wchar_t *)path, length);
  if (count == 0) return failed();
  return count < length ? 0 : ERROR_INSUFFICIENT_BUFFER;
}

uint32_t win_account_sid(win_text name, uint16_t *sid, uint32_t length) {
  uint8_t user[SECURITY_MAX_SID_SIZE];
  wchar_t domain[257], *text;
  DWORD size = sizeof user, count = 257;
  SID_NAME_USE kind;
  if (!LookupAccountNameW(NULL, TEXT16(name), user, &size, domain, &count, &kind)) return failed();
  if (kind != SidTypeUser) return ERROR_NO_SUCH_USER;
  if (!ConvertSidToStringSidW(user, &text)) return failed();
  uint32_t error = wcslen(text) < length ? 0 : ERROR_INSUFFICIENT_BUFFER;
  if (!error) memcpy(sid, text, (wcslen(text) + 1) * sizeof(wchar_t));
  LocalFree(text);
  return error;
}

// Services

/// Zero for one that is not there, with no service.
static uint32_t open_service(win_text name, DWORD access, SC_HANDLE *service) {
  *service = NULL;
  SC_HANDLE all = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
  if (!all) return failed();
  uint32_t error = 0;
  *service = OpenServiceW(all, TEXT16(name), access);
  if (!*service) error = failed();
  CloseServiceHandle(all);
  return error == ERROR_SERVICE_DOES_NOT_EXIST ? 0 : error;
}

static uint32_t configure(SC_HANDLE service, const win_service_plan *plan) {
  SERVICE_SID_INFO sid = {plan->is_restricted ? SERVICE_SID_TYPE_RESTRICTED : SERVICE_SID_TYPE_UNRESTRICTED};
  SERVICE_REQUIRED_PRIVILEGES_INFOW privileges = {(LPWSTR)plan->privileges};
  SERVICE_DESCRIPTIONW about = {(LPWSTR)plan->about};
  // Only after a crash, and not after an error that it reports itself. Three times in a day.
  SC_ACTION again[] = {{SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 60000}, {SC_ACTION_NONE, 0}};
  SERVICE_FAILURE_ACTIONSW actions = {.dwResetPeriod = 86400, .cActions = 4, .lpsaActions = again};
  return ChangeServiceConfig2W(service, SERVICE_CONFIG_SERVICE_SID_INFO, &sid)
      && ChangeServiceConfig2W(service, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &privileges)
      && ChangeServiceConfig2W(service, SERVICE_CONFIG_DESCRIPTION, &about)
      && ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS, &actions)
    ? 0
    : failed();
}

uint32_t win_service_install(const win_service_plan *plan) {
  const DWORD access = SERVICE_CHANGE_CONFIG | SERVICE_START | DELETE;
  // Windows has a service with its own account under this name.
  const wchar_t *account = plan->account ? TEXT16(plan->account) : L"LocalSystem";
  SC_HANDLE all = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
  if (!all) return failed();
  uint32_t error = 0;
  int is_new = 0;
  SC_HANDLE service = OpenServiceW(all, TEXT16(plan->name), access);
  if (!service) {
    error = failed();
    if (error == ERROR_SERVICE_DOES_NOT_EXIST) {
      service = CreateServiceW(
        all, TEXT16(plan->name), TEXT16(plan->title), access, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
        SERVICE_ERROR_NORMAL, TEXT16(plan->command), NULL, NULL, NULL, account, NULL);
      error = service ? 0 : failed();
      is_new = service != NULL;
    }
  } else if (!ChangeServiceConfigW(
               service, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
               TEXT16(plan->command), NULL, NULL, NULL, account, NULL, TEXT16(plan->title)))
    error = failed();
  if (!error) error = configure(service, plan);
  // Half a service would start with more rights than it needs.
  if (error && is_new) DeleteService(service);
  if (service) CloseServiceHandle(service);
  CloseServiceHandle(all);
  return error;
}

/// Until it is in this state, or has stopped.
static uint32_t wait_for(SC_HANDLE service, DWORD state, ULONGLONG end, SERVICE_STATUS_PROCESS *status) {
  DWORD size;
  for (;;) {
    if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (BYTE *)status, sizeof *status, &size)) return failed();
    if (status->dwCurrentState == state || status->dwCurrentState == SERVICE_STOPPED) return 0;
    if (GetTickCount64() > end) return ERROR_SERVICE_REQUEST_TIMEOUT;
    Sleep(50);
  }
}

uint32_t win_service_start(win_text name, uint32_t milliseconds) {
  const ULONGLONG end = GetTickCount64() + milliseconds;
  SC_HANDLE service;
  SERVICE_STATUS_PROCESS status;
  uint32_t error = open_service(name, SERVICE_START | SERVICE_QUERY_STATUS, &service);
  if (error) return error;
  if (!service) return ERROR_SERVICE_DOES_NOT_EXIST;
  if (!StartServiceW(service, 0, NULL)) error = failed();
  if (error == ERROR_SERVICE_ALREADY_RUNNING) error = 0;
  if (!error) error = wait_for(service, SERVICE_RUNNING, end, &status);
  if (!error && status.dwCurrentState != SERVICE_RUNNING)
    error = status.dwWin32ExitCode ? status.dwWin32ExitCode : ERROR_SERVICE_NOT_ACTIVE;
  CloseServiceHandle(service);
  return error;
}

uint32_t win_service_stop(win_text name, uint32_t milliseconds) {
  const ULONGLONG end = GetTickCount64() + milliseconds;
  SC_HANDLE service;
  SERVICE_STATUS old;
  SERVICE_STATUS_PROCESS status;
  uint32_t error = open_service(name, SERVICE_STOP | SERVICE_QUERY_STATUS, &service);
  if (error || !service) return error;
  // One that is just starting accepts this only afterwards.
  while (!ControlService(service, SERVICE_CONTROL_STOP, &old)) {
    error = failed();
    if (error == ERROR_SERVICE_NOT_ACTIVE) break;
    if (error != ERROR_SERVICE_CANNOT_ACCEPT_CTRL || GetTickCount64() > end) break;
    // Also while it stops already.
    if (!QueryServiceStatus(service, &old) || old.dwCurrentState == SERVICE_STOP_PENDING) break;
    Sleep(50);
  }
  if (!error || error == ERROR_SERVICE_NOT_ACTIVE || error == ERROR_SERVICE_CANNOT_ACCEPT_CTRL)
    error = wait_for(service, SERVICE_STOPPED, end, &status);
  CloseServiceHandle(service);
  return error;
}

uint32_t win_service_remove(win_text name) {
  SC_HANDLE service;
  uint32_t error = open_service(name, DELETE, &service);
  if (error || !service) return error;
  if (!DeleteService(service)) error = failed();
  CloseServiceHandle(service);
  return error == ERROR_SERVICE_MARKED_FOR_DELETE ? 0 : error;
}

// The registry

static const wchar_t log_folder[] = L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\";
static const wchar_t environment[] = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";
static const wchar_t excluded[] = L"SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\ExcludedApplications";

uint32_t win_log_prepare(win_text name) {
  // Windows brings a file whose messages are only the text.
  static const wchar_t file[] = L"%SystemRoot%\\System32\\EventCreate.exe";
  wchar_t path[256];
  HKEY key;
  DWORD kinds = EVENTLOG_ERROR_TYPE | EVENTLOG_WARNING_TYPE | EVENTLOG_INFORMATION_TYPE;
  if (swprintf(path, 256, L"%ls%ls", log_folder, TEXT16(name)) < 0) return ERROR_INVALID_PARAMETER;
  uint32_t error = RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, NULL, 0, KEY_SET_VALUE, NULL, &key, NULL);
  if (error) return error;
  error = RegSetValueExW(key, L"EventMessageFile", 0, REG_EXPAND_SZ, (const BYTE *)file, sizeof file);
  if (!error) error = RegSetValueExW(key, L"TypesSupported", 0, REG_DWORD, (const BYTE *)&kinds, sizeof kinds);
  RegCloseKey(key);
  return error;
}

uint32_t win_log_remove(win_text name) {
  wchar_t path[256];
  if (swprintf(path, 256, L"%ls%ls", log_folder, TEXT16(name)) < 0) return ERROR_INVALID_PARAMETER;
  uint32_t error = RegDeleteKeyW(HKEY_LOCAL_MACHINE, path);
  return error == ERROR_FILE_NOT_FOUND ? 0 : error;
}

uint32_t win_leave_out_of_reports(win_text program, int on) {
  HKEY key;
  DWORD yes = 1;
  uint32_t error = RegCreateKeyExW(HKEY_LOCAL_MACHINE, excluded, 0, NULL, 0, KEY_SET_VALUE, NULL, &key, NULL);
  if (error) return error;
  error = on ? RegSetValueExW(key, TEXT16(program), 0, REG_DWORD, (const BYTE *)&yes, sizeof yes)
             : RegDeleteValueW(key, TEXT16(program));
  RegCloseKey(key);
  return !on && error == ERROR_FILE_NOT_FOUND ? 0 : error;
}

uint32_t win_search_path(uint16_t *text, uint32_t length) {
  DWORD size = length * sizeof(wchar_t);
  // As it is saved, because it must not lose names of variables when it is saved again.
  return RegGetValueW(
    HKEY_LOCAL_MACHINE, environment, L"Path", RRF_RT_REG_EXPAND_SZ | RRF_RT_REG_SZ | RRF_NOEXPAND, NULL, text, &size);
}

uint32_t win_set_search_path(win_text text) {
  DWORD size = (DWORD)((wcslen(TEXT16(text)) + 1) * sizeof(wchar_t));
  uint32_t error = RegSetKeyValueW(HKEY_LOCAL_MACHINE, environment, L"Path", REG_EXPAND_SZ, text, size);
  if (!error)
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"Environment", SMTO_ABORTIFHUNG, 2000, NULL);
  return error;
}

uint32_t win_expand(win_text text, uint16_t *result, uint32_t length) {
  DWORD count = ExpandEnvironmentStringsW(TEXT16(text), (wchar_t *)result, length);
  if (count == 0) return failed();
  return count <= length ? 0 : ERROR_INSUFFICIENT_BUFFER;
}

uint32_t win_long_path(win_text path, uint16_t *result, uint32_t length) {
  DWORD count = GetLongPathNameW(TEXT16(path), (wchar_t *)result, length);
  if (count == 0) return failed();
  return count < length ? 0 : ERROR_INSUFFICIENT_BUFFER;
}

uint32_t win_delete_later(win_text path) {
  return MoveFileExW(TEXT16(path), NULL, MOVEFILE_DELAY_UNTIL_REBOOT) ? 0 : failed();
}
