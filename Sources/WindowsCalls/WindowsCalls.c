#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define UNICODE
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <werapi.h>
#include <winternl.h>

#include "WindowsCalls.h"

#define TEXT16(text) ((const wchar_t *)(text))

static uint32_t failed(void) {
  DWORD error = GetLastError();
  return error ? error : ERROR_GEN_FAILURE;
}

// This process

uint32_t win_protect_process(void) {
  // The first one switches reports off. The second one is for a report that somebody asks for anyway.
  SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
  // A second barrier. On GitHub's computers nothing changes without it, so no check proves it.
  if (FAILED(WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP))) return ERROR_NOT_SUPPORTED;
  // Otherwise Windows also looks in every folder of PATH, and some of those belong to users.
  return SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
    ? 0
    : failed();
}

uint32_t win_limit_own_process(win_text sddl) {
  PSECURITY_DESCRIPTOR access;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(TEXT16(sddl), SDDL_REVISION_1, &access, NULL))
    return failed();
  uint32_t error = SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, access) ? 0 : failed();
  LocalFree(access);
  return error;
}

// Identity

static uint32_t token_info(HANDLE token, TOKEN_INFORMATION_CLASS kind, void **info) {
  DWORD size = 0;
  GetTokenInformation(token, kind, NULL, 0, &size);
  if (size == 0) return failed();
  *info = malloc(size);
  if (!*info) return ERROR_OUTOFMEMORY;
  if (GetTokenInformation(token, kind, *info, size, &size)) return 0;
  uint32_t error = failed();
  free(*info);
  *info = NULL;
  return error;
}

static uint32_t token_sid(HANDLE token, uint16_t *sid, uint32_t length) {
  TOKEN_USER *user = NULL;
  uint32_t error = token_info(token, TokenUser, (void **)&user);
  if (error) return error;
  wchar_t *text = NULL;
  if (!ConvertSidToStringSidW(user->User.Sid, &text)) {
    error = failed();
  } else {
    size_t count = wcslen(text) + 1;
    if (count > length) error = ERROR_INSUFFICIENT_BUFFER;
    else memcpy(sid, text, count * sizeof(wchar_t));
    LocalFree(text);
  }
  free(user);
  return error;
}

static uint32_t own_token(HANDLE *token) {
  return OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, token) ? 0 : failed();
}

uint32_t win_own_sid(uint16_t *sid, uint32_t length) {
  HANDLE token;
  uint32_t error = own_token(&token);
  if (error) return error;
  error = token_sid(token, sid, length);
  CloseHandle(token);
  return error;
}

uint32_t win_is_restricted_to(win_text text, int *restricted) {
  *restricted = 0;
  PSID sid = NULL;
  if (!ConvertStringSidToSidW(TEXT16(text), &sid)) return failed();
  HANDLE token;
  TOKEN_GROUPS *groups = NULL;
  uint32_t error = own_token(&token);
  if (!error) {
    error = token_info(token, TokenRestrictedSids, (void **)&groups);
    CloseHandle(token);
  }
  if (!error) {
    for (DWORD i = 0; i < groups->GroupCount; i++)
      if (EqualSid(groups->Groups[i].Sid, sid)) *restricted = 1;
    free(groups);
  }
  LocalFree(sid);
  return error;
}

uint32_t win_extra_privileges(uint32_t *count) {
  *count = 0;
  LUID usual;
  if (!LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege", &usual)) return failed();
  HANDLE token;
  uint32_t error = own_token(&token);
  if (error) return error;
  TOKEN_PRIVILEGES *all = NULL;
  error = token_info(token, TokenPrivileges, (void **)&all);
  CloseHandle(token);
  if (error) return error;
  for (DWORD i = 0; i < all->PrivilegeCount; i++) {
    LUID one = all->Privileges[i].Luid;
    if (one.LowPart != usual.LowPart || one.HighPart != usual.HighPart) *count += 1;
  }
  free(all);
  return 0;
}

// Files

/// Windows' description of who may do what, made from text. Free it with LocalFree.
static uint32_t protection(win_text sddl, SECURITY_ATTRIBUTES *attributes) {
  *attributes = (SECURITY_ATTRIBUTES){.nLength = sizeof(SECURITY_ATTRIBUTES)};
  if (!sddl) return 0;
  return ConvertStringSecurityDescriptorToSecurityDescriptorW(
           TEXT16(sddl), SDDL_REVISION_1, &attributes->lpSecurityDescriptor, NULL)
    ? 0
    : failed();
}

uint32_t win_open(win_text path, win_purpose purpose, win_text sddl, win_handle *file) {
  const DWORD look = FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
  DWORD access = look, create = OPEN_EXISTING;
  switch (purpose) {
  // Needs no permission on the file itself, so its state is known even if it cannot be read.
  case win_look: access = FILE_READ_ATTRIBUTES; break;
  case win_read: access |= FILE_READ_DATA; break;
  case win_new: access |= FILE_WRITE_DATA; create = CREATE_NEW; break;
  case win_place: access |= FILE_WRITE_DATA; create = OPEN_ALWAYS; break;
  // Without FILE_WRITE_DATA, everything goes to the end.
  case win_append: access |= FILE_APPEND_DATA; create = OPEN_ALWAYS; break;
  case win_flush: access |= FILE_WRITE_DATA | FILE_APPEND_DATA; break;
  }
  SECURITY_ATTRIBUTES attributes;
  uint32_t error = protection(sddl, &attributes);
  if (error) return error;
  // The second flag is needed for folders. It skips no check, because this process does not have the
  // privileges for backups.
  HANDLE handle = CreateFileW(
    TEXT16(path), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, &attributes, create,
    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
  if (handle == INVALID_HANDLE_VALUE) error = failed();
  else *file = handle;
  if (attributes.lpSecurityDescriptor) LocalFree(attributes.lpSecurityDescriptor);
  return error;
}

void win_close(win_handle handle) { CloseHandle(handle); }

uint32_t win_describe(win_handle file, win_file *info) {
  BY_HANDLE_FILE_INFORMATION all;
  FILE_BASIC_INFO times;
  if (GetFileType(file) != FILE_TYPE_DISK) {
    *info = (win_file){.is_special = 1};
    return 0;
  }
  if (!GetFileInformationByHandle(file, &all)) return failed();
  if (!GetFileInformationByHandleEx(file, FileBasicInfo, &times, sizeof times)) return failed();
  *info = (win_file){
    .number = (uint64_t)all.nFileIndexHigh << 32 | all.nFileIndexLow,
    .volume = all.dwVolumeSerialNumber,
    .attributes = all.dwFileAttributes,
    .links = all.nNumberOfLinks,
    .size = (int64_t)((uint64_t)all.nFileSizeHigh << 32 | all.nFileSizeLow),
    .modified = times.LastWriteTime.QuadPart,
    .changed = times.ChangeTime.QuadPart,
    .is_folder = (all.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
    .is_special = (all.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0,
  };
  return 0;
}

static int is_trusted(PSID sid, PSID own) {
  return EqualSid(sid, own) || IsWellKnownSid(sid, WinLocalSystemSid)
    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid);
}

uint32_t win_is_private(win_handle file, win_text text, int *is_private) {
  *is_private = 0;
  PSID own = NULL, owner = NULL;
  PACL list = NULL;
  PSECURITY_DESCRIPTOR all = NULL;
  if (!ConvertStringSidToSidW(TEXT16(text), &own)) return failed();
  uint32_t error = GetSecurityInfo(
    file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, NULL, &list,
    NULL, &all);
  if (!error) {
    // Without a list, everybody may do everything.
    int good = owner && is_trusted(owner, own) && list;
    for (DWORD i = 0; good && i < list->AceCount; i++) {
      ACE_HEADER *entry;
      if (!GetAce(list, i, (void **)&entry)) good = 0;
      else if (entry->AceType == ACCESS_DENIED_ACE_TYPE) continue;
      else
        good = entry->AceType == ACCESS_ALLOWED_ACE_TYPE
          && is_trusted((PSID) & ((ACCESS_ALLOWED_ACE *)entry)->SidStart, own);
    }
    *is_private = good;
    LocalFree(all);
  }
  LocalFree(own);
  return error;
}

uint32_t win_real_path(win_handle file, uint16_t *path, uint32_t length) {
  DWORD count = GetFinalPathNameByHandleW(
    file, (wchar_t *)path, length, FILE_NAME_NORMALIZED | VOLUME_NAME_NONE);
  if (count == 0) return failed();
  return count < length ? 0 : ERROR_INSUFFICIENT_BUFFER;
}

uint32_t win_read_some(win_handle file, void *data, uint32_t count, uint32_t *read) {
  DWORD done = 0;
  if (!ReadFile(file, data, count, &done, NULL)) return failed();
  *read = done;
  return 0;
}

uint32_t win_write_all(win_handle file, const void *data, uint32_t count) {
  DWORD done = 0;
  if (!WriteFile(file, data, count, &done, NULL)) return failed();
  return done == count ? 0 : ERROR_DISK_FULL;
}

uint32_t win_empty(win_handle file) {
  FILE_END_OF_FILE_INFO end = {0};
  return SetFileInformationByHandle(file, FileEndOfFileInfo, &end, sizeof end) ? 0 : failed();
}

uint32_t win_flush_now(win_handle file) { return FlushFileBuffers(file) ? 0 : failed(); }

// Works also for a file that nobody may open, because the folder allows it. A link goes itself.
uint32_t win_delete(win_text path) { return DeleteFileW(TEXT16(path)) ? 0 : failed(); }

/// Replaces a file also while another program has it open, if that one lets it be deleted.
static uint32_t replace(win_text from, win_text to) {
  size_t length = wcslen(TEXT16(to)) * sizeof(wchar_t);
  size_t size = sizeof(FILE_RENAME_INFO) + length;
  FILE_RENAME_INFO *how = calloc(1, size);
  if (!how) return ERROR_OUTOFMEMORY;
  how->Flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS;
  how->FileNameLength = (DWORD)length;
  memcpy(how->FileName, to, length);
  uint32_t error = 0;
  HANDLE file = CreateFileW(
    TEXT16(from), DELETE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
    OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
    NULL);
  if (file == INVALID_HANDLE_VALUE) {
    error = failed();
  } else {
    if (!SetFileInformationByHandle(file, FileRenameInfoEx, how, (DWORD)size)) error = failed();
    CloseHandle(file);
  }
  free(how);
  return error;
}

uint32_t win_move(win_text from, win_text to, int replacing) {
  if (replacing) {
    uint32_t error = replace(from, to);
    // Only NTFS knows this way.
    if (error != ERROR_INVALID_PARAMETER && error != ERROR_NOT_SUPPORTED) return error;
  }
  DWORD flags = MOVEFILE_WRITE_THROUGH | (replacing ? MOVEFILE_REPLACE_EXISTING : 0);
  return MoveFileExW(TEXT16(from), TEXT16(to), flags) ? 0 : failed();
}

uint32_t win_make_folder(win_text path, win_text sddl) {
  SECURITY_ATTRIBUTES attributes;
  uint32_t error = protection(sddl, &attributes);
  if (error) return error;
  if (!CreateDirectoryW(TEXT16(path), &attributes)) error = failed();
  LocalFree(attributes.lpSecurityDescriptor);
  return error;
}

uint32_t win_remove_folder(win_text path) { return RemoveDirectoryW(TEXT16(path)) ? 0 : failed(); }

uint32_t win_list(win_handle folder, void *context, void (*each)(void *, win_text, uint32_t)) {
  // Aligned as the entries need it.
  uint64_t buffer[8192];
  FILE_INFO_BY_HANDLE_CLASS kind = FileFullDirectoryRestartInfo;
  while (GetFileInformationByHandleEx(folder, kind, buffer, sizeof buffer)) {
    kind = FileFullDirectoryInfo;
    const char *next = (const char *)buffer;
    for (;;) {
      const FILE_FULL_DIR_INFO *entry = (const FILE_FULL_DIR_INFO *)next;
      each(context, (win_text)entry->FileName, entry->FileNameLength / sizeof(wchar_t));
      if (!entry->NextEntryOffset) break;
      next += entry->NextEntryOffset;
    }
  }
  uint32_t error = failed();
  return error == ERROR_NO_MORE_FILES ? 0 : error;
}

uint32_t win_find(win_handle folder, win_text name, win_file *info) {
  const size_t length = wcslen(TEXT16(name)) * sizeof(wchar_t);
  // Aligned as the entries need it.
  uint64_t buffer[8192];
  FILE_INFO_BY_HANDLE_CLASS kind = FileIdBothDirectoryRestartInfo;
  while (GetFileInformationByHandleEx(folder, kind, buffer, sizeof buffer)) {
    kind = FileIdBothDirectoryInfo;
    const char *next = (const char *)buffer;
    for (;;) {
      const FILE_ID_BOTH_DIR_INFO *entry = (const FILE_ID_BOTH_DIR_INFO *)next;
      if (entry->FileNameLength == length && !memcmp(entry->FileName, name, length)) {
        *info = (win_file){
          .number = (uint64_t)entry->FileId.QuadPart,
          .attributes = entry->FileAttributes,
          .size = entry->EndOfFile.QuadPart,
          .modified = entry->LastWriteTime.QuadPart,
          .changed = entry->ChangeTime.QuadPart,
          .is_folder = (entry->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
          .is_special = (entry->FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0,
        };
        return 0;
      }
      if (!entry->NextEntryOffset) break;
      next += entry->NextEntryOffset;
    }
  }
  uint32_t error = failed();
  return error == ERROR_NO_MORE_FILES ? ERROR_FILE_NOT_FOUND : error;
}

// The connection

struct win_pipe {
  HANDLE pipe;
  /// Set when what was started has finished.
  HANDLE finished;
  /// Set once, to end every wait.
  HANDLE closing;
};

static win_pipe *new_pipe(void) {
  win_pipe *pipe = calloc(1, sizeof *pipe);
  if (!pipe) return NULL;
  pipe->pipe = INVALID_HANDLE_VALUE;
  pipe->finished = CreateEventW(NULL, TRUE, FALSE, NULL);
  pipe->closing = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (pipe->finished && pipe->closing) return pipe;
  win_pipe_free(pipe);
  return NULL;
}

void win_pipe_free(win_pipe *pipe) {
  if (pipe->pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe->pipe);
  if (pipe->finished) CloseHandle(pipe->finished);
  if (pipe->closing) CloseHandle(pipe->closing);
  free(pipe);
}

uint32_t win_pipe_copy(win_pipe *pipe, win_handle *copy) {
  HANDLE own = GetCurrentProcess();
  return DuplicateHandle(own, pipe->pipe, own, copy, 0, TRUE, DUPLICATE_SAME_ACCESS) ? 0 : failed();
}

win_pipe *win_pipe_adopt(win_handle handle) {
  win_pipe *pipe = new_pipe();
  if (pipe) pipe->pipe = handle;
  return pipe;
}

void win_pipe_let_go(win_pipe *pipe) {
  CloseHandle(pipe->pipe);
  pipe->pipe = INVALID_HANDLE_VALUE;
}

void win_pipe_cancel(win_pipe *pipe) { SetEvent(pipe->closing); }

/// Waits for what `work` started. Afterwards Windows no longer uses `work` or its buffer, whatever is
/// returned. If `event` is set first, that is no error.
static uint32_t finish(
  win_pipe *pipe, OVERLAPPED *work, HANDLE event, uint32_t milliseconds, DWORD *count)
{
  HANDLE all[3] = {pipe->finished, pipe->closing, event};
  DWORD which = WaitForMultipleObjects(event ? 3 : 2, all, FALSE, milliseconds);
  if (which != WAIT_OBJECT_0) CancelIoEx(pipe->pipe, work);
  // It can still have finished just before it was cancelled.
  BOOL done = GetOverlappedResult(pipe->pipe, work, count, TRUE);
  if (which == WAIT_OBJECT_0) return done ? 0 : failed();
  if (which == WAIT_OBJECT_0 + 2) {
    if (done) return 0;
    uint32_t error = failed();
    return error == ERROR_OPERATION_ABORTED ? 0 : error;
  }
  return which == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_OPERATION_ABORTED;
}

static uint32_t begin(win_pipe *pipe, OVERLAPPED *work) {
  *work = (OVERLAPPED){.hEvent = pipe->finished};
  if (!ResetEvent(pipe->finished)) return failed();
  return WaitForSingleObject(pipe->closing, 0) == WAIT_OBJECT_0 ? ERROR_OPERATION_ABORTED : 0;
}

uint32_t win_pipe_listen(win_text name, win_text sddl, int first, win_pipe **out) {
  SECURITY_ATTRIBUTES attributes;
  uint32_t error = protection(sddl, &attributes);
  if (error) return error;
  win_pipe *pipe = new_pipe();
  if (!pipe) {
    LocalFree(attributes.lpSecurityDescriptor);
    return ERROR_OUTOFMEMORY;
  }
  pipe->pipe = CreateNamedPipeW(
    TEXT16(name),
    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, &attributes);
  if (pipe->pipe == INVALID_HANDLE_VALUE) error = failed();
  LocalFree(attributes.lpSecurityDescriptor);
  if (error) win_pipe_free(pipe);
  else *out = pipe;
  return error;
}

uint32_t win_pipe_accept(win_pipe *pipe) {
  OVERLAPPED work;
  uint32_t error = begin(pipe, &work);
  if (error) return error;
  if (ConnectNamedPipe(pipe->pipe, &work)) return 0;
  error = failed();
  // A client that came first, or that is gone again. Reading notices the second.
  if (error == ERROR_PIPE_CONNECTED || error == ERROR_NO_DATA) return 0;
  if (error != ERROR_IO_PENDING) return error;
  DWORD count;
  return finish(pipe, &work, NULL, INFINITE, &count);
}

static uint32_t check_owner(HANDLE pipe, win_text text) {
  PSID expected = NULL, owner = NULL;
  PSECURITY_DESCRIPTOR all = NULL;
  if (!ConvertStringSidToSidW(TEXT16(text), &expected)) return failed();
  uint32_t error = GetSecurityInfo(
    pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &all);
  if (!error) {
    if (!owner || !EqualSid(owner, expected)) error = ERROR_INVALID_OWNER;
    LocalFree(all);
  }
  LocalFree(expected);
  return error;
}

uint32_t win_pipe_connect(win_text name, win_text owner, uint32_t milliseconds, win_pipe **out) {
  win_pipe *pipe = new_pipe();
  if (!pipe) return ERROR_OUTOFMEMORY;
  uint32_t error;
  ULONGLONG end = GetTickCount64() + milliseconds;
  for (;;) {
    pipe->pipe = CreateFileW(
      TEXT16(name),
      FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE, 0, NULL,
      OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    error = pipe->pipe == INVALID_HANDLE_VALUE ? failed() : 0;
    // The service makes the next instance a moment after a client took the last one.
    if (error != ERROR_PIPE_BUSY || GetTickCount64() >= end) break;
    WaitNamedPipeW(TEXT16(name), 50);
  }
  // Nobody else can create a pipe that belongs to the service's account.
  if (!error) error = check_owner(pipe->pipe, owner);
  if (error) win_pipe_free(pipe);
  else *out = pipe;
  return error;
}

static uint32_t transfer(win_pipe *pipe, char *data, uint32_t count, uint32_t milliseconds, int writing) {
  ULONGLONG end = GetTickCount64() + milliseconds;
  while (count > 0) {
    OVERLAPPED work;
    uint32_t error = begin(pipe, &work);
    if (error) return error;
    BOOL done = writing ? WriteFile(pipe->pipe, data, count, NULL, &work)
                        : ReadFile(pipe->pipe, data, count, NULL, &work);
    if (!done && (error = failed()) != ERROR_IO_PENDING) return error;
    ULONGLONG now = GetTickCount64();
    DWORD left = milliseconds == INFINITE ? INFINITE : now < end ? (DWORD)(end - now) : 0;
    DWORD moved = 0;
    if ((error = finish(pipe, &work, NULL, left, &moved))) return error;
    data += moved;
    count -= moved;
  }
  return 0;
}

uint32_t win_pipe_read(win_pipe *pipe, void *data, uint32_t count, uint32_t milliseconds) {
  return transfer(pipe, data, count, milliseconds, 0);
}

uint32_t win_pipe_write(win_pipe *pipe, const void *data, uint32_t count, uint32_t milliseconds) {
  return transfer(pipe, (char *)data, count, milliseconds, 1);
}

uint32_t win_pipe_wait(win_pipe *pipe, win_handle event) {
  // A read notices that the other end was closed.
  char early;
  DWORD count = 0;
  OVERLAPPED work;
  uint32_t error = begin(pipe, &work);
  if (error) return error;
  if (!ReadFile(pipe->pipe, &early, 1, NULL, &work) && (error = failed()) != ERROR_IO_PENDING) return error;
  error = finish(pipe, &work, event, INFINITE, &count);
  if (error) return error;
  // If a write of nothing ended the read, that would not be the answer either. On Windows Server 2022 it
  // does not end it, so no check proves this line.
  return count > 0 || WaitForSingleObject(event, 0) != WAIT_OBJECT_0 ? ERROR_INVALID_DATA : 0;
}

uint32_t win_pipe_program(win_pipe *pipe) {
  ULONG number = 0;
  return GetNamedPipeClientProcessId(pipe->pipe, &number) ? number : 0;
}

static int is_elevated(HANDLE token) {
  TOKEN_ELEVATION elevation = {0};
  DWORD size;
  return GetTokenInformation(token, TokenElevation, &elevation, sizeof elevation, &size)
    && elevation.TokenIsElevated;
}

/// Not if the group is only there to refuse something, as in the programs that an administrator starts
/// normally.
static int is_member(HANDLE token) {
  uint8_t administrators[SECURITY_MAX_SID_SIZE];
  DWORD size = sizeof administrators;
  BOOL member = FALSE;
  return CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, administrators, &size)
    && CheckTokenMembership(token, administrators, &member) && member;
}

uint32_t win_pipe_caller(
  win_pipe *pipe, uint16_t *sid, uint32_t length, uint32_t *process, uint32_t *level, int *is_administrator)
{
  ULONG number = 0;
  // Only leads to a terminal. A program can make this wrong, so nothing else may depend on it.
  if (!GetNamedPipeClientProcessId(pipe->pipe, &number)) return failed();
  *process = number;
  if (!ImpersonateNamedPipeClient(pipe->pipe)) return failed();
  HANDLE token = NULL;
  // Windows does not open this for a client that wants to stay unknown.
  uint32_t error = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token) ? 0 : failed();
  *is_administrator = !error && is_elevated(token) && is_member(token);
  // Going on as somebody else would be worse than stopping.
  if (!RevertToSelf()) TerminateProcess(GetCurrentProcess(), ERROR_CANNOT_IMPERSONATE);
  if (error) return error;
  SECURITY_IMPERSONATION_LEVEL found;
  DWORD size;
  if (!GetTokenInformation(token, TokenImpersonationLevel, &found, sizeof found, &size)) error = failed();
  else {
    *level = found;
    error = token_sid(token, sid, length);
  }
  CloseHandle(token);
  return error;
}

uint32_t win_account_name(win_text sid, uint16_t *name, uint32_t length) {
  PSID user;
  SID_NAME_USE kind;
  wchar_t account[257], domain[257];
  DWORD count = 257, size = 257;
  if (!ConvertStringSidToSidW(TEXT16(sid), &user)) return failed();
  uint32_t error = LookupAccountSidW(NULL, user, account, &count, domain, &size, &kind) ? 0 : failed();
  LocalFree(user);
  // Not a group, or an account that Windows itself uses.
  if (!error && kind != SidTypeUser) error = ERROR_NO_SUCH_USER;
  if (!error && count + size + 2 > length) error = ERROR_INSUFFICIENT_BUFFER;
  if (!error) swprintf((wchar_t *)name, length, L"%ls\\%ls", domain, account);
  return error;
}

uint32_t win_own_account_is_administrator(int *is) {
  uint8_t administrators[SECURITY_MAX_SID_SIZE];
  DWORD size = sizeof administrators, needed = 0;
  HANDLE own;
  *is = 0;
  if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, administrators, &size)
    || !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &own)) return failed();
  GetTokenInformation(own, TokenGroups, NULL, 0, &needed);
  TOKEN_GROUPS *all = calloc(1, needed);
  uint32_t error = all && GetTokenInformation(own, TokenGroups, all, needed, &needed) ? 0 : failed();
  // Also if it is only there to refuse something, because the user can still become one.
  for (DWORD i = 0; !error && i < all->GroupCount; i++)
    if (EqualSid(all->Groups[i].Sid, administrators)) *is = 1;
  free(all);
  CloseHandle(own);
  return error;
}

win_handle win_event_new(void) { return CreateEventW(NULL, TRUE, FALSE, NULL); }
void win_event_set(win_handle event) { SetEvent(event); }

// Keys

/// While the service starts. Microsoft warns that using a key then can block it for ever.
static volatile LONG is_starting;

static uint32_t open_provider(win_text provider, NCRYPT_PROV_HANDLE *out) {
  if (is_starting) return ERROR_NOT_READY;
  return NCryptOpenStorageProvider(out, TEXT16(provider), 0);
}

uint32_t win_key_available(win_text provider) {
  NCRYPT_PROV_HANDLE handle;
  uint32_t error = open_provider(provider, &handle);
  if (error) return error;
  // Without NCRYPT_SILENT_FLAG. The provider of security chips refuses it here, though not when it makes a key.
  error = NCryptIsAlgSupported(handle, BCRYPT_RSA_ALGORITHM, 0);
  NCryptFreeObject(handle);
  return error;
}

static uint32_t set_number(NCRYPT_KEY_HANDLE key, const wchar_t *property, DWORD value) {
  return NCryptSetProperty(key, property, (PBYTE)&value, sizeof value, NCRYPT_SILENT_FLAG);
}

uint32_t win_key_create(win_text provider, win_text name, win_key *out) {
  NCRYPT_PROV_HANDLE handle;
  NCRYPT_KEY_HANDLE key;
  uint32_t error = open_provider(provider, &handle);
  if (error) return error;
  // Without NCRYPT_MACHINE_KEY_FLAG, the key belongs to this account.
  error = NCryptCreatePersistedKey(handle, &key, BCRYPT_RSA_ALGORITHM, TEXT16(name), 0, 0);
  NCryptFreeObject(handle);
  if (error) return error;
  if (!(error = set_number(key, NCRYPT_LENGTH_PROPERTY, 2048))
      && !(error = set_number(key, NCRYPT_EXPORT_POLICY_PROPERTY, 0))
      && !(error = set_number(key, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_DECRYPT_FLAG)))
    error = NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG);
  if (error) NCryptFreeObject(key);
  else *out = key;
  return error;
}

uint32_t win_key_open(win_text provider, win_text name, win_key *out) {
  NCRYPT_PROV_HANDLE handle;
  NCRYPT_KEY_HANDLE key;
  uint32_t error = open_provider(provider, &handle);
  if (error) return error;
  error = NCryptOpenKey(handle, &key, TEXT16(name), 0, NCRYPT_SILENT_FLAG);
  NCryptFreeObject(handle);
  if (!error) *out = key;
  return error;
}

static BCRYPT_OAEP_PADDING_INFO padding(void) {
  return (BCRYPT_OAEP_PADDING_INFO){.pszAlgId = BCRYPT_SHA256_ALGORITHM};
}

uint32_t win_key_wrap(
  win_key key, const void *data, uint32_t count, void *out, uint32_t size, uint32_t *written)
{
  BCRYPT_OAEP_PADDING_INFO how = padding();
  DWORD done = 0;
  uint32_t error = NCryptEncrypt(
    key, (PBYTE)data, count, &how, out, size, &done, NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG);
  *written = done;
  return error;
}

uint32_t win_key_unwrap(
  win_key key, const void *data, uint32_t count, void *out, uint32_t size, uint32_t *written)
{
  BCRYPT_OAEP_PADDING_INFO how = padding();
  DWORD done = 0;
  uint32_t error = NCryptDecrypt(
    key, (PBYTE)data, count, &how, out, size, &done, NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG);
  *written = done;
  return error;
}

uint32_t win_key_delete(win_key key) { return NCryptDeleteKey(key, NCRYPT_SILENT_FLAG); }
void win_key_free(win_key key) { NCryptFreeObject(key); }

uint32_t win_key_names(win_text provider, void *context, void (*each)(void *, win_text)) {
  NCRYPT_PROV_HANDLE handle;
  uint32_t error = open_provider(provider, &handle);
  if (error) return error;
  NCryptKeyName *name;
  void *state = NULL;
  while (!(error = NCryptEnumKeys(handle, NULL, &name, &state, NCRYPT_SILENT_FLAG))) {
    each(context, (win_text)name->pszName);
    NCryptFreeBuffer(name);
  }
  if (state) NCryptFreeBuffer(state);
  NCryptFreeObject(handle);
  return error == (uint32_t)NTE_NO_MORE_ITEMS ? 0 : error;
}

// The computer

/// The beginning of what Windows returns for each process. Its header does not name the start.
typedef struct {
  ULONG next;
  ULONG threads;
  BYTE unused1[24];
  LARGE_INTEGER started;
  BYTE unused2[16];
  UNICODE_STRING name;
  LONG priority;
  HANDLE number;
  HANDLE parent;
  ULONG handles;
  ULONG session;
} process_entry;

/// Windows may change that some day, so its answer for this process is compared with the documented one.
static int is_known_layout(const char *all) {
  FILETIME started, ended, kernel, user;
  if (!GetProcessTimes(GetCurrentProcess(), &started, &ended, &kernel, &user)) return 0;
  for (;;) {
    const process_entry *entry = (const process_entry *)all;
    if ((uintptr_t)entry->number == GetCurrentProcessId())
      return entry->started.LowPart == started.dwLowDateTime
        && (DWORD)entry->started.HighPart == started.dwHighDateTime;
    if (!entry->next) return 0;
    all += entry->next;
  }
}

uint32_t win_processes(void *context, void (*each)(void *, const win_process *)) {
  typedef NTSTATUS(NTAPI * Query)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
  Query query = (Query)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
  if (!query) return ERROR_PROC_NOT_FOUND;
  const NTSTATUS too_small = (NTSTATUS)0xC0000004;
  ULONG size = 512 * 1024;
  char *all = NULL;
  NTSTATUS status = too_small;
  // New processes can start between two tries.
  for (int i = 0; i < 8 && status == too_small; i++) {
    free(all);
    all = malloc(size);
    if (!all) return ERROR_OUTOFMEMORY;
    ULONG needed = 0;
    status = query(SystemProcessInformation, all, size, &needed);
    if (status == too_small) size = (needed > size ? needed : size) + 128 * 1024;
  }
  if (status < 0 || !is_known_layout(all)) {
    free(all);
    return ERROR_NOT_SUPPORTED;
  }
  for (const char *next = all;;) {
    const process_entry *entry = (const process_entry *)next;
    win_process process = {
      .number = (uint32_t)(uintptr_t)entry->number,
      .parent = (uint32_t)(uintptr_t)entry->parent,
      .session = entry->session,
      .started = entry->started.QuadPart,
    };
    each(context, &process);
    if (!entry->next) break;
    next += entry->next;
  }
  free(all);
  return 0;
}

uint32_t win_process_file(uint32_t number, uint16_t *path, uint32_t length) {
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, number);
  if (!process) return GetLastError();
  DWORD count = length;
  uint32_t error = QueryFullProcessImageNameW(process, 0, (LPWSTR)path, &count) ? 0 : GetLastError();
  CloseHandle(process);
  return error;
}

uint64_t win_uptime(void) { return GetTickCount64(); }

uint64_t win_time_awake(void) {
  ULONGLONG time = 0;
  QueryUnbiasedInterruptTime(&time);
  return time / 10000;
}

// The service

static struct {
  const wchar_t *name;
  uint32_t (*start)(void);
  void (*stop)(void);
  SERVICE_STATUS_HANDLE status;
  HANDLE stopping;
} service;

static void report(DWORD state, DWORD error) {
  SERVICE_STATUS status = {
    .dwServiceType = SERVICE_WIN32_OWN_PROCESS,
    .dwCurrentState = state,
    .dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0,
    .dwWin32ExitCode = error,
    .dwWaitHint = state == SERVICE_RUNNING || state == SERVICE_STOPPED ? 0 : 30000,
  };
  SetServiceStatus(service.status, &status);
}

static DWORD WINAPI control(DWORD code, DWORD type, LPVOID data, LPVOID context) {
  (void)type, (void)data, (void)context;
  switch (code) {
  case SERVICE_CONTROL_STOP:
  case SERVICE_CONTROL_SHUTDOWN:
    report(SERVICE_STOP_PENDING, 0);
    SetEvent(service.stopping);
    return NO_ERROR;
  case SERVICE_CONTROL_INTERROGATE: return NO_ERROR;
  default: return ERROR_CALL_NOT_IMPLEMENTED;
  }
}

static void WINAPI service_main(DWORD count, LPWSTR *arguments) {
  (void)count, (void)arguments;
  service.status = RegisterServiceCtrlHandlerExW(service.name, control, NULL);
  if (!service.status) return;
  report(SERVICE_START_PENDING, 0);
  is_starting = 1;
  uint32_t error = service.start();
  is_starting = 0;
  if (!error) {
    report(SERVICE_RUNNING, 0);
    WaitForSingleObject(service.stopping, INFINITE);
    service.stop();
  }
  report(SERVICE_STOPPED, error);
}

void win_log_error(win_text name, win_text text) {
  HANDLE log = RegisterEventSourceW(NULL, TEXT16(name));
  if (!log) return;
  const wchar_t *all[] = {TEXT16(text)};
  // The number stands for "only the text" in the file with messages that the installer names.
  ReportEventW(log, EVENTLOG_ERROR_TYPE, 0, 1, NULL, 1, 0, all, NULL);
  DeregisterEventSource(log);
}

uint32_t win_service_run(win_text name, uint32_t (*start)(void), void (*stop)(void)) {
  service.name = TEXT16(name);
  service.start = start;
  service.stop = stop;
  service.stopping = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (!service.stopping) return failed();
  SERVICE_TABLE_ENTRYW table[] = {{(LPWSTR)service.name, service_main}, {NULL, NULL}};
  return StartServiceCtrlDispatcherW(table) ? 0 : failed();
}
