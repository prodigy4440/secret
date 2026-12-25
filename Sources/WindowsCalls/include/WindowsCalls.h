#ifndef WINDOWS_CALLS_H
#define WINDOWS_CALLS_H

// The few Windows functions that VaultWindows needs, with plain types. Swift imports many of Windows'
// own names badly or not at all. Every function that returns uint32_t returns a Windows error, or 0.
// Text is UTF-16 and ends with a zero.

#include <stdint.h>

typedef const uint16_t *win_text;
typedef void *win_handle;

enum {
  win_missing = 2,
  win_no_folder = 3,
  win_denied = 5,
  win_in_use = 32,
  win_locked_part = 33,
  win_file_exists = 80,
  win_already_exists = 183,
  win_wrong_owner = 1307,
};

// This process

/// Keeps values out of Windows' reports about crashes, and loads libraries only from this program's folder
/// and from Windows' own.
uint32_t win_protect_process(void);
/// Who may open this process from now on.
uint32_t win_limit_own_process(win_text sddl);

// Identity

/// The account of this process, as text such as S-1-5-80-...
uint32_t win_own_sid(uint16_t *sid, uint32_t length);
/// Computer or domain and name of a person's account. Fails for a group and for Windows' own accounts.
uint32_t win_account_name(win_text sid, uint16_t *name, uint32_t length);
/// Whether the user of this process can become an administrator, even if this process has no such rights.
uint32_t win_own_account_is_administrator(int *is);
/// Whether everything this process writes must also be allowed to `sid` itself.
uint32_t win_is_restricted_to(win_text sid, int *restricted);
/// How many privileges this process has, without the one that every process has.
uint32_t win_extra_privileges(uint32_t *count);

// Files. None of these follows a link, a junction or any other reparse point.

typedef enum {
  win_look,    // only what the file is
  win_read,
  win_new,     // must not exist yet
  win_place,   // may exist, and is not emptied
  win_append,
  win_flush,   // a file or a folder
} win_purpose;

typedef struct {
  uint64_t number;
  /// Of the disk.
  uint32_t volume;
  uint32_t attributes;
  uint32_t links;
  int64_t size;
  // In units of 100 nanoseconds since 1601.
  int64_t modified;
  int64_t changed;
  int is_folder;
  /// A link, a junction, or something else that Windows would follow, or no file on a disk.
  int is_special;
} win_file;

/// `sddl` protects a file that is created, and may be null otherwise.
uint32_t win_open(win_text path, win_purpose purpose, win_text sddl, win_handle *file);
void win_close(win_handle handle);
uint32_t win_describe(win_handle file, win_file *info);
/// Whether it belongs to, and is only open to, `sid`, the system and administrators.
uint32_t win_is_private(win_handle file, win_text sid, int *is_private);
/// The path as the disk has it, with its upper and lower case, but without the drive.
uint32_t win_real_path(win_handle file, uint16_t *path, uint32_t length);
uint32_t win_read_some(win_handle file, void *data, uint32_t count, uint32_t *read);
uint32_t win_write_all(win_handle file, const void *data, uint32_t count);
uint32_t win_empty(win_handle file);
uint32_t win_flush_now(win_handle file);
uint32_t win_delete(win_text path);
/// Returns only when the new name is on the disk.
uint32_t win_move(win_text from, win_text to, int replacing);
uint32_t win_make_folder(win_text path, win_text sddl);
uint32_t win_remove_folder(win_text path);
uint32_t win_list(win_handle folder, void *context, void (*each)(void *context, win_text name, uint32_t length));
/// What the folder itself knows about a file with exactly this name, for a file that cannot be opened.
/// It does not know the number of links.
uint32_t win_find(win_handle folder, win_text name, win_file *info);

// The connection

typedef struct win_pipe win_pipe;

/// `first` fails if any program already has a pipe with this name.
uint32_t win_pipe_listen(win_text name, win_text sddl, int first, win_pipe **pipe);
/// Waits for a client.
uint32_t win_pipe_accept(win_pipe *pipe);
/// Connects, and fails unless the pipe belongs to `owner`. The other end may only learn who this user is.
uint32_t win_pipe_connect(win_text name, win_text owner, uint32_t milliseconds, win_pipe **pipe);
/// Reads exactly `count` bytes. UINT32_MAX waits for ever.
uint32_t win_pipe_read(win_pipe *pipe, void *data, uint32_t count, uint32_t milliseconds);
uint32_t win_pipe_write(win_pipe *pipe, const void *data, uint32_t count, uint32_t milliseconds);
uint32_t win_pipe_program(win_pipe *pipe);
/// Waits until `event` is set. Fails if the other end closes, or sends something before that, even nothing.
uint32_t win_pipe_wait(win_pipe *pipe, win_handle event);
/// Who sent what was just read. `level` is 1 if the client only lets itself be identified. An administrator
/// counts only with the rights of one, and not in a program that was started normally.
uint32_t win_pipe_caller(
  win_pipe *pipe, uint16_t *sid, uint32_t length, uint32_t *process, uint32_t *level,
  int *is_administrator);
/// A copy that a program can inherit, and what that program makes of it.
uint32_t win_pipe_copy(win_pipe *pipe, win_handle *copy);
win_pipe *win_pipe_adopt(win_handle handle);
/// Closes only this program's own end. The copy stays open.
void win_pipe_let_go(win_pipe *pipe);
/// Ends every wait on this pipe, from any thread.
void win_pipe_cancel(win_pipe *pipe);
void win_pipe_free(win_pipe *pipe);

win_handle win_event_new(void);
void win_event_set(win_handle event);

// Keys

typedef uintptr_t win_key;

/// Whether this provider can be used at all.
uint32_t win_key_available(win_text provider);
/// Makes an RSA key that cannot be exported. Never replaces one.
uint32_t win_key_create(win_text provider, win_text name, win_key *key);
uint32_t win_key_open(win_text provider, win_text name, win_key *key);
uint32_t win_key_wrap(win_key key, const void *data, uint32_t count, void *out, uint32_t size, uint32_t *written);
uint32_t win_key_unwrap(win_key key, const void *data, uint32_t count, void *out, uint32_t size, uint32_t *written);
/// Also frees it.
uint32_t win_key_delete(win_key key);
void win_key_free(win_key key);
/// The names of all keys of this account.
uint32_t win_key_names(win_text provider, void *context, void (*each)(void *context, win_text name));

// Windows Hello and security keys

typedef struct {
  uint32_t count;
  uint8_t data[4096];
} win_bytes;

uint32_t win_hello_available(int *available);
/// Asks for a new key. `window` must belong to this program. The answer holds the key and its number.
uint32_t win_credential_new(
  void *window, int is_hello, win_text party, win_text user, const void *client_data, uint32_t count,
  uint32_t milliseconds, win_bytes *authenticator_data);
/// Asks for a signature by exactly this key.
uint32_t win_credential_sign(
  void *window, int is_hello, win_text party, const void *client_data, uint32_t count, const void *credential,
  uint32_t credential_count, uint32_t milliseconds, const uint8_t cancellation[16],
  win_bytes *authenticator_data, win_bytes *signature);
/// A number with which another thread can end the question.
uint32_t win_credential_cancellation(uint8_t id[16]);
void win_credential_cancel(const uint8_t id[16]);

// The computer

typedef struct {
  uint32_t number;
  uint32_t parent;
  uint32_t session;
  /// In units of 100 nanoseconds since 1601.
  int64_t started;
} win_process;

/// Every running process.
uint32_t win_processes(void *context, void (*each)(void *context, const win_process *process));
/// The file that a process runs. Fails for most processes of other users.
uint32_t win_process_file(uint32_t number, uint16_t *path, uint32_t length);
/// Milliseconds since the start, with and without the time asleep.
uint64_t win_uptime(void);
uint64_t win_time_awake(void);

// The service

/// Runs until Windows stops the service. `start` returns an error or 0.
uint32_t win_service_run(win_text name, uint32_t (*start)(void), void (*stop)(void));
/// Writes to Windows' log for applications, which other users may be able to read.
void win_log_error(win_text name, win_text text);

#include "Commands.h"
#include "Services.h"

#endif
