#include <stdint.h>
#include <sys/types.h>

// What Swift cannot call itself: functions with a variable number of arguments, and options that
// older header files do not have.

// A new local socket, which programs that this one starts do not inherit.
int secret_socket(void);
// Two connected ones. 0 if that worked.
int secret_socket_pair(int pair[2]);
// The next connection of a listening socket, also not inherited.
int secret_accept(int socket);
// For one that somebody else opened. 0 if that worked.
int secret_close_on_exec(int file);
// The process at the other end, as the kernel recorded it at connect() or listen(). 0 if known.
int secret_peer(int socket, pid_t *pid, uid_t *uid, gid_t *gid);
// Whether the other end's supplementary groups had this one: 1 or 0, or -1 if that cannot be told.
int secret_peer_has_group(int socket, gid_t group);
// Refers to that process even after its number is used again. -1 before Linux 6.5.
int secret_peer_pidfd(int socket);
// Keeps this process out of core dumps and away from debuggers, whatever the system's setting.
int secret_forbid_dumps(void);
// Sets the real, effective and saved group of every thread to the real one. 0 if that is so afterwards.
int secret_drop_group(void);
// Renames, but never replaces anything.
int secret_rename_new(const char *from, const char *to);
// Whether the other end has closed the connection, even if something from it was not read yet.
int secret_is_closed(int socket);
/// A file that is only in memory, and that stays open in the program that takes the place of this one.
int secret_memory_file(void);
/// 1 if no program that this one starts can gain a permission, as in a sandbox.
int secret_cannot_gain(void);
