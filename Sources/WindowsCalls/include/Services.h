#ifndef WINDOWS_SERVICES_H
#define WINDOWS_SERVICES_H

// What only an administrator can do: installing, updating and removing the services.
// See WindowsCalls.h for the rules that hold here too.

#include "WindowsCalls.h"

/// Whether this process has the rights of an administrator now.
int win_is_administrator(void);

/// The file of the program that is running.
uint32_t win_own_program(uint16_t *path, uint32_t length);

/// The number of a person's account, for a name such as `anna` or `COMPUTER\anna`.
uint32_t win_account_sid(win_text name, uint16_t *sid, uint32_t length);

typedef struct {
  win_text name;
  win_text title;
  win_text about;
  /// The program in quotes, and its words.
  win_text command;
  /// Null for the system's own account. Otherwise the service has one of its own.
  win_text account;
  /// Each one ends with a zero, and the last one with two.
  win_text privileges;
  /// May write only what its own account is allowed to by name.
  int is_restricted;
} win_service_plan;

/// Makes the service, or changes it so that it is as planned.
uint32_t win_service_install(const win_service_plan *plan);
/// Waits until it runs. If it ends instead, returns the error that it ended with.
uint32_t win_service_start(win_text name, uint32_t milliseconds);
/// Waits until it has stopped. Does nothing if it is not there.
uint32_t win_service_stop(win_text name, uint32_t milliseconds);
/// Stop it first. Does nothing if it is not there.
uint32_t win_service_remove(win_text name);
/// Lets Windows' log show the text of this service's errors, or forgets that again.
uint32_t win_log_prepare(win_text name);
uint32_t win_log_remove(win_text name);

/// Whether Windows leaves programs with this name out of its reports about crashes, for every user.
uint32_t win_leave_out_of_reports(win_text program, int on);

/// The list of folders in which every user's console looks for a program, as it is saved. Error 2 if there is
/// none.
uint32_t win_search_path(uint16_t *text, uint32_t length);
/// Also tells the programs that are running.
uint32_t win_set_search_path(win_text text);

/// With the values of the variables that it names, such as `%SystemRoot%`.
uint32_t win_expand(win_text text, uint16_t *result, uint32_t length);
/// With every short name, such as `PROGRA~1`, replaced by the long one. Follows no links. Fails if it is not there.
uint32_t win_long_path(win_text path, uint16_t *result, uint32_t length);

/// Deletes a file that is in use when Windows starts again.
uint32_t win_delete_later(win_text path);

#endif
