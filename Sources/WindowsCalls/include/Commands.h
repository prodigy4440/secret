#ifndef WINDOWS_COMMANDS_H
#define WINDOWS_COMMANDS_H

// What the commands need: the console, the clipboard, files of the user, and starting programs.
// See WindowsCalls.h for the rules that hold here too.

#include "WindowsCalls.h"

// The console

typedef enum { win_input, win_output, win_errors } win_stream;

int win_is_console(win_stream stream);
/// Shows it on the console itself, wherever the program's output goes.
uint32_t win_console_write(win_text text, uint32_t length);

/// From now on, keys come one by one and are not shown. What was typed before is thrown away.
uint32_t win_keys_begin(uint32_t *former);
void win_keys_end(uint32_t former);
void win_discard_input(void);

typedef struct {
  /// Windows' number of the key, such as 0x26 for "up".
  uint16_t key;
  /// One part of UTF-16, or 0.
  uint16_t text;
} win_press;

/// Error 258 after this time. UINT32_MAX waits for ever.
uint32_t win_next_key(uint32_t milliseconds, win_press *press);
/// One line that everybody may see, as Windows lets the user edit it. `count` is 0 at the end of the input.
uint32_t win_read_line(uint16_t *text, uint32_t length, uint32_t *count);

/// Ctrl-C and closing the window no longer end this program, so that it can clean up.
void win_stay_alive(int on);
int win_was_interrupted(void);

/// Lets the console show UTF-8 until this program ends, or until the second one.
void win_use_utf8(void);
void win_former_text(void);

/// Not left out by the compiler, although nobody reads the zeros.
void win_erase(void *data, size_t count);

// The clipboard

/// Windows leaves it out of the clipboard's history and does not send it to other devices.
uint32_t win_copy(win_text text, uint32_t length);
/// Only if it still holds exactly this text.
uint32_t win_uncopy(win_text text, uint32_t length);

// Files of the user

/// Like `win_open` with `win_look`, but follows links.
uint32_t win_follow(win_text path, win_handle *file);
/// With the drive, and with every link followed.
uint32_t win_full_path(win_handle file, uint16_t *path, uint32_t length);
/// The path from the drive on. The file need not exist.
uint32_t win_absolute(win_text name, uint16_t *path, uint32_t length);
/// Nobody else can open it until `win_close`, or until this program ends.
uint32_t win_hold(win_text path, win_text sddl, win_handle *file);

// Programs

/// The mandatory level of a program, such as 0x1000 for low or 0x2000 for medium. 0 when it cannot be read,
/// so a program that this one cannot even look at never passes for a harmless one.
uint32_t win_integrity_level(uint32_t number);

/// Where Windows has its own programs.
uint32_t win_system_folder(uint16_t *path, uint32_t length);
/// `count` is without the zero at the end. Error 203 if there is none.
uint32_t win_variable(win_text name, uint16_t *value, uint32_t length, uint32_t *count);
uint32_t win_set_variable(win_text name, win_text value);

/// Runs it in the same console and waits for its end. It ends with this program, but what it starts itself
/// does not. `environment` holds lines with a zero after each and another one at the end, or is null.
uint32_t win_run(win_text program, uint16_t *command, const uint16_t *environment, uint32_t *code);

/// Starts this program again with these words and the number of a copy of `pipe`, which is all it gets. It has
/// almost no rights, and can start nothing. Its own kind cannot open it. Returns when it ends, at the latest
/// after this time, or when `stop` is set.
uint32_t win_run_helper(
  win_pipe *pipe, win_text words, uint32_t milliseconds, uint64_t memory, win_handle stop);

#endif
