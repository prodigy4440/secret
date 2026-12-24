#ifndef SECRET_SCREEN_H
#define SECRET_SCREEN_H

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <stdint.h>

#include "WindowsCalls.h"

// Every message has its length in four bytes, the lowest first, and then its kind in one byte.
// Sources/VaultWindows/Screen.swift is the other end.

enum {
  // From the vault's service: what to show, and what a key has to sign after the user's click.
  SHOW = 1,
  SIGN = 2,
  /// Asks for a new key instead, during setup.
  MAKE = 3,
  /// For the launcher, before the user's number: only says whether this user is here.
  IS_HERE = 4,
  // Back to it.
  CHOSE_KEY = 10,
  CHOSE_HELLO = 11,
  TYPED = 12,
  CONFIRMED = 13,
  SIGNED = 14,
  MADE = 15,
  CANCELLED = 20,
  TIME_IS_UP = 21,
  SWITCHED_AWAY = 22,
  KEY_FAILED = 23,
  BROKEN = 24,
  // From the launcher, when it starts no screen.
  NOT_HERE = 30,
  LOCKED = 31,
  REMOTE = 32,
  CANNOT_START = 33,
  HERE = 34,
};

/// What the user can do, as bits.
enum { WAY_KEY = 1, WAY_HELLO = 2, WAY_PASSPHRASE = 4, WAY_NEW_PASSPHRASE = 8, WAY_CONFIRM = 16 };

/// Sends one message. `data` may be null.
int send_message(win_pipe *pipe, uint8_t kind, const void *data, uint32_t count);

int launch(void);
int show(HANDLE pipe);

#endif
