#include "screen.h"

#include <processthreadsapi.h>
#include <stdlib.h>
#include <string.h>

// Shows the vault service's questions on a screen of its own, which the user's programs cannot see or use.
//
// The first half is a service of the system's account. It starts the second half in the user's session and
// does nothing else, because nothing else that `secret` installs has as many rights. The second half has
// none of them. It talks to the vault's service, and to nobody else.

int send_message(win_pipe *pipe, uint8_t kind, const void *data, uint32_t count) {
  uint8_t start[5] = {(uint8_t)(count + 1), (uint8_t)((count + 1) >> 8), (uint8_t)((count + 1) >> 16), 0, kind};
  return !win_pipe_write(pipe, start, sizeof start, 10000)
    && (count == 0 || !win_pipe_write(pipe, data, count, 10000));
}

/// No library of another program may come into this one, for example for a keyboard.
static int protect(void) {
  PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY points = {.DisableExtensionPoints = 1};
  PROCESS_MITIGATION_IMAGE_LOAD_POLICY images = {.NoRemoteImages = 1, .NoLowMandatoryLabelImages = 1};
  return !win_protect_process()
    && SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &points, sizeof points)
    && SetProcessMitigationPolicy(ProcessImageLoadPolicy, &images, sizeof images);
}

int main(int count, char **words) {
  if (!protect()) return 1;
  if (count == 2 && !strcmp(words[1], "service")) return launch();
  if (count == 3 && !strcmp(words[1], "show")) {
    char *end;
    unsigned long long pipe = strtoull(words[2], &end, 10);
    return *end || !pipe ? 2 : show((HANDLE)(uintptr_t)pipe);
  }
  return 2;
}
