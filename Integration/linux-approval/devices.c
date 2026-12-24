/* Makes pretend security keys look like USB devices to the real tools of libfido2, because a container may not
   create devices. Only for tests. Each socket /run/keys/hidrawN stands for /dev/hidrawN. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/hidraw.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define FOLDER "/run/keys/"

/* What a FIDO key says about itself: usage page 0xf1d0, 64 bytes in and out. */
static const unsigned char report[] = {
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95,
    0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02, 0xc0};
static char is_key[1024];

static int open_key(const char *path) {
  struct sockaddr_un address = {.sun_family = AF_UNIX};
  snprintf(address.sun_path, sizeof address.sun_path, FOLDER "%s", path + 5);
  int file = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  if (file >= 0 && (file >= 1024 || connect(file, (void *)&address, sizeof address) != 0)) {
    close(file);
    errno = ENOENT;
    return -1;
  }
  if (file >= 0) is_key[file] = 1;
  return file;
}

#define OPEN(name)                                                                    \
  int name(const char *path, int flags, ...) {                                        \
    if (strncmp(path, "/dev/hidraw", 11) == 0) return open_key(path);                 \
    va_list list;                                                                     \
    va_start(list, flags);                                                            \
    int mode = va_arg(list, int);                                                     \
    va_end(list);                                                                     \
    int (*real)(const char *, int, ...) = dlsym(RTLD_NEXT, #name);                    \
    return real(path, flags, mode);                                                   \
  }
OPEN(open)
OPEN(open64)

int close(int file) {
  if (file >= 0 && file < 1024) is_key[file] = 0;
  int (*real)(int) = dlsym(RTLD_NEXT, "close");
  return real(file);
}

#define FSTAT(name, type)                                                             \
  int name(int file, struct type *info) {                                             \
    int (*real)(int, struct type *) = dlsym(RTLD_NEXT, #name);                        \
    int result = real(file, info);                                                    \
    if (file >= 0 && file < 1024 && is_key[file]) info->st_mode = S_IFCHR | 0600;     \
    return result;                                                                    \
  }
FSTAT(fstat, stat)
FSTAT(fstat64, stat64)

int ioctl(int file, unsigned long request, ...) {
  va_list list;
  va_start(list, request);
  void *value = va_arg(list, void *);
  va_end(list);
  if (file >= 0 && file < 1024 && is_key[file]) {
    if ((unsigned)request == (unsigned)HIDIOCGRDESCSIZE) {
      *(int *)value = sizeof report;
      return 0;
    }
    if ((unsigned)request == (unsigned)HIDIOCGRDESC) {
      memcpy(((struct hidraw_report_descriptor *)value)->value, report, sizeof report);
      return 0;
    }
  }
  int (*real)(int, unsigned long, ...) = dlsym(RTLD_NEXT, "ioctl");
  return real(file, request, value);
}

/* The few functions of libudev that libfido2 uses. */
struct entry { char name[64]; struct entry *next; };
static struct entry *entries;
static int is_usb;
void *udev_new(void) { return &entries; }
void *udev_unref(void *udev) { return NULL; }
void *udev_enumerate_new(void *udev) { return &entries; }
void *udev_enumerate_unref(void *all) { return NULL; }
int udev_enumerate_add_match_subsystem(void *all, const char *name) {
  is_usb = strcmp(name, "hidraw") == 0;
  return 0;
}
int udev_enumerate_scan_devices(void *all) {
  DIR *folder = is_usb ? opendir(FOLDER) : NULL;
  struct dirent *item;
  entries = NULL;
  while (folder != NULL && (item = readdir(folder)) != NULL) {
    if (strncmp(item->d_name, "hidraw", 6) != 0) continue;
    struct entry *new = calloc(1, sizeof *new);
    snprintf(new->name, sizeof new->name, "/dev/%.50s", item->d_name);
    new->next = entries;
    entries = new;
  }
  return 0;
}
void *udev_enumerate_get_list_entry(void *all) { return entries; }
void *udev_list_entry_get_next(struct entry *entry) { return entry->next; }
const char *udev_list_entry_get_name(struct entry *entry) { return entry->name; }
void *udev_device_new_from_syspath(void *udev, const char *path) { return strdup(path); }
void *udev_device_unref(void *device) { return NULL; }
const char *udev_device_get_devnode(void *device) { return device; }
void *udev_device_get_parent_with_subsystem_devtype(void *device, const char *a, const char *b) { return device; }
const char *udev_device_get_sysattr_value(void *device, const char *name) {
  if (strcmp(name, "uevent") == 0) return "HID_ID=0003:00001050:00000407\n";
  /* A key can call itself anything. */
  return strcmp(name, "product") == 0 ? "Key\033[2J\nx /dev/hidraw9: vendor=" : "Pretend";
}
