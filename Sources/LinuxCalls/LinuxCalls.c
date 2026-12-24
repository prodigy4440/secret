#define _GNU_SOURCE
#include "LinuxCalls.h"
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SO_PEERGROUPS
#define SO_PEERGROUPS 59
#endif
#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

int secret_socket(void) { return socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0); }

int secret_socket_pair(int pair[2]) { return socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair); }

int secret_accept(int socket) { return accept4(socket, NULL, NULL, SOCK_CLOEXEC); }

int secret_close_on_exec(int file) { return fcntl(file, F_SETFD, FD_CLOEXEC); }

int secret_peer(int socket, pid_t *pid, uid_t *uid, gid_t *gid) {
    struct ucred peer;
    socklen_t size = sizeof(peer);
    if (getsockopt(socket, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 || size != sizeof(peer)) return -1;
    *pid = peer.pid;
    *uid = peer.uid;
    *gid = peer.gid;
    return 0;
}

int secret_peer_has_group(int socket, gid_t group) {
    // The kernel allows this many groups at most.
    socklen_t size = 65536 * sizeof(gid_t);
    gid_t *groups = malloc(size);
    if (!groups) return -1;
    int found = -1;
    if (getsockopt(socket, SOL_SOCKET, SO_PEERGROUPS, groups, &size) == 0) {
        found = 0;
        for (size_t i = 0; i < size / sizeof(gid_t); i++) {
            if (groups[i] == group) found = 1;
        }
    }
    free(groups);
    return found;
}

int secret_peer_pidfd(int socket) {
    int fd = -1;
    socklen_t size = sizeof(fd);
    return getsockopt(socket, SOL_SOCKET, SO_PEERPIDFD, &fd, &size) == 0 ? fd : -1;
}

int secret_forbid_dumps(void) { return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0); }

int secret_drop_group(void) {
    gid_t own = getgid(), real, effective, saved;
    // Of the C library, which does this for every thread. The kernel's own call is for one thread only.
    if (setresgid(own, own, own) != 0 || getresgid(&real, &effective, &saved) != 0) return -1;
    return real == own && effective == own && saved == own ? 0 : -1;
}

int secret_rename_new(const char *from, const char *to) {
    // Not every C library has a function for it. 1 means not to replace.
    return syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to, 1) == 0 ? 0 : -1;
}

int secret_is_closed(int socket) {
    struct pollfd state = {socket, POLLRDHUP, 0};
    return poll(&state, 1, 0) != 0;
}

int secret_memory_file(void) { return memfd_create("secret", 0); }

int secret_cannot_gain(void) { return prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0; }
