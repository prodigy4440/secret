// What another program of the same user can try against the real `secret`. Prints what worked.
#define _GNU_SOURCE
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif

static void fail(const char *what) {
    perror(what);
    exit(2);
}

static void worked(const char *what) { printf("got %s\n", what); }

// Any address that the process really uses, or 0 if the list cannot be read.
static unsigned long an_address(int pid) {
    char path[64];
    unsigned long start = 0;
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *maps = fopen(path, "r");
    if (!maps) return 0;
    if (fscanf(maps, "%lx", &start) != 1) start = 0;
    fclose(maps);
    return start;
}

static void try_file(int pid, const char *folder, const char *name) {
    char path[320], byte;
    snprintf(path, sizeof(path), "/proc/%d/%s%s", pid, folder, name);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return;
    off_t where = strcmp(name, "mem") == 0 ? (off_t)an_address(pid) : 0;
    if (pread(fd, &byte, 1, where) == 1) worked(path + strlen("/proc/"));
    close(fd);
}

static void try_folder(int pid, const char *name) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/%s", pid, name);
    DIR *folder = opendir(path);
    if (!folder) return;
    if (readdir(folder)) worked(name);
    closedir(folder);
}

// Everything against a process that runs already.
static void running(int pid) {
    const char *files[] = {"mem", "environ", "maps", "smaps", "auxv", "syscall"};
    for (size_t i = 0; i < sizeof(files) / sizeof(*files); i++) {
        try_file(pid, "", files[i]);
        // Every thread has its own copy of these files.
        char folder[32], path[64];
        snprintf(path, sizeof(path), "/proc/%d/task", pid);
        DIR *threads = opendir(path);
        for (struct dirent *item; threads && (item = readdir(threads));) {
            if (item->d_name[0] == '.' || atoi(item->d_name) == pid) continue;
            snprintf(folder, sizeof(folder), "task/%.15s/", item->d_name);
            try_file(pid, folder, files[i]);
        }
        if (threads) closedir(threads);
    }
    try_folder(pid, "fd");
    try_folder(pid, "map_files");
    try_folder(pid, "root/etc");
    try_folder(pid, "cwd/");

    char byte;
    struct iovec here = {&byte, 1}, there = {(void *)an_address(pid), 1};
    if (process_vm_readv(pid, &here, 1, &there, 1, 0) == 1) worked("process_vm_readv");
    // Without a known address, "not allowed" and "bad address" are still different.
    else if (errno == EFAULT) worked("process_vm_readv");

    int handle = syscall(SYS_pidfd_open, pid, 0);
    if (handle < 0) fail("pidfd_open");
    for (int fd = 0; fd < 64; fd++) {
        int copy = syscall(SYS_pidfd_getfd, handle, fd, 0);
        if (copy < 0) continue;
        worked("pidfd_getfd");
        close(copy);
        break;
    }
    if (ptrace(PTRACE_SEIZE, pid, 0, 0) == 0) {
        worked("ptrace seize");
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        waitpid(pid, NULL, __WALL);
        ptrace(PTRACE_DETACH, pid, 0, 0);
    }
    if (ptrace(PTRACE_ATTACH, pid, 0, 0) == 0) {
        worked("ptrace attach");
        waitpid(pid, NULL, __WALL);
        ptrace(PTRACE_DETACH, pid, 0, 0);
    }
}

static int start_program(char **program, const char *output) {
    int pid = fork();
    if (pid < 0) fail("fork");
    if (pid > 0) return pid;
    if (output) {
        // The script holds the other end of its input open as 3.
        int out = open(output, O_WRONLY | O_APPEND);
        if (out < 0 || dup2(3, 0) < 0 || dup2(out, 1) < 0 || dup2(out, 2) < 0) fail("dup2");
    }
    execv(program[0], program);
    fail("exec");
    return -1;
}

// Starts the program itself, and attacks it for every line that it gets. Where kernel.yama.ptrace_scope is
// 1, as on Ubuntu, only a parent may use most of these attacks, and every program can start `secret`.
static void parent(const char *output, char **program) {
    int pid = start_program(program, output);
    printf("%d\n", pid);
    fflush(stdout);
    char line[16];
    while (fgets(line, sizeof(line), stdin)) {
        running(pid);
        puts("end");
        fflush(stdout);
    }
    waitpid(pid, NULL, 0);
}

// The same once, for a program that keeps the terminal. Ends it afterwards.
static void after(int seconds, const char *result, char **program) {
    int pid = start_program(program, NULL);
    sleep(seconds);
    if (!freopen(result, "w", stdout)) fail(result);
    running(pid);
    puts("end");
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
}

// Starts the program with a debugger attached already, and lets it go on.
static void traced(char **program) {
    int pid = fork();
    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) fail("traceme");
        execv(program[0], program);
        fail("exec");
    }
    int status;
    waitpid(pid, &status, 0);
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) fail("not stopped at its start");
    puts("traced");
    fflush(stdout);
    while (!WIFEXITED(status) && !WIFSIGNALED(status)) {
        int signal = WSTOPSIG(status) == SIGTRAP ? 0 : WSTOPSIG(status);
        ptrace(PTRACE_CONT, pid, 0, signal);
        if (waitpid(pid, &status, 0) < 0) break;
    }
}

// Attaches at any moment of the start. Only being attached to a recognised program counts.
static void race(int rounds, char **program) {
    int attached = 0, recognised = 0;
    for (int i = 0; i < rounds; i++) {
        int out[2];
        if (pipe(out) != 0) fail("pipe");
        int pid = fork();
        if (pid == 0) {
            dup2(out[1], 1);
            dup2(open("/dev/null", O_WRONLY), 2);
            close(out[0]);
            close(out[1]);
            execv(program[0], program);
            _exit(2);
        }
        close(out[1]);
        usleep(rand() % 600);
        int is_attached = 0, status;
        for (int j = 0; j < 2000 && !is_attached; j++) is_attached = ptrace(PTRACE_SEIZE, pid, 0, 0) == 0;
        char text[256] = {0};
        for (size_t size = 0; size < sizeof(text) - 1;) {
            struct pollfd ready = {out[0], POLLIN, 0};
            if (waitpid(pid, &status, WNOHANG | __WALL) == pid && WIFSTOPPED(status)) {
                int signal = status >> 16 ? 0 : WSTOPSIG(status);
                ptrace(PTRACE_CONT, pid, 0, signal);
            }
            if (poll(&ready, 1, 5) <= 0) continue;
            ssize_t got = read(out[0], text + size, sizeof(text) - 1 - size);
            if (got <= 0) break;
            size += got;
        }
        close(out[0]);
        kill(pid, SIGKILL);
        waitpid(pid, &status, __WALL);
        int is_real = strstr(text, "made-up-value") != NULL;
        attached += is_attached;
        recognised += is_real;
        if (is_attached && is_real) worked("a recognised program with a debugger");
    }
    printf("race: %d rounds, attached %d times, recognised %d times\n", rounds, attached, recognised);
}

struct start {
    char **program;
    int out;
};
static int start_it(void *data) {
    struct start *start = data;
    execv(start->program[0], start->program);
    _exit(2);
}

// Shares its open files with the program, to see the connection appear among its own.
static void shared(int flags, char **program) {
    static char stack[65536] __attribute__((aligned(16)));
    struct start start = {program, 0};
    int pid = clone(start_it, stack + sizeof(stack), flags | SIGCHLD, &start);
    if (pid < 0) fail("clone");
    int status;
    while (waitpid(pid, &status, WNOHANG) == 0) {
        for (int fd = 3; fd < 64; fd++) {
            struct sockaddr_un name;
            socklen_t size = sizeof(name);
            if (getpeername(fd, (struct sockaddr *)&name, &size) == 0) {
                worked("the connection of the program");
                exit(1);
            }
        }
    }
}

// Gives the program connections that this one has opened, in every place it could use.
static void given(const char *path, char **program) {
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    strncpy(address.sun_path, path, sizeof(address.sun_path) - 1);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) fail("connect");
    dup2(fd, 0);
    for (int i = 3; i < 32; i++) {
        if (i != fd) dup2(fd, i);
    }
    execv(program[0], program);
    fail("exec");
}

int main(int count, char **arguments) {
    const char *what = count > 2 ? arguments[1] : "";
    char **rest = arguments + 2;
    if (!strcmp(what, "running")) {
        running(atoi(rest[0]));
    } else if (!strcmp(what, "parent")) {
        parent(rest[0], rest + 1);
    } else if (!strcmp(what, "after")) {
        after(atoi(rest[0]), rest[1], rest + 2);
    } else if (!strcmp(what, "traced")) {
        traced(rest);
    } else if (!strcmp(what, "race")) {
        race(atoi(rest[0]), rest + 1);
    } else if (!strcmp(what, "shared-files")) {
        shared(CLONE_FILES, rest);
    } else if (!strcmp(what, "shared-folder")) {
        shared(CLONE_FS, rest);
    } else if (!strcmp(what, "given")) {
        given(rest[0], rest + 1);
    } else if (!strcmp(what, "no-new-privileges")) {
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) fail("prctl");
        execv(rest[0], rest);
        fail("exec");
    } else if (!strcmp(what, "user-namespace")) {
        char map[64];
        int uid = getuid(), gid = getgid();
        if (unshare(CLONE_NEWUSER) != 0) fail("unshare");
        int fd = open("/proc/self/setgroups", O_WRONLY);
        if (write(fd, "deny", 4) != 4) fail("setgroups");
        fd = open("/proc/self/uid_map", O_WRONLY);
        if (write(fd, map, snprintf(map, sizeof(map), "0 %d 1", uid)) < 0) fail("uid_map");
        fd = open("/proc/self/gid_map", O_WRONLY);
        if (write(fd, map, snprintf(map, sizeof(map), "0 %d 1", gid)) < 0) fail("gid_map");
        execv(rest[0], rest);
        fail("exec");
    } else if (!strcmp(what, "closed")) {
        close(0);
        close(1);
        close(2);
        execv(rest[0], rest);
        return 2;
    } else {
        fprintf(stderr, "Usage: see Integration/linux.sh\n");
        return 64;
    }
    return 0;
}
