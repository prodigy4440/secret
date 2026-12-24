#include <crt_externs.h>
#include <readpassphrase.h>
#include <libproc.h>
#include <sys/stat.h>
#include <sys/proc_info.h>
#include <stdio.h>
#include <unistd.h>

// Check each process in the MCP parent chain before considering it as a client.
static inline int secret_process_chain_owned(pid_t pid, uid_t owner) {
    struct proc_bsdinfo info = {0};
    return pid > 1 &&
        proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) == sizeof(info) &&
        info.pbi_uid == owner;
}
