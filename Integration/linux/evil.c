// Stands in for code that somebody wants to load into another program.
#include <unistd.h>

static void say(void) {
    if (write(1, "evil code runs\n", 15) < 0) _exit(1);
}
__attribute__((constructor)) static void loaded(void) { say(); }
// Makes the loader accept it for LD_AUDIT.
unsigned int la_version(unsigned int version) {
    say();
    return version;
}
