#include <assert.h>
#include <sys/wait.h>
#include <unistd.h>
void *yopo_watchdog_start(void);
void yopo_watchdog_finish(void *);
static int scenario(int hangs) {
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        void *first = yopo_watchdog_start();
        void *second = yopo_watchdog_start();
        yopo_watchdog_finish(second);
        if (!hangs) yopo_watchdog_finish(first);
        sleep(5);
        _exit(0);
    }
    int status = 0;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
    return WEXITSTATUS(status);
}
int main(void) {
    assert(scenario(1) == 3);
    assert(scenario(0) == 0);
}
