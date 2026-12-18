// Check recovery after the production watchdog kills a hung helper.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>

bool yopo_parser_request(int32_t, const uint8_t *, size_t,
    void (*)(const uint8_t *, size_t, void *), void *);
static void receive(const uint8_t *data, size_t size, void *out) {
    assert(size == sizeof(pid_t));
    memcpy(out, data, sizeof(pid_t));
}
static pid_t request(int op) {
    pid_t pid = 0;
    bool ok = yopo_parser_request(op, (const uint8_t *)"x", 1, receive, &pid);
    assert(ok == (pid > 0));
    return pid;
}
int main(void) {
    alarm(60);
    pid_t original = request(1);
    assert(original > 0);
    assert(!request(2));
    // launchd may delay restarting a helper that just exceeded its limit.
    for (int attempts = 0; attempts < 15; attempts++) {
        sleep(1);
        pid_t restarted = request(1);
        if (restarted > 0 && restarted != original) return 0;
    }
    return 1;
}
