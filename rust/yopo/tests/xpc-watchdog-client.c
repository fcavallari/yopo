// Check recovery after the production watchdog kills a hung helper.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

bool yopo_parser_request(int32_t, const uint8_t *, size_t,
    void (*)(const uint8_t *, size_t, void *), void *);
static void receive(const uint8_t *data, size_t size, void *out) {
    assert(size == 2 && memcmp(data, "wd", 2) == 0);
    *(bool *)out = true;
}
static bool request(int op) {
    bool received = false;
    bool ok = yopo_parser_request(op, (const uint8_t *)"x", 1, receive, &received);
    assert(ok == received);
    return ok;
}
int main(void) {
    alarm(60);
    assert(request(1));
    assert(!request(2));
    // launchd may delay restarting a helper that just exceeded its limit.
    for (int attempts = 0; attempts < 15; attempts++) {
        sleep(1);
        if (request(1)) return 0;
    }
    return 1;
}
