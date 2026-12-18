// Exercise the actual XPC boundary, including a late reply and another request.
#include <assert.h>
#include <dispatch/dispatch.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>
#include <string.h>
#include <unistd.h>

bool yopo_parser_request(int32_t, const uint8_t *, size_t,
    void (*)(const uint8_t *, size_t, void *), void *);
static void receive(const uint8_t *data, size_t size, void *out) {
    assert(size == 2 && memcmp(data, "ok", 2) == 0);
    atomic_fetch_add((atomic_int *)out, 1);
}
static bool request(int op, atomic_int *count) {
    return yopo_parser_request(op, (const uint8_t *)"x", 1, receive, count);
}
int main(void) {
    alarm(25);
    atomic_int quick = 0, late = 0;
    assert(request(1, &quick));
    atomic_int *late_ptr = &late;
    dispatch_group_t group = dispatch_group_create();
    dispatch_group_async(group, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        assert(!request(2, late_ptr));
    });
    usleep(200000);
    assert(request(1, &quick));
    assert(dispatch_group_wait(group, dispatch_time(DISPATCH_TIME_NOW, 8 * NSEC_PER_SEC)) == 0);
    sleep(2);
    assert(atomic_load(&late) == 0);
    assert(request(1, &quick));
    assert(atomic_load(&quick) == 3);
    dispatch_release(group);
}
