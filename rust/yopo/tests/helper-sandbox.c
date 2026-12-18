// The helper must reject startup before serving when sandbox enforcement fails.
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <unistd.h>
int sandbox_check(pid_t pid, const char *operation, int type, ...) {
    (void)pid; (void)operation; (void)type;
    return 0;
}
void yopo_parser_serve(void (*handler)(int32_t, const uint8_t *, size_t,
    void (*emit)(const uint8_t *, size_t, void *), void *));
static void unexpected(int32_t op, const uint8_t *bytes, size_t len,
    void (*emit)(const uint8_t *, size_t, void *), void *reply) {
    (void)op; (void)bytes; (void)len; (void)emit; (void)reply;
    _exit(99);
}
int main(void) { yopo_parser_serve(unexpected); }
