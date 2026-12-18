// Run the production helper machinery with a handler that can hang.
#include <stdint.h>
#include <stddef.h>
#include <unistd.h>
#include <sys/types.h>

typedef void (*emit_fn)(const uint8_t *, size_t, void *);
void yopo_parser_serve(void (*handler)(int32_t, const uint8_t *, size_t, emit_fn, void *));
static void handle(int32_t op, const uint8_t *bytes, size_t len, emit_fn emit, void *reply) {
    (void)bytes; (void)len;
    if (op == 2) sleep(8);
    pid_t pid = getpid();
    emit((const uint8_t *)&pid, sizeof pid, reply);
}
int main(void) { yopo_parser_serve(handle); }
