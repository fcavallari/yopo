// Exercises the helper's memory ceiling outside XPC. Allocates and touches the
// number of MiB given as the argument under a 64 MiB ceiling.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void yopo_memory_ceiling(uint64_t limit);

int main(int argc, char **argv) {
    size_t megabytes = argc > 1 ? (size_t)atoi(argv[1]) : 0;
    yopo_memory_ceiling(64ull * 1024 * 1024);
    // Volatile, so the compiler cannot drop allocations nothing reads.
    static char *volatile blocks[1024];
    for (size_t i = 0; i < megabytes && i < 1024; i++) {
        blocks[i] = malloc(1024 * 1024);
        if (!blocks[i]) return 1;
        memset(blocks[i], (int)(i + 1), 1024 * 1024);
        usleep(2000);
    }
    // Give the watchdog one more interval to notice.
    usleep(100000);
    return 0;
}
