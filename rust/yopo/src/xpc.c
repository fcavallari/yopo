// Both ends of the parser boundary. The app sends untrusted text to a bundled
// XPC service that holds only the App Sandbox entitlement, so the C parsers
// never run in the process that has the network and the Slack webhook.
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <os/lock.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <xpc/xpc.h>

// Exported by libsystem_sandbox without a public header. Returns 1 when the
// kernel is enforcing a sandbox profile on the process.
int sandbox_check(pid_t pid, const char *operation, int type, ...);

#define SERVICE "local.yopo.rust.parser"
// Largest request: a fetched page. Samples are far smaller.
#define REQUEST_LIMIT (2u * 1024 * 1024)
// Replies are JSON for at most 64 KiB-scale reports. Refuse anything absurd.
#define REPLY_LIMIT (8u * 1024 * 1024)
#define REPLY_SECONDS 5
#define WORK_SECONDS 4
#define MEMORY_LIMIT (256ull * 1024 * 1024)

typedef void (*yopo_receive)(const uint8_t *bytes, size_t len, void *out);
typedef void (*yopo_handler)(int32_t op, const uint8_t *bytes, size_t len, yopo_receive emit, void *reply);

// ---- App side ----

// Each request owns its connection, so a timeout cannot cancel other work.
static xpc_connection_t connection(void) {
    xpc_connection_t peer = xpc_connection_create(SERVICE, NULL);
    xpc_connection_set_event_handler(peer, ^(xpc_object_t event) { (void)event; });
    xpc_connection_resume(peer);
    return peer;
}

// One request's state. The caller and the reply block each hold it, because
// the block can run after the caller has given up waiting.
struct pending {
    dispatch_semaphore_t done;
    os_unfair_lock lock;
    xpc_object_t answer;
    bool abandoned;
    atomic_int owners;
};

static void disown(struct pending *wait) {
    if (atomic_fetch_sub(&wait->owners, 1) != 1) return;
    if (wait->answer) xpc_release(wait->answer);
    dispatch_release(wait->done);
    free(wait);
}

// Send one operation and hand the reply bytes to `receive` on the calling
// thread. Returns false when the helper is missing, slow, or replies badly.
bool yopo_parser_request(int32_t op, const uint8_t *bytes, size_t len, yopo_receive receive, void *out) {
    if (len > REQUEST_LIMIT) return false;
    xpc_connection_t peer = connection();
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_int64(message, "op", op);
    xpc_dictionary_set_data(message, "d", bytes, len);
    struct pending *wait = calloc(1, sizeof *wait);
    if (!wait) {
        xpc_release(message);
        xpc_release(peer);
        return false;
    }
    wait->done = dispatch_semaphore_create(0);
    wait->lock = OS_UNFAIR_LOCK_INIT;
    atomic_init(&wait->owners, 2);
    xpc_connection_send_message_with_reply(peer, message,
        dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(xpc_object_t reply) {
            os_unfair_lock_lock(&wait->lock);
            if (!wait->abandoned && xpc_get_type(reply) == XPC_TYPE_DICTIONARY) wait->answer = xpc_retain(reply);
            os_unfair_lock_unlock(&wait->lock);
            dispatch_semaphore_signal(wait->done);
            disown(wait);
        });
    xpc_release(message);
    long expired = dispatch_semaphore_wait(wait->done, dispatch_time(DISPATCH_TIME_NOW, REPLY_SECONDS * NSEC_PER_SEC));
    // From here a late reply is dropped by the block, not stored.
    os_unfair_lock_lock(&wait->lock);
    wait->abandoned = true;
    xpc_object_t answer = wait->answer;
    wait->answer = NULL;
    if (expired && answer) { xpc_release(answer); answer = NULL; }
    os_unfair_lock_unlock(&wait->lock);
    disown(wait);
    bool success = false;
    if (answer) {
        size_t size = 0;
        const void *data = xpc_dictionary_get_data(answer, "d", &size);
        if (data && size && size <= REPLY_LIMIT) {
            receive(data, size, out);
            success = true;
        }
        xpc_release(answer);
    }
    xpc_connection_cancel(peer);
    xpc_release(peer);
    return success;
}

// ---- Helper side ----

static yopo_handler handler;

static void attach(const uint8_t *bytes, size_t len, void *reply) {
    xpc_dictionary_set_data((xpc_object_t)reply, "d", bytes, len);
}

// Independent deadlines prevent one request from disabling another watchdog.
void *yopo_watchdog_start(void) {
    atomic_bool *finished = malloc(sizeof *finished);
    if (!finished) _exit(5);
    atomic_init(finished, false);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, WORK_SECONDS * NSEC_PER_SEC),
        dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            if (!atomic_load(finished)) _exit(3);
            free(finished);
        });
    return finished;
}

void yopo_watchdog_finish(void *watchdog) {
    atomic_store((atomic_bool *)watchdog, true);
}

static void accept_peer(xpc_connection_t incoming) {
    xpc_connection_set_event_handler(incoming, ^(xpc_object_t event) {
        if (xpc_get_type(event) != XPC_TYPE_DICTIONARY) return;
        size_t len = 0;
        const void *bytes = xpc_dictionary_get_data(event, "d", &len);
        xpc_object_t reply = xpc_dictionary_create_reply(event);
        if (!reply) return;
        if (!bytes || len > REQUEST_LIMIT) {
            xpc_release(reply);
            return;
        }
        // A request that outlives its budget takes the whole helper down. The
        // app then reports the sample as not analyzed.
        void *watchdog = yopo_watchdog_start();
        handler((int32_t)xpc_dictionary_get_int64(event, "op"), bytes, len, attach, reply);
        yopo_watchdog_finish(watchdog);
        xpc_connection_send_message(incoming, reply);
        xpc_release(reply);
    });
    xpc_connection_resume(incoming);
}

static void *watch_memory(void *limit) {
    for (;;) {
        task_vm_info_data_t info;
        mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
        if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) == KERN_SUCCESS &&
            info.phys_footprint > (uint64_t)(uintptr_t)limit) _exit(5);
        usleep(20000);
    }
    return NULL;
}

// Exit with status 5 once the process footprint passes `limit` bytes. The
// parsers have a time limit already. This bounds what they can allocate.
void yopo_memory_ceiling(uint64_t limit) {
    pthread_t thread;
    if (pthread_create(&thread, NULL, watch_memory, (void *)(uintptr_t)limit) != 0) _exit(5);
    pthread_detach(thread);
}

// Serve requests until the app goes away. Never returns.
void yopo_parser_serve(yopo_handler serve) {
    // The helper exists to confine the parsers. Without a sandbox it has no purpose.
    if (sandbox_check(getpid(), NULL, 0) != 1) _exit(4);
    handler = serve;
    yopo_memory_ceiling(MEMORY_LIMIT);
    xpc_main(accept_peer);
}
