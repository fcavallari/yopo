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

static os_unfair_lock connection_lock = OS_UNFAIR_LOCK_INIT;
static xpc_connection_t shared;

static xpc_connection_t connection(void) {
    os_unfair_lock_lock(&connection_lock);
    if (!shared) {
        shared = xpc_connection_create(SERVICE, NULL);
        // Errors surface on each request's reply. Nothing to do here.
        xpc_connection_set_event_handler(shared, ^(xpc_object_t event) { (void)event; });
        xpc_connection_resume(shared);
    }
    xpc_connection_t current = shared;
    xpc_retain(current);
    os_unfair_lock_unlock(&connection_lock);
    return current;
}

// Drop a connection whose helper did not answer, so the next request starts clean.
static void abandon(xpc_connection_t failed) {
    os_unfair_lock_lock(&connection_lock);
    if (shared == failed) {
        xpc_connection_cancel(shared);
        xpc_release(shared);
        shared = NULL;
    }
    os_unfair_lock_unlock(&connection_lock);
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
    dispatch_semaphore_wait(wait->done, dispatch_time(DISPATCH_TIME_NOW, REPLY_SECONDS * NSEC_PER_SEC));
    // From here a late reply is dropped by the block, not stored.
    os_unfair_lock_lock(&wait->lock);
    wait->abandoned = true;
    xpc_object_t answer = wait->answer;
    wait->answer = NULL;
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
    if (!success) abandon(peer);
    xpc_release(peer);
    return success;
}

// ---- Helper side ----

static yopo_handler handler;
static atomic_uint_fast64_t generation;

static void attach(const uint8_t *bytes, size_t len, void *reply) {
    xpc_dictionary_set_data((xpc_object_t)reply, "d", bytes, len);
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
        uint_fast64_t started = atomic_fetch_add(&generation, 1) + 1;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, WORK_SECONDS * NSEC_PER_SEC),
            dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                if (atomic_load(&generation) == started) _exit(3);
            });
        handler((int32_t)xpc_dictionary_get_int64(event, "op"), bytes, len, attach, reply);
        atomic_fetch_add(&generation, 1);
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
