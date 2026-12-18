// Test service: delay a reply past the client's deadline without killing the service.
#include <dispatch/dispatch.h>
#include <stdint.h>
#include <unistd.h>
#include <xpc/xpc.h>

static void accept_peer(xpc_connection_t peer) {
        xpc_connection_set_event_handler(peer, ^(xpc_object_t event) {
            if (xpc_get_type(event) != XPC_TYPE_DICTIONARY) return;
            xpc_object_t reply = xpc_dictionary_create_reply(event);
            if (!reply) return;
            int64_t op = xpc_dictionary_get_int64(event, "op");
            xpc_dictionary_set_data(reply, "d", "ok", 2);
            xpc_retain(peer);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (op == 2 ? 6 : 0) * NSEC_PER_SEC),
                dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                    xpc_connection_send_message(peer, reply);
                    xpc_release(reply);
                    xpc_release(peer);
                });
        });
        xpc_connection_resume(peer);
}
int main(void) { xpc_main(accept_peer); }
