#import <AppKit/AppKit.h>

typedef void (*Receive)(const unsigned char *, size_t, void *);

static void sendText(NSString *s, Receive receive, void *out) {
    if (!s || s.length > 262144 || ![s canBeConvertedToEncoding:NSUTF8StringEncoding] ||
        [s lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > 262144) return;
    NSData *data = [s dataUsingEncoding:NSUTF8StringEncoding];
    if (data.length) receive(data.bytes, data.length, out);
}

bool read_clipboard(Receive receive, void *out, bool fixture) {
    @autoreleasepool {
        NSPasteboard *board = fixture ? [NSPasteboard pasteboardWithUniqueName] : NSPasteboard.generalPasteboard;
        if (fixture) [board setString:@"echo hello" forType:NSPasteboardTypeString];
        NSData *data = [board dataForType:NSPasteboardTypeString];
        bool valid = data.length && data.length <= 262144;
        if (valid) receive(data.bytes, data.length, out);
        if (fixture) [board releaseGlobally];
        return valid;
    }
}

#import "icon.h"
#import "monitor.h"
static YopoNotifications *monitorNotifications;

static void prepareYopo(void) {
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
    // Finder uses the bundled ICNS. A standalone executable has no resource directory.
    if (![NSBundle.mainBundle.bundlePath.pathExtension isEqualToString:@"app"]) {
        NSApp.applicationIconImage = [NSImage imageWithSize:NSMakeSize(512,512)
            flipped:NO drawingHandler:^BOOL(NSRect bounds) {
                drawYopoIcon(bounds.size.width);
                return YES;
            }];
    }
}

static BOOL slackAction(NSString *text);
#ifdef YOPO_FICUS_OBSERVATION
#import "observation.h"
#endif
#include "workspace.h"

static NSScrollView *readOnlyText(NSString *content) {
    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(0,0,500,240)];
    scroll.hasVerticalScroller = YES;
    scroll.borderType = NSBezelBorder;
    NSTextView *text = [[NSTextView alloc] initWithFrame:NSMakeRect(0,0,scroll.contentSize.width,scroll.contentSize.height)];
    text.autoresizingMask = NSViewWidthSizable;
    text.verticallyResizable = YES;
    text.textContainer.widthTracksTextView = YES;
    text.textContainerInset = NSMakeSize(8,8);
    text.richText = NO;
    text.editable = NO;
    text.selectable = NO;
    text.font = [NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightRegular];
    text.string = content;
    scroll.documentView = text;
    return scroll;
}

#import <Security/SecTask.h>
#import <curl/curl.h>

// Exported by libsystem_sandbox without a public header. Returns 1 when the
// kernel is enforcing a sandbox profile on the process.
int sandbox_check(pid_t pid, const char *operation, int type, ...);

static bool entitled(const char *name) {
    SecTaskRef task = SecTaskCreateFromSelf(NULL);
    if (!task) return false;
    CFStringRef key = CFStringCreateWithCString(NULL, name, kCFStringEncodingUTF8);
    CFTypeRef value = SecTaskCopyValueForEntitlement(task, key, NULL);
    bool enabled = value == kCFBooleanTrue;
    if (value) CFRelease(value);
    CFRelease(key);
    CFRelease(task);
    return enabled;
}

// A claimed entitlement is not proof. Require the kernel's answer as well.
bool sandbox_enforced(void) {
    return entitled("com.apple.security.app-sandbox") && sandbox_check(getpid(), NULL, 0) == 1;
}

// Network features also need the entitlement that permits outbound connections.
bool sandbox_active(void) {
    return sandbox_enforced() && entitled("com.apple.security.network.client");
}

static bool confirm_download(const char *url, bool page) {
    @autoreleasepool {
        if (!NSApp) {
            prepareYopo();
            [NSApp finishLaunching];
            if (@available(macOS 14.0, *)) [NSApp activate];
            else [NSApp activateIgnoringOtherApps:YES];
        }
        NSAlert *prompt = [NSAlert new];
        prompt.messageText = @"Download a copy for static analysis?";
        prompt.informativeText = @"The server may log your IP address and any identifiers in the URL. Yopo will make one HTTPS request in the sandbox. It won't follow redirects, save the file or run its contents.";
        if (page) {
            prompt.messageText = @"Discover install commands?";
            prompt.informativeText = @"Experimental · Untrusted results. This page may contain misleading commands. Yopo will fetch one static HTML page without running code or following links. The server may log your IP and URL. Any installer download needs separate confirmation.";
        }
        prompt.accessoryView = readOnlyText([NSString stringWithUTF8String:url]);
        [prompt addButtonWithTitle:@"Cancel"];
        [prompt addButtonWithTitle:@"Confirm download"];
        return [prompt runModal] == NSAlertSecondButtonReturn;
    }
}

bool confirm_inspection(const char *url) { return confirm_download(url,false); }
bool confirm_discovery(const char *url) { return confirm_download(url,true); }

typedef struct { unsigned char *bytes; size_t capacity, size; } Buffer;
static size_t collect(char *data, size_t size, size_t count, void *opaque) {
    Buffer *out = opaque;
    if (!size || count > (out->capacity - out->size) / size) return 0;
    memcpy(out->bytes + out->size, data, count * size);
    out->size += count * size;
    return count * size;
}

// The caller supplies an approved IPv4 address. Keep the original hostname for TLS.
size_t fetch_text(const char *url, const char *resolve, bool wget, unsigned char *out, size_t capacity) {
    if (!sandbox_active() || curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 0;
    CURL *handle = curl_easy_init();
    // libcurl sends no User-Agent by default, which lets a server tell this
    // request from the user's own and answer each differently. Name the tool
    // the command names. The wget version is fixed: none is installed to ask.
    char agent[64] = "Wget/1.25.0";
    if (!wget) snprintf(agent, sizeof agent, "curl/%s", curl_version_info(CURLVERSION_NOW)->version);
    struct curl_slist *pin = curl_slist_append(NULL, resolve);
    Buffer buffer = {out, capacity, 0};
    long status = 0;
    size_t result = 0;
    if (!handle || !pin) goto done;
#define SET(option, value) if (curl_easy_setopt(handle, option, value) != CURLE_OK) goto done
    SET(CURLOPT_PROTOCOLS_STR, "https");
    SET(CURLOPT_USERAGENT, agent);
    SET(CURLOPT_URL, url);
    SET(CURLOPT_RESOLVE, pin);
    SET(CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4);
    SET(CURLOPT_PROXY, "");
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    SET(CURLOPT_SSL_VERIFYPEER, 1L);
    SET(CURLOPT_SSL_VERIFYHOST, 2L);
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_CONNECTTIMEOUT, 5L);
    SET(CURLOPT_TIMEOUT, 12L);
    SET(CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)capacity);
    SET(CURLOPT_WRITEFUNCTION, collect);
    SET(CURLOPT_WRITEDATA, &buffer);
#undef SET
    if (curl_easy_perform(handle) == CURLE_OK &&
        curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &status) == CURLE_OK && status == 200)
        result = buffer.size;
done:
    if (handle) curl_easy_cleanup(handle);
    curl_slist_free_all(pin);
    curl_global_cleanup();
    return result;
}

#include "slack.h"
