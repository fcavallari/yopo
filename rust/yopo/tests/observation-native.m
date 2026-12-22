// Build with the existing App Sandbox entitlements. Pass the local session descriptor on standard input.
#import <AppKit/AppKit.h>
#import "../src/observation.h"
#include <assert.h>
#include <unistd.h>
int sandbox_check(pid_t, const char *, int, ...);

@interface FicusObservationPanel (NativeTestRendering)
- (void)render:(NSDictionary *)state;
@end

@interface TestObservationPanel : FicusObservationPanel
@property(copy) NSDictionary *sessionState;
@end

@implementation TestObservationPanel
- (void)render:(NSDictionary *)state {
    [super render:state];
    self.sessionState=state;
}
@end

static void awaitState(BOOL (^check)(void), FicusObservationPanel *panel, const char *description) {
    NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:125];
    while (!check() && deadline.timeIntervalSinceNow>0) {
        [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
    }
    if (!check()) {
        fprintf(stderr,"%s: %s\n",description,panel.status.stringValue.UTF8String);
        exit(1);
    }
}

int main(void) {
    @autoreleasepool {
        alarm(240);
        assert(sandbox_check(getpid(),NULL,0)==1);
        [NSApplication sharedApplication];
        [NSApp finishLaunching];
        NSMutableData *descriptor=[NSMutableData data];
        char bytes[1024];
        ssize_t size;
        while ((size=read(STDIN_FILENO,bytes,sizeof(bytes)))>0 && descriptor.length<=4096) {
            [descriptor appendBytes:bytes length:(NSUInteger)size];
        }
        TestObservationPanel *panel=[TestObservationPanel new];
        assert(![panel connectDescriptor:[@"{\"version\":2}" dataUsingEncoding:NSUTF8StringEncoding]]);
        assert(!panel.runButton.enabled && !panel.pauseButton.enabled);
        [panel show];
        assert([panel connectDescriptor:descriptor]);
        awaitState(^BOOL { return panel.runButton.enabled; },panel,"Collection never became ready");
        assert([panel.status.stringValue containsString:@"Collection active"] && !panel.pauseButton.enabled);
        [panel.runButton performClick:nil];
        assert(!panel.runButton.enabled);
        awaitState(^BOOL { return panel.pauseButton.enabled; },panel,"No attributed alert");
        assert([panel.evidence.stringValue containsString:@"/usr/bin/touch"]);
        assert([panel.evidence.stringValue containsString:@"Observed root"]);
        [panel.pauseButton performClick:nil];
        assert(!panel.pauseButton.enabled);
        awaitState(^BOOL {
            NSString *phase=ficusString(panel.sessionState[@"phase"]);
            return [phase isEqualToString:@"paused"] || [phase isEqualToString:@"failed"];
        },panel,"No terminal pause result");
        NSDictionary *state=panel.sessionState;
        NSString *capture=ficusString(state[@"capture"]);
        NSArray<NSString *> *preservedIntegrity=@[@"no-gaps-observed",@"gaps-observed",@"tail-unconfirmed"];
        // Capture preservation is independent of whether the last interval was fully observed.
        if (![state[@"phase"] isEqual:@"paused"] || ![state[@"vm"] isEqual:@"suspended"]
            || ![state[@"collection"] isEqual:@"preserved"] || ![preservedIntegrity containsObject:ficusString(state[@"integrity"])]
            || !capture.isAbsolutePath) {
            fprintf(stderr,"Expected a paused session with a preserved capture: %s (%s)\n",
                    panel.status.stringValue.UTF8String,ficusString(state[@"detail"]).UTF8String);
            return 1;
        }
        NSString *notice=ficusString(state[@"detail"]);
        BOOL captureShown=NO;
        BOOL noticeShown=NO;
        for (NSView *view in panel.panel.contentView.subviews) {
            if ([view isKindOfClass:NSTextField.class]) {
                NSString *text=((NSTextField *)view).stringValue;
                if ([text isEqualToString:capture]) captureShown=YES;
                if (notice.length && [text isEqualToString:notice]) noticeShown=YES;
            }
        }
        assert(captureShown);
        if ([state[@"tailUnconfirmed"] isEqual:@YES]) assert(noticeShown);
        assert(!panel.pauseButton.enabled && !panel.runButton.enabled);
        puts("Native controls: collection ready, attributed alert, VM suspension and capture preservation passed.");
        [panel disconnect];
        [panel.panel close];
    }
    return 0;
}
