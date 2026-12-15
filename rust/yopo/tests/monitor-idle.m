// Measures the poller only. No real clipboard, app activation or permission prompts.
#import "../src/monitor_session.h"
#import <sys/resource.h>
#include <assert.h>
static int unexpected(const unsigned char *bytes, size_t count) { abort(); }
static double seconds(struct timeval t) { return t.tv_sec+t.tv_usec/1e6; }
int main(void) {
    @autoreleasepool {
        NSPasteboard *board=[NSPasteboard pasteboardWithUniqueName];
        assert(board);
        YopoSession *monitor=[[YopoSession alloc] initWithSource:^NSPasteboard *{return board;} classifier:unexpected];
        monitor.indicatorVisible=^BOOL{return YES;};
        __block unsigned checks=0;
        monitor.access=^YopoAccess(NSPasteboard *b){ checks++; return YopoAllowed; };
        [monitor start];
        struct rusage before,after;
        getrusage(RUSAGE_SELF,&before);
        NSDate *end=[NSDate dateWithTimeIntervalSinceNow:600];
        [NSRunLoop.mainRunLoop runUntilDate:end];
        getrusage(RUSAGE_SELF,&after);
        assert(monitor.state==YopoMonitoring && checks>950 && !monitor.busy);
        [monitor stop];
        [board releaseGlobally];
        double cpu=seconds(after.ru_utime)+seconds(after.ru_stime)-seconds(before.ru_utime)-seconds(before.ru_stime);
        printf("600s idle poller, %u checks, %.4f%% CPU, peak RSS %ld -> %ld\n",checks,cpu/6,before.ru_maxrss,after.ru_maxrss);
        assert(cpu<6);
    }
}
