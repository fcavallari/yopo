#import <AppKit/AppKit.h>
#import <Carbon/Carbon.h>

// Standalone Services client. Send the event only to this test process.
// No Accessibility access, general pasteboard or Services menu priming.
static NSString *const testURL=@"https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh";
@interface Selection : NSTextView
@property BOOL sent;
@end
@implementation Selection
- (BOOL)writeSelectionToPasteboard:(NSPasteboard *)board types:(NSArray *)types {
    BOOL wrote=[super writeSelectionToPasteboard:board types:types];
    self.sent=wrote && [[board stringForType:NSPasteboardTypeString] isEqual:testURL];
    printf("Selection provider sent only the test selection: %d\n",self.sent);
    return wrote;
}
@end
int main(void) {
 @autoreleasepool {
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
    [NSApp activate];
    NSString *host=NSBundle.mainBundle.bundleIdentifier;
    NSMenu *bar=[NSMenu new], *app=[NSMenu new], *services=[[NSMenu alloc] initWithTitle:@"Services"];
    [bar addItemWithTitle:host action:nil keyEquivalent:@""].submenu=app;
    [app addItemWithTitle:@"Services" action:nil keyEquivalent:@""].submenu=services;
    NSApp.mainMenu=bar;
    NSApp.servicesMenu=services;
    [NSApp registerServicesMenuSendTypes:@[NSPasteboardTypeString] returnTypes:@[]];
    NSWindow *window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,440,100) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    window.title=@"Yopo Services integration test";
    Selection *sample=[[Selection alloc] initWithFrame:window.contentView.bounds];
    sample.richText=[host hasSuffix:@"rich"];
    NSString *original=[NSString stringWithFormat:@"before %@ after",testURL];
    sample.string=original;
    window.contentView=sample;
    [window makeKeyAndOrderFront:nil];
    [window makeFirstResponder:sample];
    sample.selectedRange=[sample.string rangeOfString:testURL];
    dispatch_async(dispatch_get_main_queue(), ^{ [window makeKeyAndOrderFront:nil];[NSApp activate]; });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,2*NSEC_PER_SEC),dispatch_get_main_queue(),^{
        [window makeKeyWindow];
        [window makeFirstResponder:sample];
        if (!NSApp.active || !window.keyWindow || window.firstResponder!=sample) exit(3);
        CGEventRef e=CGEventCreateKeyboardEvent(NULL,kVK_ANSI_Y,true);
        if (!e) exit(4);
        CGEventSetFlags(e,kCGEventFlagMaskCommand|kCGEventFlagMaskAlternate);
        NSEvent *shortcut=[NSEvent eventWithCGEvent:e];
        CFRelease(e);
        if (![shortcut.charactersIgnoringModifiers.lowercaseString isEqual:@"y"]) exit(5);
        [NSApp postEvent:shortcut atStart:NO];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,2*NSEC_PER_SEC),dispatch_get_main_queue(),^{
            NSString *recipient=NSWorkspace.sharedWorkspace.frontmostApplication.bundleURL.path;
            BOOL unchanged=[sample.string isEqual:original];
            BOOL passed=sample.sent && unchanged && [recipient isEqual:@"/Applications/Yopo.app"];
            printf("%s text shortcut %s\n", sample.richText?"Rich":"Plain", passed?"passed":"failed");
            fflush(stdout);
            exit(passed?0:1);
        });
    });
    [NSApp run];
    return 1;
 }
}
