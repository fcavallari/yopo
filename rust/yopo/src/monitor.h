// Session UI. All actions and callbacks below run on the AppKit thread.
#import "monitor_session.h"
#import "monitor_notifications.h"
#import "monitor_popup.h"

typedef NS_ENUM(NSInteger,YopoAlertStyle) { YopoPopups, YopoBanners, YopoMenuOnly };

extern int yopo_monitor_classify(const unsigned char *,size_t);

@interface ClipboardMonitor : NSObject
@property(nonatomic,readonly) YopoSession *session;
@property(nonatomic,readonly) NSStatusItem *item;
@property(nonatomic,readonly) NSMenu *menu;
@property(nonatomic,readonly) YopoWarningPanel *popup;
@property(nonatomic,copy) void (^updateHeader)(NSString *,BOOL);
@property(nonatomic,copy) void (^openEditor)(void);
@property(nonatomic,copy) void (^quitApp)(void);
@property(nonatomic,copy) BOOL (^hasDraft)(void);
@property(nonatomic,copy) NSUInteger (^revision)(void);
@property(nonatomic,copy) BOOL (^busy)(void);
@property(nonatomic,copy) void (^loadEditor)(NSString *,BOOL);
- (instancetype)initWithSession:(YopoSession *)session notifications:(YopoNotifications *)notifications;
- (void)showMenu:(NSView *)view;
- (void)shutdown;
@end

@implementation ClipboardMonitor {
    YopoNotifications *_notifications;
    NSString *_shown;
    NSTimeInterval _nextBanner;
    YopoAlertStyle _style;
    BOOL _requesting;
    NSUInteger _activation;
}
- (instancetype)initWithSession:(YopoSession *)session notifications:(YopoNotifications *)notifications {
    if (!(self=[super init])) return nil;
    _session=session;
    _notifications=notifications;
    _menu=[[NSMenu alloc] initWithTitle:@"Clipboard Monitor"];
    __weak ClipboardMonitor *weak=self;
    _session.indicatorVisible=^BOOL{ return weak.item.visible && weak.item.button!=nil; };
    _session.lostIndicator=^{
        ClipboardMonitor *owner=weak;
        if (owner) [owner indicatorMissing];
    };
    _session.changed=^{ [weak refresh]; };
    _notifications.isValid=^BOOL(NSString *identifier){ return [weak.session valid:identifier]; };
    _notifications.onReview=^(NSString *identifier){ [weak review:identifier]; };
    NSNotificationCenter *events=NSWorkspace.sharedWorkspace.notificationCenter;
    for (NSNotificationName name in @[NSWorkspaceWillSleepNotification,NSWorkspaceScreensDidSleepNotification,
                                       NSWorkspaceSessionDidResignActiveNotification])
        [events addObserver:self selector:@selector(pause:) name:name object:nil];
    return self;
}
- (void)observeValueForKeyPath:(NSString *)path ofObject:(id)object
                       change:(NSDictionary *)change context:(void *)context {
    if (object==_item && [path isEqual:@"visible"]) {
        if (!_item.visible) {
            [self shutdown];
            dispatch_async(dispatch_get_main_queue(), ^{ [self indicatorMissing]; });
        }
        return;
    }
    [super observeValueForKeyPath:path ofObject:object change:change context:context];
}
- (void)dealloc {
    [NSWorkspace.sharedWorkspace.notificationCenter removeObserver:self];
}
- (NSString *)status {
    if (_session.risk==YopoUnavailable) return @"Not analyzed";
    if (_session.risk) return [self high]?@"High risk":@"Suspicious";
    return @[@"Off",@"Access needed",@"Waiting for test copy",@"Monitoring",@"Paused"][_session.state];
}
- (BOOL)high {
    return _session.risk==YopoHighShell || _session.risk==YopoDownload || _session.risk==YopoHighScript;
}
- (void)add:(NSString *)title to:(NSMenu *)menu action:(SEL)action {
    NSMenuItem *item=[menu addItemWithTitle:title action:action keyEquivalent:@""];
    item.target=self;
    if (action==@selector(reviewItem:)) item.representedObject=_session.alertID;
}
- (void)populate:(NSMenu *)menu {
    [menu removeAllItems];
    menu.autoenablesItems=NO;
    if (_session.state==YopoOff) {
        [self add:@"Start monitoring…" to:menu action:@selector(confirmStart:)];
        return;
    }
    NSString *heading=_session.risk?@"Monitoring":[self status];
    [self add:[@"Yopo · " stringByAppendingString:heading] to:menu action:nil];
    menu.itemArray.lastObject.enabled=NO;
    if (_session.risk) [self add:[[self status] stringByAppendingString:@" · Review in Yopo…"] to:menu action:@selector(reviewItem:)];
    [self add:@"Open Yopo" to:menu action:@selector(open:)];
    [menu addItem:NSMenuItem.separatorItem];
    switch (_session.state) {
        case YopoMonitoring:
            [self add:@"Pause monitoring" to:menu action:@selector(pause:)];
            [menu addItem:NSMenuItem.separatorItem];
            [self add:@"Warning popups" to:menu action:@selector(popups:)];
            menu.itemArray.lastObject.state=_style==YopoPopups;
            [self add:@"macOS notifications (high risk only)…" to:menu action:@selector(enable:)];
            menu.itemArray.lastObject.state=_style==YopoBanners;
            menu.itemArray.lastObject.enabled=!_requesting;
            [self add:@"Menu bar alerts only" to:menu action:@selector(silence:)];
            menu.itemArray.lastObject.state=_style==YopoMenuOnly;
            [menu addItem:NSMenuItem.separatorItem];
            break;
        case YopoPaused: [self add:@"Resume monitoring" to:menu action:@selector(resume:)]; break;
        case YopoNeedsAccess:
            [self add:@"Clipboard access…" to:menu action:@selector(explain:)];
            [self add:@"Retry" to:menu action:@selector(resume:)];
            break;
        case YopoTesting: [self add:@"Cancel test" to:menu action:@selector(pause:)]; break;
        case YopoOff: break;
    }
    [self add:@"Stop monitoring" to:menu action:@selector(stop:)];
    [menu addItem:NSMenuItem.separatorItem];
    [self add:@"Quit Yopo" to:menu action:@selector(quit:)];
}
- (NSString *)reason {
    if (_session.risk==YopoUnavailable) return @"Yopo could not check the copied text.";
    return _session.risk==YopoDownload?@"A copied command may run downloaded code.":
        (yopoIsScript(_session.risk)?@"Copied AppleScript may be unsafe.":@"A copied shell command may be unsafe.");
}
- (void)clearPopup {
    [_popup orderOut:nil];
    _popup=nil;
}
- (void)refresh {
    if (_session.state==YopoOff && _item) {
        [_item removeObserver:self forKeyPath:@"visible"];
        [NSStatusBar.systemStatusBar removeStatusItem:_item];
        _item=nil;
        _activation++;
        _style=YopoPopups;
        _requesting=NO;
        _nextBanner=0;
    }
    if (_item) {
        NSStatusBarButton *button=_item.button;
        button.imagePosition=NSImageLeft;
        button.title=_session.risk?@" ⚠":(@[@"",@" 🔒",@" …",@"",@" Ⅱ"][_session.state]);
        NSString *title=[@"Yopo · " stringByAppendingString:[self status]];
        button.toolTip=title;
        button.accessibilityLabel=title;
        [self populate:_item.menu];
    }
    [self populate:_menu];
    if (_updateHeader) _updateHeader([self status],_session.risk!=0);
    if (_shown==_session.alertID) return;
    [_notifications clear];
    [self clearPopup];
    _shown=_session.alertID;
    if (!_shown) return;
    NSString *identifier=_shown;
    __weak ClipboardMonitor *weak=self;
    if (_style==YopoPopups) {
        _popup=[[YopoWarningPanel alloc] initWithStatus:[self status] high:[self high] reason:[self reason]];
        _popup.onReview=^{ [weak review:identifier]; };
        [_popup present];
        return;
    }
    if (_style!=YopoBanners || ![self high] || _session.now()<_nextBanner) return;
    NSUInteger activation=_activation;
    [_notifications post:identifier download:_session.risk==YopoDownload completion:^(BOOL ok){
        ClipboardMonitor *owner=weak;
        if (!owner || owner->_activation!=activation || ![owner.session.alertID isEqual:identifier]) return;
        if (ok) owner->_nextBanner=owner.session.now()+10;
        else [owner silence:nil];
    }];
}
- (void)showMenu:(NSView *)view {
    if (_session.state==YopoOff) { [self confirmStart:nil]; return; }
    NSMenu *popup=[NSMenu new];
    [self populate:popup];
    [popup popUpMenuPositioningItem:nil atLocation:NSMakePoint(0,NSHeight(view.bounds)) inView:view];
}
- (void)open:(id)sender { if (_openEditor) _openEditor(); }
- (void)quit:(id)sender { if (_quitApp) _quitApp(); }
- (void)pause:(id)sender { [_session pause]; }
- (void)shutdown { [_session stop]; [_notifications clear]; }
- (void)stop:(id)sender { [self shutdown]; [self open:nil]; }
- (void)resume:(id)sender {
    if (_session.state==YopoPaused || _session.state==YopoNeedsAccess) [_session start];
}
- (void)enable:(id)sender {
    if (_style==YopoBanners || _requesting || _session.state!=YopoMonitoring) return;
    _requesting=YES;
    NSUInteger activation=_activation;
    __weak ClipboardMonitor *weak=self;
    [_notifications request:^(BOOL granted){
        ClipboardMonitor *owner=weak;
        if (!owner || owner->_activation!=activation) return;
        owner->_requesting=NO;
        if (granted) [owner selectStyle:YopoBanners];
        else [owner refresh];
        if (!granted && owner.session.state==YopoMonitoring)
            [owner message:@"Alert style unchanged" detail:@"Notifications are unavailable. Check Yopo in System Settings → Notifications. The menu bar still shows warnings."];
    }];
}
- (void)popups:(id)sender { [self selectStyle:YopoPopups]; }
- (void)silence:(id)sender { [self selectStyle:YopoMenuOnly]; }
- (void)selectStyle:(YopoAlertStyle)style {
    _activation++;
    _requesting=NO;
    _style=style;
    [self clearPopup];
    [_notifications clear];
    [self refresh];
}
- (void)message:(NSString *)title detail:(NSString *)detail {
    NSAlert *alert=[NSAlert new];
    alert.messageText=title;
    alert.informativeText=detail;
    [alert runModal];
}
- (void)indicatorMissing {
    [self open:nil];
    [self message:@"Monitoring stopped" detail:@"Yopo needs a menu bar indicator to monitor the clipboard. You can still paste text manually."];
}
- (void)confirmStart:(id)sender {
    if (_session.state!=YopoOff) return;
    if (@available(macOS 15.4,*)) {
        NSAlert *alert=[NSAlert new];
        alert.messageText=@"Monitor new copies until you quit Yopo?";
        alert.informativeText=@"Copied text can include passwords and private messages. Yopo checks it locally and keeps no history. Alerts may arrive after you paste.\n\nClosing the window keeps monitoring active. Stop from the menu bar or quit Yopo. Warnings appear as popups without copied text. Change the alert style in the menu bar.";
        [alert addButtonWithTitle:@"Start monitoring"];
        [alert addButtonWithTitle:@"Cancel"];
        if ([alert runModal]!=NSAlertFirstButtonReturn) return;
        [self activateSession];
        if (_session.state==YopoNeedsAccess) [self explain:nil];
    } else {
        [self message:@"Clipboard Monitor requires macOS 15.4 or later" detail:@"You can still paste text into Yopo for a manual check."];
    }
}
- (void)activateSession {
    if (_session.state!=YopoOff) return;
    _item=[NSStatusBar.systemStatusBar statusItemWithLength:NSVariableStatusItemLength];
    _item.menu=[NSMenu new];
    [_item addObserver:self forKeyPath:@"visible" options:0 context:NULL];
    _item.button.image=[NSImage imageWithSize:NSMakeSize(20,20) flipped:NO drawingHandler:^BOOL(NSRect bounds){
        drawCodecatcher(bounds);
        return YES;
    }];
    [_session start];
}
- (void)explain:(id)sender {
    if (_session.state!=YopoNeedsAccess) return;
    NSAlert *alert=[NSAlert new];
    alert.messageText=@"Clipboard access needed";
    alert.informativeText=@"Monitoring requires Always Allow for Yopo in the clipboard privacy settings in System Settings. Choose Retry after changing access. Yopo still starts off each time.\n\nIf Yopo isn't listed, choose Test access and copy a harmless phrase within 30 seconds. Yopo will request access once and discard the test text. You can cancel the test from the menu bar.";
    [alert addButtonWithTitle:@"Done"];
    [alert addButtonWithTitle:@"Test access"];
    [alert addButtonWithTitle:@"Stop monitoring"];
    NSModalResponse response=[alert runModal];
    if (_session.state!=YopoNeedsAccess) return;
    if (response==NSAlertThirdButtonReturn) [self stop:nil];
    if (response==NSAlertSecondButtonReturn) {
        [_session testNextCopy];
        if (_session.state==YopoNeedsAccess)
            [self message:@"Access is unavailable" detail:@"Check the clipboard permission in System Settings or use manual paste."];
    }
}
- (void)reviewItem:(NSMenuItem *)sender { [self review:sender.representedObject]; }
- (void)expired {
    [self message:@"This copy is no longer available." detail:@"Paste the text you want to check into Yopo manually."];
}
- (void)review:(NSString *)identifier {
    // An open dialog or a running inspection belongs to the sample on screen.
    // Leave the alert in place so Review works once that has finished.
    if (NSApp.modalWindow || (_busy && _busy())) return;
    if ([_shown isEqual:identifier]) [self clearPopup];
    [self open:nil];
    if (![_session valid:identifier]) { [self expired]; return; }
    NSAlert *alert=[NSAlert new];
    alert.messageText=[self status];
    alert.informativeText=[[self reason] stringByAppendingString:@"\n\nLoad current copy reads the clipboard again and displays its text in the editor. It may contain secrets."];
    [alert addButtonWithTitle:@"Close"];
    [alert addButtonWithTitle:@"Load current copy"];
    if ([alert runModal]!=NSAlertSecondButtonReturn) return;
    if (_hasDraft && _hasDraft()) {
        NSAlert *replace=[NSAlert new];
        replace.messageText=@"Replace the current sample and report?";
        [replace addButtonWithTitle:@"Cancel"];
        [replace addButtonWithTitle:@"Replace"];
        if ([replace runModal]!=NSAlertSecondButtonReturn) return;
    }
    NSUInteger revision=_revision();
    [_session load:identifier completion:^(NSString *text,BOOL script){
        if (text && self->_revision()==revision) self->_loadEditor(text,script);
        else [self expired];
    }];
}
@end
