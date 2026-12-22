// AppKit workspace, included by macos.m and its native test harness.
#import <QuartzCore/QuartzCore.h>

static NSColor *rgb(unsigned c) {
    return [NSColor colorWithSRGBRed:((c>>16)&255)/255.0 green:((c>>8)&255)/255.0 blue:(c&255)/255.0 alpha:1];
}
enum { Ground=0x121513, Surface=0x0e110f, Border=0x282e29, Ink=0xf2f4ef,
       Muted=0xa0a8a0, Lime=0xb9f071, Red=0xef6b80, Amber=0xdcaa48 };
static NSFont *font(CGFloat size, NSFontWeight weight) {
    return [NSFont systemFontOfSize:size weight:weight];
}

@interface Canvas : NSView
@end
@implementation Canvas
- (BOOL)isFlipped { return YES; }
@end

@interface CodecatcherMark : NSView
@end
@implementation CodecatcherMark
- (void)drawRect:(NSRect)dirty {
    drawCodecatcher(self.bounds);
}
@end

@interface Action : NSButton
@property BOOL accent;
@property BOOL warning;
@property BOOL primary;
@end
@implementation Action
- (BOOL)acceptsFirstResponder { return YES; }
- (void)resetCursorRects { [self addCursorRect:self.bounds cursor:NSCursor.pointingHandCursor]; }
- (void)drawRect:(NSRect)dirty {
    BOOL active=self.highlighted;
    if (self.primary || active) {
        [rgb(self.primary?(active?Ink:Lime):Border) setFill];
        [[NSBezierPath bezierPathWithRoundedRect:self.bounds xRadius:18 yRadius:18] fill];
    }
    NSDictionary *style=@{NSFontAttributeName:font(13,self.primary?NSFontWeightSemibold:NSFontWeightMedium),
        NSForegroundColorAttributeName:rgb(self.primary?Surface:(active?Ink:(self.warning?Amber:(self.accent?Lime:Muted))))};
    NSSize size=[self.title sizeWithAttributes:style];
    [self.title drawAtPoint:NSMakePoint(round((NSWidth(self.bounds)-size.width)/2),
        round((NSHeight(self.bounds)-size.height)/2)) withAttributes:style];
}
@end

static Canvas *panel(NSView *parent) {
    Canvas *v=[Canvas new];
    v.wantsLayer=YES;
    v.layer.backgroundColor=rgb(Surface).CGColor;
    v.layer.borderWidth=1;
    v.layer.borderColor=rgb(Border).CGColor;
    v.layer.cornerRadius=8;
    [parent addSubview:v];
    return v;
}
static NSTextField *label(NSView *parent,NSString *text,CGFloat size,NSFontWeight weight,unsigned color) {
    NSTextField *f=[NSTextField labelWithString:text];
    f.font=font(size,weight);
    f.textColor=rgb(color);
    [parent addSubview:f];
    return f;
}
static NSView *line(NSView *parent) {
    NSView *v=[NSView new];
    v.wantsLayer=YES;
    v.layer.backgroundColor=rgb(Border).CGColor;
    [parent addSubview:v];
    return v;
}
// Ask AppKit for a browser's URL representation rather than its link title.
// Accepting a drop only fills the editor. Rust validates on explicit Analyze.
@interface SourceEditor : NSTextView
@property BOOL acceptsLinks;
@end
@implementation SourceEditor
- (NSMenu *)menuForEvent:(NSEvent *)event { (void)event; return nil; }
- (NSArray<NSPasteboardType> *)acceptableDragTypes {
    return [super.acceptableDragTypes arrayByAddingObject:NSPasteboardTypeURL];
}
- (NSArray<NSPasteboardType> *)readablePasteboardTypes {
    NSArray *types=super.readablePasteboardTypes;
    if (!self.acceptsLinks) return types;
    return [@[NSPasteboardTypeURL] arrayByAddingObjectsFromArray:types];
}
- (BOOL)readSelectionFromPasteboard:(NSPasteboard *)board type:(NSPasteboardType)type {
    if (![type isEqual:NSPasteboardTypeURL]) return [super readSelectionFromPasteboard:board type:type];
    if (!self.acceptsLinks || self.string.length || board.pasteboardItems.count!=1) return NO;
    NSString *url=[board stringForType:NSPasteboardTypeURL];
    if (![url hasPrefix:@"https://"] || url.length>512 ||
        [url rangeOfCharacterFromSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].location!=NSNotFound) return NO;
    [self insertText:url replacementRange:NSMakeRange(0,0)];
    return YES;
}
@end

static NSScrollView *scrollText(NSView *parent, NSTextView *text) {
    NSScrollView *scroll=[[NSScrollView alloc] initWithFrame:NSMakeRect(0,0,300,300)];
    scroll.hasVerticalScroller=YES;
    scroll.autohidesScrollers=YES;
    scroll.drawsBackground=NO;
    scroll.focusRingType=NSFocusRingTypeNone;
    text.drawsBackground=NO;
    text.focusRingType=NSFocusRingTypeNone;
    text.verticallyResizable=YES;
    text.horizontallyResizable=NO;
    text.autoresizingMask=NSViewWidthSizable;
    text.textContainer.containerSize=NSMakeSize(300,CGFLOAT_MAX);
    text.textContainer.widthTracksTextView=YES;
    text.textContainerInset=NSMakeSize(14,16);
    text.font=[NSFont monospacedSystemFontOfSize:13 weight:NSFontWeightRegular];
    text.textColor=rgb(Ink);
    text.insertionPointColor=rgb(Lime);
    scroll.documentView=text;
    [parent addSubview:scroll];
    return scroll;
}

@interface Workspace : NSObject <NSApplicationDelegate,NSWindowDelegate,NSTextViewDelegate,NSMenuDelegate> {
    NSPanel *aboutPanel;
#ifdef YOPO_FICUS_OBSERVATION
    FicusObservationPanel *ficusPanel;
#endif
    Canvas *root,*source,*result,*empty;
    NSTextField *title,*intro,*safety,*status,*count,*placeholder,*emptyTitle,*emptyHint;
    NSView *dot,*topLine,*sourceLine,*resultLine,*footLine,*resultFoot;
    CodecatcherMark *emblem;
    NSScrollView *input,*output;
    SourceEditor *editor;
    NSTextView *reader;
    ClipboardMonitor *monitor;
    Action *monitorButton,*aboutButton,*example,*clear,*analyze,*exportButton,*inspect,*share;
    Action *discover;
    BOOL fromDiscovery;
    NSMenuItem *selectionService;
    NSDictionary *analysis;
    NSMutableArray<NSDictionary *> *entries;
    NSSegmentedControl *tabs,*language;
    NSInteger activeInput;
    NSPopUpButton *picker;
    NSAttributedString *summary;
}
@property(strong) NSWindow *window;
@property int pendingAction;
@property int reportCode;
@property uint64_t revision;
@property BOOL inspecting;
- (void)runAbout;
- (void)saveReport:(BOOL)json;
- (void)setInspectionBusy:(BOOL)busy;
- (void)present:(NSString *)message details:(NSString *)extra inspect:(BOOL)canInspect code:(int)code;
@end

static void aboutLabel(NSView *page, NSString *text, CGFloat y, CGFloat size, NSFontWeight weight, unsigned color) {
    NSTextField *field=label(page,text,size,weight,color);
    field.alignment=NSTextAlignmentCenter;
    field.lineBreakMode=NSLineBreakByWordWrapping;
    field.maximumNumberOfLines=0;
    field.frame=NSMakeRect(30,y,376,ceil([field.cell cellSizeForBounds:NSMakeRect(0,0,376,CGFLOAT_MAX)].height));
}

@implementation Workspace
- (void)requestAction:(int)action {
    self.pendingAction=action;
    [NSApp stop:nil];
    // A timer or menu callback can stop the loop while it waits for an event.
    [NSApp postEvent:[NSEvent otherEventWithType:NSEventTypeApplicationDefined
        location:NSZeroPoint modifierFlags:0 timestamp:0 windowNumber:0 context:nil
        subtype:0 data1:0 data2:0] atStart:YES];
}
- (void)setInspectionBusy:(BOOL)busy {
    self.inspecting=busy;
    discover.enabled=inspect.enabled=share.enabled=!busy;
    if (!discover.hidden) discover.title=busy?@"Checking…":@"Discover commands…";
    inspect.title=busy?@"Inspecting…":@"Inspect source…";
}
- (Action *)button:(NSString *)text parent:(NSView *)parent action:(SEL)action {
    Action *b=[[Action alloc] initWithFrame:NSZeroRect];
    b.bordered=NO;
    b.title=text;
    b.target=self;
    b.action=action;
    [parent addSubview:b];
    return b;
}
- (instancetype)init {
    if (!(self=[super init])) return nil;
    NSRect visible=NSScreen.mainScreen.visibleFrame;
    NSRect rect=NSMakeRect(0,0,MIN(1056,visible.size.width-40),MIN(664,visible.size.height-60));
    _window=[[NSWindow alloc] initWithContentRect:rect styleMask:NSWindowStyleMaskTitled |
        NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable
        backing:NSBackingStoreBuffered defer:NO];
    _window.title=@"Yopo";
    _window.titleVisibility=NSWindowTitleHidden;
    _window.titlebarAppearsTransparent=YES;
    _window.backgroundColor=rgb(Ground);
    _window.appearance=[NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    _window.releasedWhenClosed=NO;
    _window.restorable=NO;
    _window.contentMinSize=NSMakeSize(780,480);
    root=[[Canvas alloc] initWithFrame:rect];
    _window.contentView=root;
    root.wantsLayer=YES;
    root.layer.backgroundColor=rgb(Ground).CGColor;
    CodecatcherMark *mark=[[CodecatcherMark alloc] initWithFrame:NSMakeRect(24,11,24,24)];
    [root addSubview:mark];
    label(root,@"yopo",18,NSFontWeightBold,Ink).frame=NSMakeRect(56,11,55,25);
    label(root,@"You Outfox Pesky Obfuscators",12,NSFontWeightRegular,Muted).frame=NSMakeRect(114,16,240,20);
    safety=label(root,@"Local · no commands run",13,NSFontWeightRegular,Muted);
    safety.alignment=NSTextAlignmentRight;
    dot=line(root);
    dot.layer.backgroundColor=rgb(Lime).CGColor;
    dot.layer.cornerRadius=3.5;
    topLine=line(root);
    title=label(root,@"Codecatcher",25,NSFontWeightBold,Ink);
    intro=label(root,@"Catch malicious code before it runs.",14,NSFontWeightRegular,Muted);
    aboutButton=[self button:@"About Yopo" parent:root action:@selector(showAbout:)];
    aboutButton.accent=YES;
    source=panel(root);
    result=panel(root);
    label(source,@"Input type",14,NSFontWeightSemibold,Ink).frame=NSMakeRect(18,16,110,22);
    language=[NSSegmentedControl segmentedControlWithLabels:@[@"URL or command",@"AppleScript"]
        trackingMode:NSSegmentSwitchTrackingSelectOne target:self action:@selector(changeLanguage:)];
    activeInput=-1;
    language.selectedSegment=0;
    language.accessibilityLabel=@"Input type";
    language.segmentStyle=NSSegmentStyleSeparated;
    language.segmentDistribution=NSSegmentDistributionFillEqually;
    if (@available(macOS 11.0, *)) language.controlSize=NSControlSizeLarge;
    language.selectedSegmentBezelColor=rgb(0x38632a);
    [language setToolTip:@"Drop an HTTPS link or check a shell command (⌘1)" forSegment:0];
    [language setToolTip:@"Reconstruct AppleScript source text (⌘2)" forSegment:1];
    [source addSubview:language];
    label(result,@"Result",14,NSFontWeightSemibold,Ink).frame=NSMakeRect(18,16,108,22);
    example=[self button:@"Load example" parent:source action:@selector(example:)];
    clear=[self button:@"Clear" parent:source action:@selector(clear:)];
    sourceLine=line(source);
    resultLine=line(result);
    footLine=line(source);
    resultFoot=line(result);
    status=label(result,@"",13,NSFontWeightRegular,Muted);
    status.alignment=NSTextAlignmentRight;
    share=[self button:@"Report to #secops…" parent:result action:@selector(reportToSecOps:)];
    share.accent=YES;
    share.toolTip=@"Review the report before sharing it in Slack";
    count=label(source,@"",13,NSFontWeightRegular,Muted);
    analyze=[self button:@"Analyze    ⌘↵" parent:source action:@selector(analyze:)];
    analyze.primary=YES;
    analyze.keyEquivalent=@"\r";
    analyze.keyEquivalentModifierMask=NSEventModifierFlagCommand;
    analyze.toolTip=@"Analyze (⌘ Enter)";
    analyze.accessibilityLabel=@"Analyze URL or command";
    tabs=[NSSegmentedControl segmentedControlWithLabels:@[@"Overview",@"Steps",@"Layers",@"Indicators"]
        trackingMode:NSSegmentSwitchTrackingSelectOne target:self action:@selector(selectTab:)];
    tabs.segmentDistribution=NSSegmentDistributionFillEqually;
    tabs.controlSize=NSControlSizeRegular;
    [result addSubview:tabs];
    picker=[[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
    picker.target=self;
    picker.action=@selector(selectEntry:);
    picker.accessibilityLabel=@"Evidence item";
    [result addSubview:picker];
    exportButton=[self button:@"Export…" parent:result action:@selector(exportReport:)];
    exportButton.toolTip=@"Save a redacted JSON or Markdown report";
    inspect=[self button:@"Inspect source…" parent:result action:@selector(inspect:)];
    discover=[self button:@"Discover commands…" parent:source action:@selector(discoverCommands:)];
    discover.warning=YES;
    discover.toolTip=@"Discover install commands in static HTML. Experimental results are untrusted.";
    placeholder=label(source,@"Drop or paste a URL or command…",13,NSFontWeightRegular,Muted);
    placeholder.font=[NSFont monospacedSystemFontOfSize:13 weight:NSFontWeightRegular];
    editor=[[SourceEditor alloc] initWithFrame:NSMakeRect(0,0,300,300)];
    editor.richText = NO;
    editor.importsGraphics = NO;
    editor.allowsUndo = NO;
    editor.automaticQuoteSubstitutionEnabled = NO;
    editor.automaticDashSubstitutionEnabled = NO;
    editor.automaticTextReplacementEnabled = NO;
    editor.automaticSpellingCorrectionEnabled = NO;
    editor.continuousSpellCheckingEnabled = NO;
    editor.grammarCheckingEnabled = NO;
    editor.automaticLinkDetectionEnabled = NO;
    editor.automaticDataDetectionEnabled = NO;
    editor.automaticTextCompletionEnabled = NO;
    if (@available(macOS 15.0, *)) editor.writingToolsBehavior = NSWritingToolsBehaviorNone;
    editor.delegate=self;
    [editor setAccessibilityLabel:@"URL or command to analyze"];
    input=scrollText(source,editor);
    empty=[Canvas new];
    [result addSubview:empty];
    emblem=[CodecatcherMark new];
    [empty addSubview:emblem];
    emptyTitle=label(empty,@"Nothing to unmask yet.",16,NSFontWeightSemibold,Ink);
    emptyHint=label(empty,@"Start with just the HTTPS link.",13,NSFontWeightRegular,Muted);
    emptyTitle.alignment=emptyHint.alignment=NSTextAlignmentCenter;
    reader=[[NSTextView alloc] initWithFrame:NSMakeRect(0,0,300,300)];
    reader.editable=NO;
    if (@available(macOS 15.0, *)) reader.writingToolsBehavior=NSWritingToolsBehaviorNone;
    reader.selectable=NO;
    [reader setAccessibilityLabel:@"Analysis report"];
    output=scrollText(result,reader);
    NSMenu *bar = [NSMenu new];
    NSMenuItem *app = [bar addItemWithTitle:@"Yopo" action:nil keyEquivalent:@""];
    app.submenu = [[NSMenu alloc] initWithTitle:@"Yopo"];
    NSMenuItem *about = [app.submenu addItemWithTitle:@"About Yopo" action:@selector(showAbout:) keyEquivalent:@""];
    about.target = self;
    [app.submenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *settings = [app.submenu addItemWithTitle:@"Slack Settings…" action:@selector(slackSettings:) keyEquivalent:@","];
    settings.target = self;
#ifdef YOPO_FICUS_OBSERVATION
    NSMenuItem *observation=[app.submenu addItemWithTitle:@"Ficus Observation…" action:@selector(showObservation:) keyEquivalent:@""];
    observation.target=self;
#endif
    selectionService=[app.submenu addItemWithTitle:@"Enable Select to Check" action:@selector(toggleSelection:) keyEquivalent:@""];
    selectionService.target=self;
    // The shortcut belongs to the service. Binding it here would toggle the preference.
    selectionService.state=[NSUserDefaults.standardUserDefaults boolForKey:@"YopoSelectToCheck"] ? NSControlStateValueOn : NSControlStateValueOff;
    selectionService.toolTip=@"Select text in a supported app and press ⌥⌘Y to check it locally.";
    [app.submenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *quit = [app.submenu addItemWithTitle:@"Quit Yopo" action:@selector(cancel:) keyEquivalent:@"q"];
    quit.target = self;
    NSMenuItem *edit = [bar addItemWithTitle:@"Edit" action:nil keyEquivalent:@""];
    edit.submenu = [[NSMenu alloc] initWithTitle:@"Edit"];
    if (@available(macOS 15.2, *)) edit.submenu.automaticallyInsertsWritingToolsItems=NO;
    edit.submenu.delegate=self;
    [edit.submenu addItemWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"];
    [edit.submenu addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
    [edit.submenu addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
    [edit.submenu addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
    NSMenuItem *mode=[bar addItemWithTitle:@"Input" action:nil keyEquivalent:@""];
    mode.submenu=[[NSMenu alloc] initWithTitle:@"Input"];
    for (NSInteger i=0;i<2;i++) {
        NSMenuItem *item=[mode.submenu addItemWithTitle:[language labelForSegment:i] action:@selector(chooseInput:) keyEquivalent:i?@"2":@"1"];
        item.tag=i;
        item.target=self;
    }
    if (monitorNotifications) {
        YopoSession *session=[[YopoSession alloc] initWithSource:^NSPasteboard *{
            return NSPasteboard.generalPasteboard;
        } classifier:yopo_monitor_classify];
        [self installMonitor:session notifications:monitorNotifications appMenu:app.submenu];
    }
    NSApp.mainMenu = bar;

    _window.delegate=self;
    [self changeLanguage:nil];
    [_window center];
    [_window makeFirstResponder:editor];
    return self;
}
// AppKit can add a Writing Tools submenu even for plain, non-writing text views.
- (void)menuNeedsUpdate:(NSMenu *)menu {
    for (NSMenuItem *item in menu.itemArray) {
        SEL action=item.action;
        if (action!=@selector(cut:) && action!=@selector(copy:) &&
            action!=@selector(paste:) && action!=@selector(selectAll:)) [menu removeItem:item];
    }
}
#ifdef YOPO_FICUS_OBSERVATION
- (void)showObservation:(id)sender {
    if (!ficusPanel) ficusPanel=[FicusObservationPanel new];
    [ficusPanel show];
}
#endif
- (void)endMonitoring {
    [monitor shutdown];
#ifdef YOPO_FICUS_OBSERVATION
    [ficusPanel disconnect];
    [ficusPanel.panel orderOut:nil];
#endif
}
- (void)showMonitor:(id)sender { [monitor showMenu:monitorButton]; }
- (void)openEditor {
    if (_window.miniaturized) [_window deminiaturize:nil];
    [_window makeKeyAndOrderFront:nil];
    if (@available(macOS 14.0,*)) [NSApp activate];
    else [NSApp activateIgnoringOtherApps:YES];
}
- (BOOL)applicationShouldHandleReopen:(NSApplication *)app hasVisibleWindows:(BOOL)visible {
    if (!visible) [self openEditor];
    return YES;
}
- (void)applicationWillTerminate:(NSNotification *)notification { [monitor shutdown]; }
- (void)installMonitor:(YopoSession *)session notifications:(YopoNotifications *)notifications appMenu:(NSMenu *)appMenu {
    monitor=[[ClipboardMonitor alloc] initWithSession:session notifications:notifications];
    monitorButton=[self button:@"Clipboard Monitor · Off" parent:root action:@selector(showMonitor:)];
    NSMenuItem *entry=[appMenu insertItemWithTitle:@"Clipboard Monitor" action:nil keyEquivalent:@"" atIndex:2];
    entry.submenu=monitor.menu;
    __weak Workspace *weak=self;
    monitor.updateHeader=^(NSString *state,BOOL alert){
        Workspace *owner=weak;
        if (!owner) return;
        Action *button=owner->monitorButton;
        button.title=alert?[state stringByAppendingString:@" · Review ▾"]:[NSString stringWithFormat:@"Clipboard · %@ ▾",state];
        if (owner->monitor.session.state==YopoOff) button.title=@"Clipboard Monitor · Off";
        button.accent=owner->monitor.session.state==YopoMonitoring;
        button.warning=alert || owner->monitor.session.state==YopoNeedsAccess;
        button.accessibilityLabel=[@"Clipboard Monitor · " stringByAppendingString:state];
        button.toolTip=alert?@"Review in Yopo":@"Clipboard Monitor controls";
        button.needsDisplay=YES;
        NSAccessibilityPostNotification(button,NSAccessibilityValueChangedNotification);
    };
    monitor.openEditor=^{ [weak openEditor]; };
    monitor.quitApp=^{ [weak cancel:nil]; };
    monitor.hasDraft=^BOOL{ return weak.sample.length>0; };
    monitor.revision=^NSUInteger{ return weak.revision; };
    monitor.busy=^BOOL{ return weak.inspecting || weak.pendingAction; };
    monitor.loadEditor=^(NSString *text, BOOL script){
        Workspace *owner=weak;
        if (!owner) return;
        owner->language.selectedSegment=script?1:0;
        [owner changeLanguage:nil];
        owner->editor.string=text;
        [owner changed];
        [owner openEditor];
        [owner.window makeFirstResponder:owner->editor];
    };
    [monitor refresh];
    [self layout];
}
- (void)closeAbout:(id)sender {
    if (aboutPanel && NSApp.modalWindow==aboutPanel) [NSApp stopModal];
}
- (void)showAbout:(id)sender {
    [self runAbout];
}
- (void)runAbout {
    if (!aboutPanel) {
        NSRect frame=NSMakeRect(0,0,436,440);
        aboutPanel=[[NSPanel alloc] initWithContentRect:frame
            styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable
            backing:NSBackingStoreBuffered defer:NO];
        aboutPanel.title=@"About Yopo";
        aboutPanel.backgroundColor=rgb(Ground);
        aboutPanel.appearance=_window.appearance;
        aboutPanel.releasedWhenClosed=NO;
        aboutPanel.restorable=NO;
        aboutPanel.delegate=self;
        Canvas *page=[[Canvas alloc] initWithFrame:frame];
        aboutPanel.contentView=page;
        page.wantsLayer=YES;
        page.layer.backgroundColor=rgb(Ground).CGColor;
        [page addSubview:[[CodecatcherMark alloc] initWithFrame:NSMakeRect(174,18,88,88)]];
        NSString *version=[NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
        aboutLabel(page,@"yopo",114,28,NSFontWeightBold,Ink);
        aboutLabel(page,@"You Outfox Pesky Obfuscators",151,13,NSFontWeightMedium,Muted);
        aboutLabel(page,@"See through the illusion. Catch the code.",188,17,NSFontWeightSemibold,Lime);
        aboutLabel(page,@"Yopo takes its name from a preparation used in visionary rituals in the Orinoco basin. A dreamcatcher woven from circuit traces inspired Codecatcher, a place to see what a command hides before you run it.",229,14,NSFontWeightRegular,Ink);
        aboutLabel(page,version?[NSString stringWithFormat:@"Version %@",version]:@"Yopo for macOS",337,12,NSFontWeightRegular,Muted);
        aboutLabel(page,@"© 2026 Fioravante Souza  ·  Apache License 2.0",358,12,NSFontWeightRegular,Muted);
        Action *done=[self button:@"Done" parent:page action:@selector(closeAbout:)];
        done.primary=YES;
        done.frame=NSMakeRect(164,390,108,34);
        done.keyEquivalent=@"\r";
    }
    [aboutPanel setFrameOrigin:NSMakePoint(round(NSMidX(_window.frame)-NSWidth(aboutPanel.frame)/2),
        round(NSMidY(_window.frame)-NSHeight(aboutPanel.frame)/2))];
    [_window addChildWindow:aboutPanel ordered:NSWindowAbove];
    [NSApp runModalForWindow:aboutPanel];
    [_window removeChildWindow:aboutPanel];
    [aboutPanel orderOut:nil];
    [_window makeKeyAndOrderFront:nil];
    [_window makeFirstResponder:editor];
}
- (void)layout {
    CGFloat w=NSWidth(root.bounds), h=NSHeight(root.bounds);
    CGFloat left=MAX(324,round((w-68)*.435)), right=w-68-left, height=h-162;
    safety.frame=NSMakeRect(w-254,15,230,20);
    dot.frame=NSMakeRect(w-40-ceil(safety.intrinsicContentSize.width),20,7,7);
    topLine.frame=NSMakeRect(0,46,w,1);
    title.frame=NSMakeRect(23,66,w-290,35);
    monitorButton.frame=NSMakeRect(w-371,77,250,32);
    aboutButton.frame=NSMakeRect(w-124,77,110,32);
    language.frame=NSMakeRect(14,47,left-28,36);
    intro.frame=NSMakeRect(24,102,w-48,23);
    source.frame=NSMakeRect(24,140,left,height);
    result.frame=NSMakeRect(44+left,140,right,height);
    example.frame=NSMakeRect(left-150,10,140,32);
    clear.frame=NSMakeRect(left-82,10,70,32);
    sourceLine.frame=NSMakeRect(1,94,left-2,1);
    resultLine.frame=NSMakeRect(1,51,right-2,1);
    footLine.frame=NSMakeRect(1,height-60,left-2,1);
    resultFoot.frame=NSMakeRect(1,height-60,right-2,1);
    discover.frame=NSMakeRect(5,height-47,left-143,34);
    count.frame=NSMakeRect(18,height-39,left-162,20);
    analyze.frame=NSMakeRect(left-134,height-47,120,34);
    placeholder.frame=NSMakeRect(20,112,left-36,22);
    input.frame=NSMakeRect(2,95,left-4,height-155);
    share.frame=NSMakeRect(right-173,10,164,32);
    status.frame=NSMakeRect(128,17,right-147,20);
    empty.frame=NSMakeRect(1,52,right-2,height-54);
    CGFloat d=MIN(176,height-158), y=round((height-54-d-72)/2);
    emblem.frame=NSMakeRect(round((right-2-d)/2),y,d,d);
    emptyTitle.frame=NSMakeRect(0,y+d+18,right-2,24);
    emptyHint.frame=NSMakeRect(0,y+d+46,right-2,22);
    tabs.frame=NSMakeRect(14,62,right-28,28);
    picker.frame=NSMakeRect(14,tabs.hidden?62:99,right-28,28);
    exportButton.frame=NSMakeRect(6,height-47,92,34);
    inspect.frame=NSMakeRect(right-177,height-47,168,34);
    CGFloat outputTop=tabs.hidden?(picker.hidden?52:94):picker.hidden?90:127;
    output.frame=NSMakeRect(2,outputTop,right-4,height-outputTop-(resultFoot.hidden?4:60));
    for (NSScrollView *scroll in @[input,output]) {
        NSTextView *text=scroll.documentView;
        text.minSize=NSMakeSize(0,scroll.contentSize.height);
        [text setFrameSize:NSMakeSize(scroll.contentSize.width,MAX(NSHeight(text.frame),scroll.contentSize.height))];
        [text sizeToFit];
    }
}
- (void)windowDidResize:(NSNotification *)note { [self layout]; }
- (void)changed {
    self.revision++;
    analyze.title=@"Analyze    ⌘↵";
    analyze.accessibilityLabel=language.selectedSegment==1?@"Analyze AppleScript":@"Analyze URL or command";
    analyze.toolTip=@"Analyze (⌘ Enter)";
    fromDiscovery=NO;
    discover.hidden=YES;
    count.hidden=NO;
    analysis=nil;
    entries=nil;
    [picker removeAllItems];
    [self highlightLine:0];
    summary=nil;
    reader.string=@"";
    NSUInteger n=editor.string.length;
    placeholder.hidden=n!=0;
    example.hidden=n!=0;
    clear.hidden=n==0;
    count.stringValue=[NSString stringWithFormat:@"%lu %@",(unsigned long)n,n==1?@"character":@"characters"];
    output.hidden=tabs.hidden=picker.hidden=exportButton.hidden=inspect.hidden=resultFoot.hidden=YES;
    empty.hidden=NO;
    status.textColor=rgb(Muted);
    share.hidden=YES;
    status.hidden=NO;
    status.stringValue=@"Awaiting analysis";
    safety.stringValue=@"Local · no commands run";
    source.layer.borderColor=rgb(Lime).CGColor;
    [self layout];
}
- (void)textDidChange:(NSNotification *)note { [self changed]; }
- (void)clear:(id)sender {
    editor.string=@"";
    [self changed];
    [_window makeFirstResponder:editor];
}
- (void)chooseInput:(NSMenuItem *)sender {
    language.selectedSegment=sender.tag;
    [self changeLanguage:sender];
}
- (void)changeLanguage:(id)sender {
    if (language.selectedSegment==activeInput) return;
    activeInput=language.selectedSegment;
    for (NSMenuItem *item in [NSApp.mainMenu itemWithTitle:@"Input"].submenu.itemArray)
        item.state=item.tag==language.selectedSegment?NSControlStateValueOn:NSControlStateValueOff;
    for (NSInteger i=0;i<2;i++)
        [language setImage:i==language.selectedSegment?[NSImage imageNamed:NSImageNameMenuOnStateTemplate]:nil forSegment:i];
    BOOL apple=language.selectedSegment==1;
    editor.acceptsLinks=!apple;
    placeholder.stringValue=apple?@"Paste AppleScript source here…":@"Drop or paste a URL or command…";
    emptyHint.stringValue=apple?@"Paste AppleScript or load the example.":@"Start with just the HTTPS link.";
    editor.accessibilityLabel=apple?@"AppleScript to analyze":@"URL or command to analyze";
    [self changed];
    [_window makeFirstResponder:editor];
}
- (void)example:(id)sender {
    if (editor.string.length) return;
    editor.string=language.selectedSegment==1?
        @"set verb to \"ec\" & character id 104 & \"o\"\nset wordsList to {\"Hello\", \"Yopo\"}\ndo shell script verb & \" \" & item 2 of wordsList":
        @"echo ZWNobyBoaQ== | base64 -D | sh";
    [self changed];
    [_window makeFirstResponder:editor];
}
- (NSString *)sample { return editor.string; }
- (void)analyze:(id)sender {
    NSArray *items=analysis[@"candidates"];
    if (items.count) {
        NSInteger index=picker.indexOfSelectedItem;
        if (index<0 || (NSUInteger)index>=items.count) return;
        editor.string=items[index][@"command"];
        [self changed];
        fromDiscovery=YES;
    }
    [self requestAction:language.selectedSegment==1?7:1];
}
- (void)cancel:(id)sender { [self requestAction:0]; }
- (void)toggleSelection:(NSMenuItem *)sender {
    BOOL enabled=sender.state!=NSControlStateValueOn;
    sender.state=enabled?NSControlStateValueOn:NSControlStateValueOff;
    [NSUserDefaults.standardUserDefaults setBool:enabled forKey:@"YopoSelectToCheck"];
    if (enabled) {
        NSAlert *info=[NSAlert new];
        info.messageText=@"Select to Check is on";
        info.informativeText=@"Select text in a supported app and press ⌥⌘Y (Option–Command–Y). Only that selection is checked locally. Yopo does not monitor your selections or use the general clipboard.\n\nIf the app uses this shortcut, choose Services → Check Selection with Yopo.";
        [info runModal];
    }
}
- (void)selectionFailed:(NSString *)reason error:(NSString **)error activate:(BOOL)activate {
    if (error) *error=reason;
    // The sender may not display the Services error. Keep existing work intact.
    if (editor.string.length || NSApp.modalWindow || self.inspecting || self.pendingAction) return;
    [self present:[@"Selection not checked\n" stringByAppendingString:reason] details:nil inspect:NO code:2];
    if (activate) [self openEditor];
    // Show the hint, but leave the keyboard with the app the user is in.
    else if (!_window.miniaturized) [_window orderFrontRegardless];
}
- (void)selectionFailed:(NSString *)reason error:(NSString **)error {
    [self selectionFailed:reason error:error activate:YES];
}
- (void)checkSelection:(NSPasteboard *)board userData:(NSString *)data error:(NSString **)error {
    if (selectionService.state!=NSControlStateValueOn) {
        // Any process can invoke a service. While the feature is off, it must
        // not be a way to pull Yopo in front and take the keyboard.
        [self selectionFailed:@"Open Yopo and choose Yopo → Enable Select to Check first." error:error activate:NO];
        return;
    }
    if (NSApp.modalWindow || self.inspecting || self.pendingAction) {
        if (error) *error=@"Finish the current check and select one text item.";
        return;
    }
    if (board.pasteboardItems.count!=1) {
        [self selectionFailed:@"Select one text item, then press ⌥⌘Y again." error:error];
        return;
    }
    // Prefer the selected text over link metadata. Never read the general clipboard.
    BOOL hasText=[board.types containsObject:NSPasteboardTypeString];
    NSData *bytes=hasText?[board dataForType:NSPasteboardTypeString]:nil;
    NSString *text=bytes.length && bytes.length<=262144 ?
        [[NSString alloc] initWithData:bytes encoding:NSUTF8StringEncoding] : nil;
    if (!hasText) {
        NSString *link=[board stringForType:NSPasteboardTypeURL];
        if ([link hasPrefix:@"https://"] && link.length<=512 &&
            [link rangeOfCharacterFromSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].location==NSNotFound)
            text=link;
    }
    // The byte count is 0 for text that has no UTF-8 form, so bound the length too.
    if (!text.length || text.length>262144 || ![text canBeConvertedToEncoding:NSUTF8StringEncoding] ||
        [text lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>262144 ||
        ![text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].length ||
        [text rangeOfString:@"\0"].location!=NSNotFound) {
        [self selectionFailed:@"Select nonempty plain text up to 256 KiB or an HTTPS link, then press ⌥⌘Y again." error:error];
        return;
    }
    if (editor.string.length && ![editor.string isEqual:text]) {
        [self openEditor];
        uint64_t revision=self.revision;
        NSAlert *prompt=[NSAlert new];
        prompt.messageText=@"Replace the current Yopo input?";
        prompt.informativeText=@"The selected text will be checked locally.";
        [prompt addButtonWithTitle:@"Cancel"];
        [prompt addButtonWithTitle:@"Replace and check"];
        if ([prompt runModal]!=NSAlertSecondButtonReturn || revision!=self.revision) return;
    }
    language.selectedSegment=0;
    [self changeLanguage:nil];
    editor.string=text;
    [self changed];
    [self openEditor];
    [self requestAction:9];
}
- (void)discoverCommands:(id)sender {
    if (self.inspecting || discover.hidden) return;
    if ([analysis[@"candidates"] count]) {
        [self changed];
        [self requestAction:1];
    } else [self requestAction:8];
}
- (void)showCandidate {
    NSArray *items=analysis[@"candidates"];
    NSString *warning=@"Experimental · Untrusted results\n\nA website can suggest harmful commands. Only single-line examples are shown. Yopo may miss or misread instructions. Check the full text and destination. Nothing has run.\n\n";
    NSString *details=[analysis[@"failed"] boolValue] ?
        @"Could not read a static UTF-8 HTML page up to 2 MiB. Redirects are blocked." :
        @"No supported single-line commands found. Try a direct installer URL. JavaScript is disabled.";
    if (items.count) {
        NSInteger index=picker.indexOfSelectedItem;
        if (index<0 || (NSUInteger)index>=items.count) return;
        NSDictionary *item=items[index];
        NSString *target=[item[@"target"] isKindOfClass:NSString.class]?item[@"target"]:@"No single supported HTTPS target";
        details=[NSString stringWithFormat:@"Command %ld of %lu · %@\n\n%@\n\nInstaller destination\n%@\n\nCheck command replaces the URL and analyzes locally. Downloads require separate confirmation.",
            (long)index+1,(unsigned long)items.count,item[@"risk"],item[@"command"],target];
    }
    NSMutableAttributedString *text=[[NSMutableAttributedString alloc] initWithString:warning attributes:@{NSForegroundColorAttributeName:rgb(Amber),NSFontAttributeName:font(14,NSFontWeightMedium)}];
    [text appendAttributedString:[[NSAttributedString alloc] initWithString:details attributes:@{NSForegroundColorAttributeName:rgb(Ink),NSFontAttributeName:[NSFont monospacedSystemFontOfSize:13 weight:NSFontWeightRegular]}]];
    [self display:text];
}
- (void)slackSettings:(id)sender {
    slackAction(nil);
}
- (NSString *)slackReport {
    // Only the static findings report can be shared, never the editor or decoded preview.
    if (share.hidden || !summary) return nil;
    NSString *text=analysis[@"shareText"] ?: summary.string;
    if ([analysis[@"language"] isEqual:@"URL"]) return [@"Yopo · URL review\nStatic analysis only. Execution unknown.\n\n" stringByAppendingString:text];
    if (analysis[@"decoded"]) return [@"Yopo · AppleScript review\nStatic analysis only. Execution unknown.\n\n" stringByAppendingString:text];
    return [@"Yopo · macOS command review\nStatic analysis only. Execution unknown.\n\n" stringByAppendingString:text];
}
- (void)didSendReport {
    share.hidden=YES;
    status.hidden=NO;
    status.textColor=rgb(Lime);
    status.stringValue=@"Sent to Slack";
}
- (void)reportToSecOps:(id)sender {
    if (!self.inspecting && self.slackReport && slackAction(self.slackReport)) [self didSendReport];
}
- (void)inspect:(id)sender {
    if (!self.inspecting && !inspect.hidden && summary) [self requestAction:2];
}
- (BOOL)windowShouldClose:(NSWindow *)sender {
    if (sender==aboutPanel) [self closeAbout:sender];
    else if (monitor.session.state!=YopoOff) [sender orderOut:nil];
    else [self cancel:sender];
    return NO;
}
- (void)display:(NSAttributedString *)body {
    [reader.textStorage setAttributedString:body];
    [self layout];
    [reader scrollRangeToVisible:NSMakeRange(0,0)];
}
- (void)highlightLine:(NSUInteger)number {
    NSString *sourceText=editor.string;
    NSLayoutManager *layout=editor.layoutManager;
    [layout removeTemporaryAttribute:NSBackgroundColorAttributeName forCharacterRange:NSMakeRange(0,sourceText.length)];
    if (!number) return;
    NSUInteger start=0;
    for (NSUInteger row=1;row<number;row++) {
        NSRange lf=[sourceText rangeOfString:@"\n" options:0 range:NSMakeRange(start,sourceText.length-start)];
        if (lf.location==NSNotFound) return;
        start=NSMaxRange(lf);
    }
    if (start>=sourceText.length) return;
    NSRange range=[sourceText lineRangeForRange:NSMakeRange(start,0)];
    [layout addTemporaryAttribute:NSBackgroundColorAttributeName value:rgb(0x344829) forCharacterRange:range];
    [editor scrollRangeToVisible:range];
}
- (void)selectEntry:(id)sender {
    if (analysis[@"candidates"]) { [self showCandidate]; return; }
    [self highlightLine:0];
    NSInteger index=picker.indexOfSelectedItem;
    if (index<0 || (NSUInteger)index>=entries.count) return;
    NSDictionary *entry=entries[index];
    BOOL remote=[entry[@"remote"] boolValue];
    NSNumber *line=entry[@"line"];
    if (!remote) {
        NSArray *span=entry[@"span"];
        if ([span isKindOfClass:NSArray.class] && span.count==2) {
            // Tree-sitter reports UTF-8 byte offsets. AppKit uses UTF-16 ranges.
            NSData *bytes=[editor.string dataUsingEncoding:NSUTF8StringEncoding];
            NSUInteger a=[span[0] unsignedIntegerValue], b=[span[1] unsignedIntegerValue];
            if (a<b && b<=bytes.length) {
                NSUInteger offset=[[NSString alloc] initWithBytes:bytes.bytes length:a encoding:NSUTF8StringEncoding].length;
                NSUInteger length=[[NSString alloc] initWithBytes:(const char *)bytes.bytes+a length:b-a encoding:NSUTF8StringEncoding].length;
                NSRange range=NSMakeRange(offset,length);
                [editor.layoutManager addTemporaryAttribute:NSBackgroundColorAttributeName value:rgb(0x344829) forCharacterRange:range];
                [editor scrollRangeToVisible:range];
            }
        } else [self highlightLine:line.unsignedIntegerValue];
    }
    NSString *location=remote?@"Downloaded script":@"Sample";
    if (line) location=[location stringByAppendingFormat:@" · Line %@",line];
    if (entry[@"context"]) location=[location stringByAppendingFormat:@" · %@",entry[@"context"]];
    NSMutableAttributedString *body=[NSMutableAttributedString new];
    void (^append)(NSString *,NSFont *,unsigned)=^(NSString *s,NSFont *face,unsigned color){
        NSMutableParagraphStyle *p=[NSMutableParagraphStyle new];
        p.lineSpacing=4;
        p.paragraphSpacing=12;
        [body appendAttributedString:[[NSAttributedString alloc] initWithString:[s stringByAppendingString:@"\n"]
            attributes:@{NSFontAttributeName:face, NSForegroundColorAttributeName:rgb(color),NSParagraphStyleAttributeName:p}]];
    };
    append(location,font(12,NSFontWeightMedium),Muted);
    append(entry[@"heading"],font(19,NSFontWeightSemibold),Ink);
    if (tabs.selectedSegment==1){
        NSString *severity=entry[@"severity"];
        append(severity,font(13,NSFontWeightSemibold),[severity isEqual:@"High risk"]?Red:[severity isEqual:@"Suspicious"]?Amber:Muted);
        append(entry[@"text"],font(14,NSFontWeightRegular),Ink);
        append(@"Static evidence only. Execution is unknown.",font(12,NSFontWeightRegular),Muted);
    } else {
        append(tabs.selectedSegment==2?@"Untrusted preview · may contain secrets. Do not run.":@"Local evidence only · a match does not establish intent.",font(12,NSFontWeightRegular),Amber);
        append(entry[@"text"],[NSFont monospacedSystemFontOfSize:13 weight:NSFontWeightRegular],Ink);
    }
    [self display:body];
}
- (void)addEntries:(NSDictionary *)data remote:(BOOL)remote {
    if (![data isKindOfClass:NSDictionary.class]) return;
    NSInteger tab=tabs.selectedSegment;
    if (tab==2 && remote && data[@"source"]) {
        [entries addObject:@{@"remote":@YES,@"heading":@"Downloaded script",@"text":data[@"source"]}];
    }
    if (tab==3 && data[@"sha256"]) {
        [entries addObject:@{@"remote":@YES,@"heading":@"SHA-256",@"text":data[@"sha256"]}];
    }
    NSArray *items=data[tab==1?@"steps":tab==2?@"layers":@"indicators"];
    for (NSDictionary *row in items) {
        NSMutableDictionary *item=[@{@"remote":@(remote),@"line":row[@"line"]} mutableCopy];
        if (row[@"span"]) item[@"span"]=row[@"span"];
        if (tab==2) {
            NSUInteger layer=[row[@"id"] unsignedIntegerValue];
            item[@"heading"]=[NSString stringWithFormat:@"Layer %lu · %@",(unsigned long)layer,row[@"kind"]];
            item[@"context"]=[NSString stringWithFormat:@"From layer %@, line %@",row[@"parent"],row[@"parentLine"]];
            item[@"text"]=data[@"previews"][layer-1];
        } else {
            item[@"heading"]=tab==1?row[@"category"]:row[@"kind"];
            item[@"text"]=tab==1?row[@"message"]:row[@"value"];
            if (tab==1) item[@"severity"]=row[@"severity"];
            if ([row[@"layer"] integerValue]) item[@"context"]=[NSString stringWithFormat:@"Layer %@, line %@",row[@"layer"],row[@"layerLine"]];
        }
        [entries addObject:item];
    }
}
- (void)selectTab:(id)sender {
    [self highlightLine:0];
    [picker removeAllItems];
    entries=[NSMutableArray new];
    NSInteger tab=tabs.selectedSegment;
    if (tab==4) {
        picker.hidden=YES;
        NSMutableAttributedString *body=[[NSMutableAttributedString alloc]
            initWithString:@"Unverified helper preview · may contain secrets. Do not run.\nThe reconstruction may be wrong. Unresolved expressions stay in the text.\n\n"
            attributes:@{NSForegroundColorAttributeName:rgb(Amber),NSFontAttributeName:font(12,NSFontWeightRegular)}];
        NSString *decoded=analysis[@"decoded"];
        if (![decoded stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].length)
            decoded=@"No statements to reconstruct.";
        [body appendAttributedString:[[NSAttributedString alloc] initWithString:decoded attributes:@{
            NSForegroundColorAttributeName:rgb(Ink),NSFontAttributeName:[NSFont monospacedSystemFontOfSize:13 weight:NSFontWeightRegular]}]];
        [self display:body];
        return;
    }
    if (tab==0) {
        picker.hidden=YES;
        [self display:summary];
        return;
    }
    // Installer evidence belongs to the downloaded script, never the editor.
    NSDictionary *inspection=analysis[@"inspection"];
    if (tab==1 && [inspection isKindOfClass:NSDictionary.class]) {
        for (NSDictionary *action in inspection[@"actions"]) {
            NSMutableDictionary *entry=[action mutableCopy];
            entry[@"remote"]=@YES;
            if (![entry[@"line"] unsignedIntegerValue]) [entry removeObjectForKey:@"line"];
            [entries addObject:entry];
        }
    }
    [self addEntries:analysis remote:NO];
    [self addEntries:inspection remote:YES];
    for (NSDictionary *entry in entries) {
        NSString *prefix=[entry[@"remote"] boolValue]?@"Downloaded · ":@"";
        [picker addItemWithTitle:[NSString stringWithFormat:@"%ld of %lu   %@%@",
            (long)picker.numberOfItems+1,(unsigned long)entries.count,prefix,entry[@"heading"]]];
    }
    picker.hidden=entries.count==0;
    if (picker.hidden) {
        NSString *emptyText=@[@"",@"No steps flagged in this sample.",@"No derived layers to display.",@"No supported indicators found."][tab];
        [self display:[[NSAttributedString alloc] initWithString:emptyText attributes:@{
            NSForegroundColorAttributeName:rgb(Muted),NSFontAttributeName:font(14,NSFontWeightRegular)}]];
    } else {
        [picker selectItemAtIndex:0];
        [self selectEntry:nil];
    }
}
- (void)exportReport:(id)sender {
    if (!analysis) return;
    NSMenu *formats=[[NSMenu alloc] initWithTitle:@"Export redacted report"];
    for (NSString *format in @[@"JSON",@"Markdown"]) {
        NSMenuItem *item=[formats addItemWithTitle:[@"Export " stringByAppendingString:format]
            action:@selector(chooseFormat:) keyEquivalent:@""];
        item.target=self;
        item.tag=[format isEqual:@"JSON"]?5:6;
    }
    [formats popUpMenuPositioningItem:nil atLocation:NSMakePoint(0,NSHeight(exportButton.bounds)) inView:exportButton];
}
- (void)chooseFormat:(NSMenuItem *)sender { [self saveReport:sender.tag==5]; }
- (void)saveReport:(BOOL)json {
    NSString *data=analysis[json?@"json":@"markdown"];
    if (!data) return;
    NSSavePanel *save=NSSavePanel.savePanel;
    save.nameFieldStringValue=json?@"Yopo-report.json":@"Yopo-report.md";
    save.message=@"The report excludes source text, previews and extracted indicator values. It includes the SHA-256 of any inspected script.";
    if ([save runModal]!=NSModalResponseOK) return;
    NSError *error=nil;
    if (![data writeToURL:save.URL atomically:YES encoding:NSUTF8StringEncoding error:&error]) [NSApp presentError:error];
}
- (void)present:(NSString *)message details:(NSString *)extra inspect:(BOOL)canInspect code:(int)code {
    self.revision++;
    self.reportCode=code;
    NSDictionary *payload=extra?[NSJSONSerialization JSONObjectWithData:[extra dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil]:nil;
    if (self.pendingAction==9 && payload[@"decoded"]) {
        language.selectedSegment=1;
        [self changeLanguage:nil];
    }
    analysis=payload;
    NSArray *items=analysis[@"candidates"];
    discover.hidden=!items && !(canInspect && [analysis[@"language"] isEqual:@"URL"]);
    count.hidden=!discover.hidden;
    discover.title=items.count?@"Back to URL":@"Discover commands…";
    discover.toolTip=items.count?@"Return to the website address without downloading it":@"Discover install commands in static HTML. Experimental results are untrusted.";
    if (items.count) {
        analyze.title=@"Check command";
        analyze.accessibilityLabel=@"Check selected command locally";
        analyze.toolTip=@"Analyze the selected command locally (⌘ Enter)";
    }
    if (items) {
        summary=nil;
        entries=nil;
        [picker removeAllItems];
        for (NSDictionary *item in items) {
            NSString *cmd=item[@"command"];
            NSString *snippet=[[cmd componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet] firstObject];
            [picker addItemWithTitle:[NSString stringWithFormat:@"%ld · %@",(long)picker.numberOfItems+1,
                [snippet substringToIndex:MIN(85,snippet.length)]]];
        }
        picker.hidden=!items.count;
        tabs.hidden=exportButton.hidden=inspect.hidden=resultFoot.hidden=empty.hidden=share.hidden=YES;
        output.hidden=status.hidden=NO;
        status.textColor=rgb(Amber);
        status.stringValue=@"Discover install commands";
        safety.stringValue=@"Discovery · no commands run";
        [self showCandidate];
        return;
    }
    tabs.segmentCount=analysis[@"decoded"]?5:4;
    if (analysis[@"decoded"]) [tabs setLabel:@"Decoded" forSegment:4];
    tabs.hidden=exportButton.hidden=!analysis;
    tabs.selectedSegment=0;
    picker.hidden=YES;
    canInspect=canInspect || [analysis[@"retry"] boolValue];
    inspect.hidden=!canInspect;
    resultFoot.hidden=!analysis && !canInspect;
    empty.hidden=YES;
    output.hidden=NO;
    // Inspection overviews may contain local evidence. Require a separate safe summary.
    NSString *safe=analysis[@"shareText"];
    BOOL needsSafeText=analysis[@"inspection"] || safe;
    BOOL pendingURL=[analysis[@"language"] isEqual:@"URL"] && !analysis[@"inspection"] && code==10;
    share.hidden=pendingURL || (code!=10 && code!=11) || (needsSafeText && (![safe isKindOfClass:NSString.class] || !safe.length));
    status.hidden=!share.hidden;
    if (fromDiscovery) {
        NSRange newline=[message rangeOfString:@"\n"];
        NSUInteger index=NSMaxRange(newline);
        if (newline.location!=NSNotFound)
            message=[message stringByReplacingCharactersInRange:NSMakeRange(index,0) withString:@"Untrusted website command · Experimental discovery\n"];
    }
    status.stringValue=code==2?@"Invalid input":@"Analysis complete";
    safety.stringValue=[message containsString:@"Downloaded script ·"] ? @"Inspection · no commands run" :
        (self.pendingAction==9 && code!=2 ? @"Selection checked · offline" : @"Local · no commands run");
    unsigned tone=code==11?Red:(code==0 && !fromDiscovery)?Lime:Amber;
    status.textColor=rgb(tone);
    source.layer.borderColor=rgb(Border).CGColor;
    NSMutableAttributedString *body=[NSMutableAttributedString new];
    NSArray<NSString *> *lines=[message componentsSeparatedByString:@"\n"];
    for (NSUInteger i=0;i<lines.count;i++) {
        NSString *item=lines[i];
        if (!item.length) continue;
        NSMutableParagraphStyle *p=[NSMutableParagraphStyle new];
        p.lineSpacing=3;
        p.paragraphSpacing=i==0?5:16;
        p.lineBreakMode=NSLineBreakByWordWrapping;
        NSDictionary *attributes=@{NSFontAttributeName:font(i==0?24:14,i==0?NSFontWeightBold:NSFontWeightRegular),
            NSForegroundColorAttributeName:rgb(i==0?tone:Ink),NSParagraphStyleAttributeName:p};
        NSMutableAttributedString *row=[[NSMutableAttributedString alloc] initWithString:[item stringByAppendingString:@"\n"] attributes:attributes];
        if ([item containsString:@" derived layer"] || [item hasPrefix:@"Coverage:"] || [item hasPrefix:@"Downloaded script ·"] || [item isEqualToString:@"SHA-256"]) {
            [row addAttributes:@{NSForegroundColorAttributeName:rgb(Muted),NSFontAttributeName:font(13,NSFontWeightSemibold)}
                          range:NSMakeRange(0,item.length)];
        }
        NSRange sep=[item rangeOfString:@" · "];
        if ([item hasPrefix:@"Line "] && sep.location!=NSNotFound) {
            [row addAttributes:@{NSForegroundColorAttributeName:rgb(Muted),
                NSFontAttributeName:[NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightMedium]}
                range:NSMakeRange(0,NSMaxRange(sep))];
        }
        [body appendAttributedString:row];
    }
    summary=body;
    [self selectTab:nil];
    NSAccessibilityPostNotification(reader,NSAccessibilityValueChangedNotification);
}
@end

// Only the main thread enters this bridge.
static Workspace *workspace;
static int exitCode;
int workspace_exit_code(void) { return exitCode; }
// Read before a confirmation dialog. A different value afterward means the
// sample changed while the dialog was open, so its answer no longer applies.
uint64_t workspace_revision(void) { return workspace.revision; }
uint64_t workspace_begin_inspection(void) {
    [workspace setInspectionBusy:YES];
    return workspace.revision;
}
// Copy Rust's short-lived payload before crossing back to the main queue.
void workspace_finish_inspection(uint64_t revision,const char *text,const char *details,int code) {
    @autoreleasepool {
        NSString *message=text?[NSString stringWithUTF8String:text]:nil;
        NSString *payload=details?[NSString stringWithUTF8String:details]:nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            [workspace setInspectionBusy:NO];
            if (message && workspace.revision==revision)
                [workspace present:message details:payload inspect:NO code:code];
        });
    }
}

int workspace_next(Receive receive, void *out) {
    @autoreleasepool {
        if (!workspace) {
            [NSApplication sharedApplication];
            if ([NSBundle.mainBundle.bundlePath.pathExtension isEqualToString:@"app"])
                monitorNotifications=[YopoNotifications new];
            prepareYopo();
            workspace=[Workspace new];
            NSApp.delegate=workspace;
            NSApp.servicesProvider=workspace;
            workspace.reportCode=130;
            // Register the service before launch can deliver a selection.
            [NSApp finishLaunching];
            [workspace.window makeKeyAndOrderFront:nil];
            if (@available(macOS 14.0, *)) [NSApp activate];
            else [NSApp activateIgnoringOtherApps:YES];
        } else {
            workspace.pendingAction=0;
        }
        // A selection delivered during launch is already ready for Rust.
        if (!workspace.pendingAction) [NSApp run];
        int response=workspace.pendingAction;
        if (response==1 || response==7 || response==9) {
            sendText(workspace.sample,receive,out);
            return (int)response;
        }
        if (response==2 || response==8) return response;
        [workspace endMonitoring];
        NSApp.servicesProvider=nil;
        NSApp.delegate=nil;
        exitCode=workspace.reportCode;
        [workspace clear:nil];
        [workspace.window orderOut:nil];
        NSApp.mainMenu=nil;
        workspace=nil;
        return 0;
    }
}
void workspace_report(const char *text,const char *details,bool inspect,int code) {
    @autoreleasepool {
        [workspace present:[NSString stringWithUTF8String:text]
                   details:details?[NSString stringWithUTF8String:details]:nil inspect:inspect code:code];
    }
}
