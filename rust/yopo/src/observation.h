// Local Ficus session panel. The analyzer and parser never receive the session credential.
#import <curl/curl.h>

static NSString *ficusString(id value) {
    return [value isKindOfClass:NSString.class] ? value : @"";
}

static size_t ficusResponse(char *data, size_t size, size_t count, void *opaque) {
    NSMutableData *body=(__bridge NSMutableData *)opaque;
    size_t length=size*count;
    if (length>16384-body.length) return 0;
    [body appendBytes:data length:length];
    return length;
}

static NSDictionary *ficusRequest(BOOL post, NSString *endpoint, NSInteger port, NSString *token) {
    static dispatch_once_t once;
    static CURLcode initialized;
    dispatch_once(&once, ^{ initialized=curl_global_init(CURL_GLOBAL_DEFAULT); });
    if (initialized!=CURLE_OK) return nil;
    CURL *curl=curl_easy_init();
    if (!curl) return nil;
    NSString *url=[NSString stringWithFormat:@"http://127.0.0.1:%ld/%@",(long)port,endpoint];
    NSString *authorization=[@"Authorization: Bearer " stringByAppendingString:token];
    struct curl_slist *headers=curl_slist_append(NULL,authorization.UTF8String);
    if (!headers) { curl_easy_cleanup(curl); return nil; }
    NSMutableData *body=[NSMutableData data];
    curl_easy_setopt(curl,CURLOPT_URL,url.UTF8String);
    curl_easy_setopt(curl,CURLOPT_PROTOCOLS_STR,"http");
    curl_easy_setopt(curl,CURLOPT_HTTPHEADER,headers);
    curl_easy_setopt(curl,CURLOPT_PROXY,"");
    curl_easy_setopt(curl,CURLOPT_FOLLOWLOCATION,0L);
    curl_easy_setopt(curl,CURLOPT_NOSIGNAL,1L);
    curl_easy_setopt(curl,CURLOPT_CONNECTTIMEOUT_MS,800L);
    curl_easy_setopt(curl,CURLOPT_TIMEOUT_MS,2000L);
    curl_easy_setopt(curl,CURLOPT_WRITEFUNCTION,ficusResponse);
    curl_easy_setopt(curl,CURLOPT_WRITEDATA,(__bridge void *)body);
    if (post) curl_easy_setopt(curl,CURLOPT_POSTFIELDS,"");
    long status=0;
    CURLcode result=curl_easy_perform(curl);
    curl_easy_getinfo(curl,CURLINFO_RESPONSE_CODE,&status);
    curl_easy_cleanup(curl);
    curl_slist_free_all(headers);
    if (result!=CURLE_OK || (status!=200 && status!=202 && status!=409)) return nil;
    id decoded=[NSJSONSerialization JSONObjectWithData:body options:0 error:NULL];
    return [decoded isKindOfClass:NSDictionary.class] && [decoded[@"version"] isEqual:@1] ? decoded : nil;
}

@interface FicusObservationPanel : NSObject <NSWindowDelegate>
@property(readonly) NSPanel *panel;
@property(readonly) NSTextField *status;
@property(readonly) NSTextField *evidence;
@property(readonly) NSButton *runButton;
@property(readonly) NSButton *pauseButton;
- (void)show;
- (BOOL)connectDescriptor:(NSData *)data;
- (void)disconnect;
@end

@implementation FicusObservationPanel {
    NSTextField *capture;
    NSTextField *notice;
    NSInteger port;
    NSString *token;
    NSTimer *timer;
    BOOL busy;
    NSUInteger connection;
}

static NSTextField *ficusLabel(NSView *view, NSRect frame, NSString *text, BOOL selectable) {
    NSTextField *label=[NSTextField wrappingLabelWithString:text];
    label.frame=frame;
    label.selectable=selectable;
    [view addSubview:label];
    return label;
}

- (instancetype)init {
    self=[super init];
    if (!self) return nil;
    _panel=[[NSPanel alloc] initWithContentRect:NSMakeRect(0,0,570,284)
                                     styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable
                                       backing:NSBackingStoreBuffered defer:NO];
    _panel.delegate=self;
    _panel.title=@"Yopo · Ficus Observation";
    _panel.releasedWhenClosed=NO;
    NSView *content=_panel.contentView;
    NSTextField *heading=ficusLabel(content,NSMakeRect(24,238,522,24),@"Observe a benign example in an isolated VM",NO);
    heading.font=[NSFont systemFontOfSize:17 weight:NSFontWeightSemibold];
    _status=ficusLabel(content,NSMakeRect(24,196,522,34),@"Connect to a local Ficus session.",NO);
    _evidence=ficusLabel(content,NSMakeRect(24,117,522,67),@"",YES);
    capture=ficusLabel(content,NSMakeRect(24,77,522,32),@"",YES);
    notice=ficusLabel(content,NSMakeRect(24,48,522,26),@"The session runs a fixed example. Editor text stays in Yopo.",NO);
    NSButton *connect=[NSButton buttonWithTitle:@"Connect to Ficus…" target:self action:@selector(chooseDescriptor:)];
    connect.frame=NSMakeRect(18,14,164,28);
    [content addSubview:connect];
    _runButton=[NSButton buttonWithTitle:@"Run Benign Example" target:self action:@selector(runExample:)];
    _runButton.frame=NSMakeRect(260,14,174,28);
    _pauseButton=[NSButton buttonWithTitle:@"Pause VM" target:self action:@selector(pauseVM:)];
    _pauseButton.frame=NSMakeRect(434,14,116,28);
    [content addSubview:_runButton];
    [content addSubview:_pauseButton];
    _runButton.enabled=NO;
    _pauseButton.enabled=NO;
    [_panel center];
    return self;
}

- (void)show {
    if (!token) self.status.stringValue=@"Connect to a local Ficus session.";
    [self.panel makeKeyAndOrderFront:nil];
}

- (void)chooseDescriptor:(id)sender {
    NSOpenPanel *picker=[NSOpenPanel openPanel];
    picker.message=@"Choose the ficus-session.json file created by the local Ficus helper.";
    [picker beginSheetModalForWindow:self.panel completionHandler:^(NSModalResponse result) {
        if (result!=NSModalResponseOK) return;
        NSFileHandle *file=[NSFileHandle fileHandleForReadingFromURL:picker.URL error:NULL];
        NSData *data=[file readDataUpToLength:4097 error:NULL];
        [file closeFile];
        if (![self connectDescriptor:data]) {
            [self disconnect];
            self.status.stringValue=@"This file is not a valid Ficus session.";
        }
    }];
}

- (BOOL)connectDescriptor:(NSData *)data {
    if (!data.length || data.length>4096) return NO;
    id descriptor=[NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if (![descriptor isKindOfClass:NSDictionary.class] || ![descriptor[@"version"] isEqual:@1]) return NO;
    NSNumber *number=descriptor[@"port"];
    NSString *credential=ficusString(descriptor[@"token"]);
    if (![number isKindOfClass:NSNumber.class] || number.integerValue<1 || number.integerValue>65535
        || number.doubleValue!=number.integerValue || credential.length!=64
        || [credential rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet]].location!=NSNotFound) return NO;
    [self disconnect];
    port=number.integerValue;
    token=[credential copy];
    self.status.stringValue=@"Connecting to Ficus…";
    self.evidence.stringValue=@"";
    capture.stringValue=@"";
    notice.stringValue=@"The session runs a fixed example. Editor text stays in Yopo.";
    __weak typeof(self) weak=self;
    timer=[NSTimer scheduledTimerWithTimeInterval:0.3 repeats:YES block:^(__unused NSTimer *tick) {
        [weak refresh:@"session" post:NO];
    }];
    [self refresh:@"session" post:NO];
    return YES;
}

- (void)disconnect {
    [timer invalidate];
    timer=nil;
    token=nil;
    busy=NO;
    connection++;
    self.runButton.enabled=NO;
    self.pauseButton.enabled=NO;
}

- (void)windowWillClose:(NSNotification *)note { [self disconnect]; }

- (void)render:(NSDictionary *)state {
    NSString *phase=ficusString(state[@"phase"]);
    NSDictionary *names=@{@"preparing":@"Starting collection…", @"ready":@"Collection active · ready to run",
        @"running":@"Collection active · running in VM", @"alert":@"Collection active · attributed alert",
        @"pausing":@"Pausing VM…", @"pause-unconfirmed":@"Suspension not confirmed",
        @"paused":@"VM suspended · capture saved", @"failed":@"Session failed"};
    NSString *message=state ? (names[phase] ?: @"Unknown Ficus state") : @"Ficus unavailable";
    if ([phase isEqual:@"paused"] && [state[@"integrity"] isEqual:@"gaps-observed"]) message=@"VM suspended · capture has gaps";
    if ([phase isEqual:@"failed"] && [state[@"vm"] isEqual:@"suspended"]) message=@"VM suspended · session failed";
    self.status.stringValue=message;
    id incident=state[@"alert"];
    NSDictionary *alert=[incident isKindOfClass:NSDictionary.class] ? incident : nil;
    self.evidence.stringValue=alert ? [NSString stringWithFormat:@"%@\nObserved root %@ → process %@\n%@",
        ficusString(alert[@"program"]),ficusString(state[@"root"]),ficusString(alert[@"token"]),ficusString(alert[@"path"])] : @"";
    capture.stringValue=([phase isEqual:@"paused"] || [phase isEqual:@"failed"]) ? ficusString(state[@"capture"]) : @"";
    NSString *detail=ficusString(state[@"detail"]);
    notice.stringValue=detail.length ? detail : @"The session runs a fixed example. Editor text stays in Yopo.";
    self.runButton.enabled=[phase isEqual:@"ready"];
    self.pauseButton.enabled=[phase isEqual:@"alert"];
}

- (void)refresh:(NSString *)endpoint post:(BOOL)post {
    if (busy || !token) return;
    busy=YES;
    NSUInteger revision=connection;
    NSInteger destination=port;
    NSString *credential=token;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
        NSDictionary *state=ficusRequest(post,endpoint,destination,credential);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (self->connection!=revision) return;
            self->busy=NO;
            [self render:state];
        });
    });
}

- (void)sendAction:(NSString *)endpoint {
    // A click takes precedence over an in-flight read. Ignore that poll's response.
    connection++;
    busy=NO;
    self.runButton.enabled=NO;
    self.pauseButton.enabled=NO;
    [self refresh:endpoint post:YES];
}

- (void)runExample:(id)sender {
    if (self.runButton.enabled) [self sendAction:@"run"];
}

- (void)pauseVM:(id)sender {
    if (!self.pauseButton.enabled) return;
    self.status.stringValue=@"Pausing VM…";
    [self sendAction:@"pause"];
}
@end
