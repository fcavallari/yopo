// Private to the macOS UI. The webhook lives in the current user's Keychain.
#import <Security/Security.h>

static BOOL validWebhook(NSString *url) {
    if (!url || url.length > 512) return NO;
    NSString *pattern = @"\\Ahttps://hooks\\.slack\\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9_-]+\\z";
    return [url rangeOfString:pattern options:NSRegularExpressionSearch].location == 0;
}

static NSDictionary *hookKey(NSString *account) {
    return @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
             (__bridge id)kSecAttrService:@"local.yopo.rust.slack",
             (__bridge id)kSecAttrAccount:account};
}
static OSStatus loadHook(NSDictionary *key, NSString **url) {
    NSMutableDictionary *query = [key mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status == errSecSuccess) {
        *url = [[NSString alloc] initWithData:CFBridgingRelease(result) encoding:NSUTF8StringEncoding];
    }
    return status;
}
static OSStatus saveHook(NSDictionary *key, NSString *url) {
    if (!validWebhook(url)) return errSecParam;
    NSDictionary *value = @{(__bridge id)kSecValueData:[url dataUsingEncoding:NSUTF8StringEncoding]};
    NSMutableDictionary *item = [key mutableCopy];
    [item addEntriesFromDictionary:value];
    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)item, NULL);
    if (status == errSecDuplicateItem)
        status = SecItemUpdate((__bridge CFDictionaryRef)key, (__bridge CFDictionaryRef)value);
    return status;
}

static void slackNotice(NSString *title, NSString *body) {
    NSAlert *notice = [NSAlert new];
    notice.messageText = title;
    notice.informativeText = body;
    [notice addButtonWithTitle:@"OK"];
    [notice runModal];
}

static NSString *configureSlack(NSDictionary *key, BOOL existing) {
    NSAlert *settings = [NSAlert new];
    settings.messageText = @"Slack settings";
    settings.informativeText = @"Paste an incoming webhook created for #secops. Slack determines the channel from this URL. Verify the channel in Slack before saving. Yopo stores the URL in your local Keychain.";
    NSSecureTextField *field = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0,0,440,28)];
    field.placeholderString = existing ? @"Replace saved webhook" : @"Incoming webhook URL";
    field.accessibilityLabel = @"Slack incoming webhook URL";
    settings.accessoryView = field;
    [settings addButtonWithTitle:@"Cancel"];
    [settings addButtonWithTitle:@"Save"];
    if (existing) [settings addButtonWithTitle:@"Remove webhook"];
    settings.window.initialFirstResponder = field;
    NSModalResponse choice = [settings runModal];
    if (choice == NSAlertThirdButtonReturn && existing) {
        if (SecItemDelete((__bridge CFDictionaryRef)key) != errSecSuccess)
            slackNotice(@"Could not remove webhook", @"Check your Keychain permissions.");
        return nil;
    }
    if (choice != NSAlertSecondButtonReturn) return nil;
    NSString *url = [field.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    field.stringValue = @"";
    if (!validWebhook(url)) {
        slackNotice(@"Invalid webhook", @"Use an HTTPS incoming webhook from hooks.slack.com for #secops.");
        return nil;
    }
    if (saveHook(key,url) != errSecSuccess) {
        slackNotice(@"Could not save webhook", @"Check your Keychain permissions. No report was sent.");
        return nil;
    }
    return url;
}

static NSData *slackPayload(NSString *text) {
    return [NSJSONSerialization dataWithJSONObject:@{@"text":text, @"mrkdwn":@NO,
        @"unfurl_links":@NO, @"unfurl_media":@NO} options:0 error:nil];
}

static BOOL postSlack(NSString *url, NSData *payload) {
    if (!validWebhook(url) || !payload.length || !sandbox_active()) return NO;
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return NO;
    CURL *handle = curl_easy_init();
    struct curl_slist *headers = curl_slist_append(NULL,"Content-Type: application/json; charset=utf-8");
    unsigned char reply[512];
    Buffer response = {reply,sizeof reply,0};
    long status = 0;
    BOOL success = NO;
    if (!handle || !headers) goto done;
#define OPT(k,v) if (curl_easy_setopt(handle,k,v) != CURLE_OK) goto done
    OPT(CURLOPT_PROTOCOLS_STR,"https");
    OPT(CURLOPT_URL,url.UTF8String);
    OPT(CURLOPT_PROXY,"");
    OPT(CURLOPT_FOLLOWLOCATION,0L);
    OPT(CURLOPT_SSL_VERIFYPEER,1L);
    OPT(CURLOPT_SSL_VERIFYHOST,2L);
    OPT(CURLOPT_NOSIGNAL,1L);
    OPT(CURLOPT_CONNECTTIMEOUT,5L);
    OPT(CURLOPT_TIMEOUT,12L);
    OPT(CURLOPT_HTTPHEADER,headers);
    OPT(CURLOPT_POSTFIELDSIZE,(long)payload.length);
    OPT(CURLOPT_POSTFIELDS,payload.bytes);
    OPT(CURLOPT_WRITEFUNCTION,collect);
    OPT(CURLOPT_WRITEDATA,&response);
#undef OPT
    if (curl_easy_perform(handle)==CURLE_OK &&
        curl_easy_getinfo(handle,CURLINFO_RESPONSE_CODE,&status)==CURLE_OK && status==200) {
        NSString *body = [[NSString alloc] initWithBytes:reply length:response.size encoding:NSUTF8StringEncoding];
        success = [[body stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] isEqual:@"ok"];
    }
done:
    if (handle) curl_easy_cleanup(handle);
    curl_slist_free_all(headers);
    curl_global_cleanup();
    return success;
}

static BOOL reviewSlack(NSString *text) {
    NSAlert *review = [NSAlert new];
    review.messageText = @"Report to #secops?";
    review.informativeText = @"Review the exact message below. The saved webhook determines the Slack channel. The command, URLs and decoded text are excluded.";
    review.accessoryView = readOnlyText(text);
    [review addButtonWithTitle:@"Cancel"];
    [review addButtonWithTitle:@"Send report"];
    return [review runModal] == NSAlertSecondButtonReturn;
}

static BOOL sendReviewedReport(NSString *url, NSString *text, BOOL (*transport)(NSString *, NSData *)) {
    if (!validWebhook(url) || !reviewSlack(text)) return NO;
    NSData *payload = slackPayload(text);
    NSPanel *window = [[NSPanel alloc] initWithContentRect:NSMakeRect(0,0,330,76)
        styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    window.title = @"Yopo";
    NSTextField *message = [NSTextField labelWithString:@"Sending report to Slack…"];
    message.frame = NSMakeRect(24,24,280,24);
    [window.contentView addSubview:message];
    [window center];
    // Perform the single POST off the UI thread. No retry on ambiguous failures.
    __block BOOL sent = NO;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
        BOOL ok = transport(url,payload);
        CFRunLoopPerformBlock(CFRunLoopGetMain(), (__bridge CFStringRef)NSModalPanelRunLoopMode, ^{
            sent = ok;
            if (NSApp.modalWindow == window) [NSApp stopModal];
        });
        CFRunLoopWakeUp(CFRunLoopGetMain());
    });
    [NSApp runModalForWindow:window];
    [window orderOut:nil];
    if (!sent) slackNotice(@"Delivery not confirmed", @"Check Slack before trying again. Yopo will not resend automatically.");
    return sent;
}

static BOOL slackAction(NSString *text) {
    if (!sandbox_active()) {
        slackNotice(@"Slack unavailable", @"Open the signed Yopo app with App Sandbox enabled.");
        return NO;
    }
    NSDictionary *key = hookKey(@"secops");
    NSString *url = nil;
    OSStatus status = loadHook(key,&url);
    if (status != errSecSuccess && status != errSecItemNotFound) {
        slackNotice(@"Could not access Keychain", @"Check your Keychain permissions. No report was sent.");
        return NO;
    }
    if (!text || !validWebhook(url)) url = configureSlack(key,status==errSecSuccess);
    if (!text || !url) return NO;

    BOOL sent = sendReviewedReport(url,text,postSlack);
    return sent;
}
