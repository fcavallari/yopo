#import <UserNotifications/UserNotifications.h>

static NSString *const YopoMonitorCategory = @"YopoMonitor";
static NSString *const YopoReviewAction = @"YopoReview";

@interface YopoNotifications : NSObject <UNUserNotificationCenterDelegate>
@property(copy) BOOL (^isValid)(NSString *identifier);
@property(copy) void (^onReview)(NSString *identifier);
- (void)request:(void (^)(BOOL granted))completion;
- (void)post:(NSString *)identifier download:(BOOL)download completion:(void (^)(BOOL sent))completion;
- (void)clear;
@end

@implementation YopoNotifications {
    UNUserNotificationCenter *_center;
    NSString *_current;
}

- (void)removeIdentifier:(NSString *)identifier {
    [_center removePendingNotificationRequestsWithIdentifiers:@[identifier]];
    [_center removeDeliveredNotificationsWithIdentifiers:@[identifier]];
}

- (void)removeStale:(UNNotificationRequest *)request {
    if ([request.content.categoryIdentifier isEqualToString:YopoMonitorCategory] &&
        ![request.identifier isEqualToString:_current]) {
        [self removeIdentifier:request.identifier];
    }
}

- (instancetype)init {
    self = [super init];
    // Standalone executables have an embedded plist but no application bundle.
    if (!self || ![NSBundle.mainBundle.bundlePath.pathExtension isEqualToString:@"app"] ||
        !NSBundle.mainBundle.bundleIdentifier.length) return self;

    _center = UNUserNotificationCenter.currentNotificationCenter;
    _center.delegate = self;
    UNNotificationAction *review = [UNNotificationAction actionWithIdentifier:YopoReviewAction
        title:@"Review in Yopo" options:UNNotificationActionOptionForeground];
    UNNotificationAction *dismiss = [UNNotificationAction actionWithIdentifier:@"YopoDismiss"
        title:@"Dismiss" options:0];
    UNNotificationCategory *category = [UNNotificationCategory categoryWithIdentifier:YopoMonitorCategory
        actions:@[review, dismiss] intentIdentifiers:@[] options:0];
    [_center setNotificationCategories:[NSSet setWithObject:category]];

    // Startup cleanup can race the first alert of a new session.
    [_center getPendingNotificationRequestsWithCompletionHandler:^(NSArray<UNNotificationRequest *> *requests) {
        dispatch_async(dispatch_get_main_queue(), ^{
            for (UNNotificationRequest *request in requests) [self removeStale:request];
        });
    }];
    [_center getDeliveredNotificationsWithCompletionHandler:^(NSArray<UNNotification *> *notifications) {
        dispatch_async(dispatch_get_main_queue(), ^{
            for (UNNotification *notification in notifications) [self removeStale:notification.request];
        });
    }];
    return self;
}

- (void)clear {
    if (_current) [self removeIdentifier:_current];
    _current = nil;
}

- (void)checkAlerts:(void (^)(BOOL))completion {
    [_center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
        BOOL enabled = settings.authorizationStatus == UNAuthorizationStatusAuthorized &&
                       settings.alertSetting == UNNotificationSettingEnabled;
        dispatch_async(dispatch_get_main_queue(), ^{ completion(enabled); });
    }];
}

- (void)request:(void (^)(BOOL))completion {
    if (!_center) {
        dispatch_async(dispatch_get_main_queue(), ^{ completion(NO); });
        return;
    }
    [_center requestAuthorizationWithOptions:UNAuthorizationOptionAlert
        completionHandler:^(BOOL granted, NSError *error) {
            if (granted && !error) [self checkAlerts:completion];
            else dispatch_async(dispatch_get_main_queue(), ^{ completion(NO); });
        }];
}

- (void)post:(NSString *)identifier download:(BOOL)download completion:(void (^)(BOOL))completion {
    [self clear];
    if (!_center || ![[NSUUID alloc] initWithUUIDString:identifier]) {
        dispatch_async(dispatch_get_main_queue(), ^{ completion(NO); });
        return;
    }
    _current = [identifier copy];
    [self checkAlerts:^(BOOL enabled) {
        if (!enabled || ![identifier isEqualToString:self->_current] || !self.isValid || !self.isValid(identifier)) {
            completion(NO);
            return;
        }
        UNMutableNotificationContent *content = [UNMutableNotificationContent new];
        content.categoryIdentifier = YopoMonitorCategory;
        content.title = @"Yopo · High risk";
        content.body = download
            ? @"A copied command may run downloaded code. Review it before pasting."
            : @"Copied text may be unsafe. Review it before pasting.";
        UNNotificationRequest *request = [UNNotificationRequest requestWithIdentifier:identifier
            content:content trigger:nil];
        UNUserNotificationCenter *center = self->_center;
        [center addNotificationRequest:request withCompletionHandler:^(NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                // Clear may have run while the system was accepting the request.
                [self removeStale:request];
                completion(!error && [identifier isEqualToString:self->_current]);
            });
        }];
    }];
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completion {
    dispatch_async(dispatch_get_main_queue(), ^{
        BOOL current = [notification.request.identifier isEqualToString:self->_current] &&
                       self.isValid && self.isValid(notification.request.identifier);
        if (@available(macOS 11.0, *)) {
            completion(current ? UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionList : 0);
        } else {
            completion(UNNotificationPresentationOptionNone);
        }
    });
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
didReceiveNotificationResponse:(UNNotificationResponse *)response
         withCompletionHandler:(void (^)(void))completion {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSString *identifier = response.notification.request.identifier;
        BOOL review = [response.actionIdentifier isEqualToString:YopoReviewAction] ||
                      [response.actionIdentifier isEqualToString:UNNotificationDefaultActionIdentifier];
        if ([identifier isEqualToString:self->_current]) {
            [self clear];
            if (review && self.onReview) self.onReview(identifier);
        }
        completion();
    });
}

@end
