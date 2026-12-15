#import <QuartzCore/QuartzCore.h>
#import "icon.h"

// A warning never becomes the keyboard destination, even on the first click.
@interface YopoPopupButton : NSButton
@property NSColor *fill;
@end
@implementation YopoPopupButton
- (BOOL)acceptsFirstMouse:(NSEvent *)event { return YES; }
- (void)drawRect:(NSRect)dirty {
    [[_fill colorWithAlphaComponent:self.highlighted?.75:1] setFill];
    [[NSBezierPath bezierPathWithRoundedRect:self.bounds xRadius:9 yRadius:9] fill];
    NSSize size=self.attributedTitle.size;
    [self.attributedTitle drawAtPoint:NSMakePoint(round((NSWidth(self.bounds)-size.width)/2),
                                                round((NSHeight(self.bounds)-size.height)/2))];
}
@end

@interface YopoWarningPanel : NSPanel
@property(nonatomic,copy) void (^onReview)(void);
@end
@implementation YopoWarningPanel
- (BOOL)canBecomeKeyWindow { return NO; }
- (BOOL)canBecomeMainWindow { return NO; }
- (void)dismiss:(id)sender { [self orderOut:nil]; }
- (void)reviewCopy:(id)sender {
    [self dismiss:nil];
    if (_onReview) _onReview();
}
- (void)label:(NSString *)text frame:(NSRect)frame font:(NSFont *)font color:(NSColor *)color {
    NSTextField *label=[NSTextField wrappingLabelWithString:text];
    label.frame=frame;
    label.font=font;
    label.textColor=color;
    label.selectable=NO;
    [self.contentView addSubview:label];
}
- (void)button:(NSString *)title frame:(NSRect)frame action:(SEL)action fill:(NSColor *)fill ink:(NSColor *)ink {
    YopoPopupButton *button=[YopoPopupButton buttonWithTitle:title target:self action:action];
    button.bordered=NO;
    button.frame=frame;
    button.fill=fill;
    button.attributedTitle=[[NSAttributedString alloc] initWithString:title attributes:@{
        NSFontAttributeName:[NSFont systemFontOfSize:13 weight:NSFontWeightSemibold],
        NSForegroundColorAttributeName:ink}];
    [self.contentView addSubview:button];
}
- (instancetype)initWithStatus:(NSString *)status high:(BOOL)high reason:(NSString *)reason {
    NSScreen *screen=NSScreen.mainScreen;
    for (NSScreen *candidate in NSScreen.screens)
        if (NSPointInRect(NSEvent.mouseLocation,candidate.frame)) { screen=candidate; break; }
    NSRect area=screen.visibleFrame;
    NSRect frame=NSMakeRect(NSMaxX(area)-396,NSMaxY(area)-196,380,180);
    if (!(self=[super initWithContentRect:frame styleMask:NSWindowStyleMaskNonactivatingPanel |
        NSWindowStyleMaskBorderless backing:NSBackingStoreBuffered defer:NO])) return nil;
    self.releasedWhenClosed=NO;
    self.hidesOnDeactivate=NO;
    self.restorable=NO;
    self.opaque=NO;
    self.backgroundColor=NSColor.clearColor;
    self.hasShadow=YES;
    self.level=NSFloatingWindowLevel;
    self.collectionBehavior=NSWindowCollectionBehaviorCanJoinAllSpaces | NSWindowCollectionBehaviorFullScreenAuxiliary |
        NSWindowCollectionBehaviorTransient | NSWindowCollectionBehaviorIgnoresCycle;

    NSColor *accent=high?[NSColor colorWithSRGBRed:1 green:.46 blue:.52 alpha:1]:
                         [NSColor colorWithSRGBRed:1 green:.76 blue:.32 alpha:1];
    NSColor *dark=[NSColor colorWithSRGBRed:.075 green:.089 blue:.083 alpha:1];
    NSView *card=self.contentView;
    card.wantsLayer=YES;
    card.layer.cornerRadius=17;
    card.layer.backgroundColor=dark.CGColor;
    card.layer.borderWidth=1;
    card.layer.borderColor=[accent colorWithAlphaComponent:.55].CGColor;
    NSImageView *mark=[NSImageView imageViewWithImage:[NSImage imageWithSize:NSMakeSize(24,24)
        flipped:NO drawingHandler:^BOOL(NSRect bounds){ drawCodecatcher(bounds); return YES; }]];
    mark.frame=NSMakeRect(16,142,24,24);
    [card addSubview:mark];
    [self label:@"Yopo  ·  Clipboard Monitor" frame:NSMakeRect(46,145,300,18)
           font:[NSFont systemFontOfSize:12 weight:NSFontWeightMedium] color:[NSColor colorWithWhite:.76 alpha:1]];
    NSImageView *warning=[NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:
        @"exclamationmark.triangle.fill" accessibilityDescription:nil]];
    warning.contentTintColor=accent;
    warning.imageScaling=NSImageScaleProportionallyUpOrDown;
    warning.frame=NSMakeRect(19,110,23,23);
    [card addSubview:warning];
    [self label:status frame:NSMakeRect(48,106,310,29)
           font:[NSFont systemFontOfSize:21 weight:NSFontWeightBold] color:accent];
    [self label:[reason stringByAppendingString:@"\nReview it before pasting."] frame:NSMakeRect(18,60,348,40)
           font:[NSFont systemFontOfSize:14] color:[NSColor colorWithWhite:.94 alpha:1]];
    [self button:@"Dismiss" frame:NSMakeRect(18,16,126,34) action:@selector(dismiss:)
            fill:[NSColor colorWithWhite:.19 alpha:1] ink:NSColor.whiteColor];
    [self button:@"Review in Yopo" frame:NSMakeRect(154,16,208,34) action:@selector(reviewCopy:)
            fill:accent ink:dark];
    return self;
}
- (void)present {
    [self orderFrontRegardless];
    __weak YopoWarningPanel *weak=self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,10*NSEC_PER_SEC),dispatch_get_main_queue(),^{
        [weak orderOut:nil];
    });
}
@end
