#import <AppKit/AppKit.h>

// Draw the same mark for the standalone CLI's Dock tile and the app's iconset.
static void drawYopoIcon(CGFloat side) {
    CGFloat inset = side * 0.10;
    NSRect tile = NSInsetRect(NSMakeRect(0, 0, side, side), inset, inset);
    NSBezierPath *shape = [NSBezierPath bezierPathWithRoundedRect:tile
        xRadius:side * 0.18 yRadius:side * 0.18];
    NSGradient *finish = [[NSGradient alloc]
        initWithStartingColor:[NSColor colorWithSRGBRed:0.13 green:0.16 blue:0.14 alpha:1]
        endingColor:[NSColor colorWithSRGBRed:0.035 green:0.05 blue:0.04 alpha:1]];
    [finish drawInBezierPath:shape angle:-90];
    [[NSColor colorWithWhite:1 alpha:0.14] setStroke];
    shape.lineWidth = side / 220;
    [shape stroke];

    [[NSColor colorWithSRGBRed:185/255.0 green:240/255.0 blue:113/255.0 alpha:1] setStroke];
    for (int i = 0; i < 3; ++i) {
        CGFloat r = side * (4 + i * 5) / 48;
        NSBezierPath *ring = [NSBezierPath bezierPathWithOvalInRect:
            NSMakeRect(side/2-r, side/2-r, 2*r, 2*r)];
        ring.lineWidth = MAX(side * 2.5 / 48, 1);
        [ring stroke];
    }
}
