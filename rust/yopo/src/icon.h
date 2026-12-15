#import <AppKit/AppKit.h>
#import <math.h>

static NSBezierPath *yopoCircle(CGFloat x, CGFloat y, CGFloat radius) {
    return [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(x-radius,y-radius,2*radius,2*radius)];
}

// Use a common 100-unit drawing for the Dock, the header and the empty state.
// Coordinates point up. Omit fine strands where they would merge at icon size.
static void drawCodecatcher(NSRect bounds) {
    [NSGraphicsContext saveGraphicsState];
    CGFloat side=NSWidth(bounds);
    BOOL small=side<40, tiny=side<19;
    NSAffineTransform *transform=[NSAffineTransform transform];
    [transform translateXBy:NSMinX(bounds) yBy:NSMinY(bounds)];
    [transform scaleBy:side/100];
    [transform concat];
    NSColor *lime=[NSColor colorWithSRGBRed:185/255.0 green:240/255.0 blue:113/255.0 alpha:1];
    [lime set];
    NSBezierPath *hoop=yopoCircle(50,62,33);
    hoop.lineWidth=tiny?9:small?6:4.6;
    [hoop stroke];

    // Interlaced arcs meet at eight points on the hoop.
    if (!tiny) {
        NSBezierPath *web=[NSBezierPath bezierPath];
        web.lineWidth=small?4.8:2.45;
        web.lineJoinStyle=NSLineJoinStyleRound;
        for (int i=0;i<(small?4:8);i++) {
            CGFloat a=i*(small?M_PI_2:M_PI_4);
            NSPoint start=NSMakePoint(50+33*cos(a),62+33*sin(a));
            NSPoint end=NSMakePoint(50-33*sin(a),62+33*cos(a));
            NSPoint knot=NSMakePoint(50+10*cos(a+M_PI_4),62+10*sin(a+M_PI_4));
            [web moveToPoint:start];
            [web curveToPoint:end controlPoint1:knot controlPoint2:knot];
        }
        [web stroke];
    }
    NSBezierPath *spark=[NSBezierPath bezierPath];
    CGFloat radius=tiny?15:small?9:8;
    [spark moveToPoint:NSMakePoint(50,62+radius)];
    for (int i=1;i<=4;i++) {
        CGFloat a=i*M_PI_2;
        NSPoint bend=NSMakePoint(50+radius*.28*sin(a-M_PI_4),62+radius*.28*cos(a-M_PI_4));
        [spark curveToPoint:NSMakePoint(50+radius*sin(a),62+radius*cos(a))
              controlPoint1:bend controlPoint2:bend];
    }
    [spark fill];

    // Circuit traces hang from the rim, with a longer central pendant.
    NSBezierPath *traces=[NSBezierPath bezierPath];
    traces.lineCapStyle=NSLineCapStyleRound;
    traces.lineJoinStyle=NSLineJoinStyleRound;
    traces.lineWidth=tiny?8:small?5:3.6;
    for (int sign=-1;sign<=1;sign+=2) {
        [traces moveToPoint:NSMakePoint(50+sign*20,36)];
        [traces lineToPoint:NSMakePoint(50+sign*20,26)];
        [traces lineToPoint:NSMakePoint(50+sign*15,21)];
        [traces lineToPoint:NSMakePoint(50+sign*15,16)];
        if (!tiny) [yopoCircle(50+sign*15,16,small?4.7:3.9) fill];
    }
    [traces moveToPoint:NSMakePoint(50,29)];
    [traces lineToPoint:NSMakePoint(50,small?6:15)];
    [traces stroke];
    if (!small) {
        NSBezierPath *pendant=[NSBezierPath bezierPath];
        [pendant moveToPoint:NSMakePoint(50,20)];
        [pendant lineToPoint:NSMakePoint(55,12)];
        [pendant lineToPoint:NSMakePoint(50,2)];
        [pendant lineToPoint:NSMakePoint(45,12)];
        [pendant closePath];
        [pendant fill];
    }
    [NSGraphicsContext restoreGraphicsState];
}

static inline void drawYopoIcon(CGFloat side) {
    NSRect canvas=NSMakeRect(0,0,side,side);
    NSRect tile=NSInsetRect(canvas,side*.10,side*.10);
    NSBezierPath *shape=[NSBezierPath bezierPathWithRoundedRect:tile xRadius:side*.18 yRadius:side*.18];
    NSGradient *finish=[[NSGradient alloc]
        initWithStartingColor:[NSColor colorWithSRGBRed:.13 green:.19 blue:.15 alpha:1]
        endingColor:[NSColor colorWithSRGBRed:.025 green:.045 blue:.035 alpha:1]];
    [finish drawInBezierPath:shape angle:-90];
    [[NSColor colorWithWhite:1 alpha:.14] setStroke];
    shape.lineWidth=side/220;
    [shape stroke];
    CGFloat inset=side*(side<=32?.13:.165);
    drawCodecatcher(NSInsetRect(canvas,inset,inset));
}
