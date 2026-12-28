// Native aperture shadow. Geometry follows the system-owned island.
#import "../kexploit/pe/rc.h"
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <errno.h>
#import <math.h>

static uint64_t ig_msg(RemoteCall *p, uint64_t o, const char *s,
                       uint64_t a, uint64_t b) {
    return o ? remote_msg(p, o, remote_sel(p, s), a, b, 0, 0) : 0;
}

static uint64_t ig_string(RemoteCall *p, const char *s) {
    uint64_t string = remote_NSString(p, s);
    if (string) ig_msg(p, string, "retain", 0, 0);
    return string;
}

static void ig_release(RemoteCall *p, uint64_t o) {
    if (o) RemoteArbCall(p, CFRelease, o);
}

static uint64_t ig_number(RemoteCall *p, double value) {
    char text[64];
    snprintf(text, sizeof(text), "%.6f", value);
    uint64_t string = ig_string(p, text);
    uint64_t number = ig_msg(p, remote_getClass(p, "NSDecimalNumber"),
                             "decimalNumberWithString:", string, 0);
    ig_release(p, string);
    return number;
}

static bool ig_put(RemoteCall *p, uint64_t dict, const char *key, uint64_t value) {
    if (!dict || !value) return false;
    uint64_t name = ig_string(p, key);
    if (!name) return false;
    ig_msg(p, dict, "setObject:forKey:", value, name);
    ig_release(p, name);
    return true;
}

// The native target is SBSystemApertureContainerView._shadowView, verified
// against iPhone15,2 / 24A446. Lookup uses runtime/KVC, never a fixed address.

// Bounded UI diagnostics. No content text, screenshots, recursiveDescription,
// raw heap scans or fixed-address assumptions. All addresses are session-local.
static NSString *ig_read_cstring(RemoteCall *p, uint64_t address, NSUInteger limit) {
    if (!address) return @"<nil>";
    char text[512] = {0};
    NSUInteger cap = MIN(limit, sizeof(text) - 1);
    // Shared-cache string pages need not be mappable by remoteRead. Let the
    // target's own C library copy its API-returned string into ordinary heap.
    uint64_t length = RemoteArbCall(p, strnlen, address, cap);
    if (length > cap) return @"<string-length failed>";
    if (!length) return @"";
    uint64_t scratch = RemoteArbCall(p, malloc, length);
    if (!scratch) return @"<string-buffer failed>";
    BOOL copied = NO;
    @try {
        uint64_t result = RemoteArbCall(p, memcpy, scratch, address, length);
        if (result == scratch) copied = [p remoteRead:scratch to:text size:length];
    } @finally {
        RemoteArbCall(p, free, scratch);
    }
    if (!copied) return @"<string-copy/read failed>";
    return [[NSString alloc] initWithBytes:text length:length encoding:NSUTF8StringEncoding] ?: @"<non-UTF8>";
}

static NSString *ig_classname(RemoteCall *p, uint64_t object) {
    return object ? ig_read_cstring(p, RemoteArbCall(p, object_getClassName, object), 180) : @"nil";
}

// Standard Foundation scheduling bridge. Every UIKit read below is executed by
// NSInvocationOperation.start on main; RemoteCall remains on its existing worker.
@interface IGDiagnosticBridge : NSObject
@property(nonatomic, strong) RemoteCall *proc;
@property(nonatomic, strong) NSMutableDictionary<NSString *, NSNumber *> *selectors;
@property(nonatomic) uint64_t operations;
@property(nonatomic) BOOL failed;
@property(nonatomic, copy) NSString *failureReason;
- (uint64_t)send:(uint64_t)object selector:(const char *)name a:(uint64_t)a b:(uint64_t)b c:(uint64_t)c;
- (uint64_t)readOnMain:(uint64_t)object selector:(const char *)name argument:(uint64_t)argument;
@end

@implementation IGDiagnosticBridge
- (uint64_t)send:(uint64_t)object selector:(const char *)name a:(uint64_t)a b:(uint64_t)b c:(uint64_t)c {
    if (!object) return 0;
    NSString *key = @(name);
    NSNumber *cached = self.selectors[key];
    if (!cached) { cached = @(remote_sel(self.proc, name)); self.selectors[key] = cached; }
    return remote_msg(self.proc, object, cached.unsignedLongLongValue, a, b, c, 0);
}
- (uint64_t)readOnMain:(uint64_t)object selector:(const char *)name argument:(uint64_t)argument {
    if (!object || self.failed) return 0;
    uint64_t selector = remote_sel(self.proc, name);
    uint64_t signature = [self send:object selector:"methodSignatureForSelector:" a:selector b:0 c:0];
    if (!signature) { self.failed = YES; self.failureReason = [NSString stringWithFormat:@"NO_SIGNATURE: %s", name]; return 0; }
    uint64_t returnType = [self send:signature selector:"methodReturnType" a:0 b:0 c:0];
    NSString *type = ig_read_cstring(self.proc, returnType, 8);
    BOOL returnsVoid = [type isEqualToString:@"v"];
    if (![type hasPrefix:@"@"] && !returnsVoid) { self.failed = YES; self.failureReason = [NSString stringWithFormat:@"RETURN_TYPE: %s pointer=0x%llx read=%@", name, returnType, type]; return 0; }
    uint64_t argc = [self send:signature selector:"numberOfArguments" a:0 b:0 c:0];
    if (argc != 2 && argc != 3) { self.failed = YES; self.failureReason = [NSString stringWithFormat:@"ARGUMENT_COUNT: %s count=%llu", name, argc]; return 0; }
    if (argc == 3) {
        uint64_t encoding = [self send:signature selector:"getArgumentTypeAtIndex:" a:2 b:0 c:0];
        NSString *argType = ig_read_cstring(self.proc, encoding, 8);
        if (![argType hasPrefix:@"@"]) { self.failed = YES; self.failureReason = [NSString stringWithFormat:@"ARGUMENT_TYPE: %s read=%@", name, argType]; return 0; }
    }
    uint64_t allocated = [self send:remote_getClass(self.proc, "NSInvocationOperation") selector:"alloc" a:0 b:0 c:0];
    uint64_t operation = [self send:allocated selector:"initWithTarget:selector:object:" a:object b:selector c:argument];
    if (!operation) { self.failed = YES; self.failureReason = [NSString stringWithFormat:@"OPERATION_INIT: %s", name]; return 0; }
    [self send:self.operations selector:"addObject:" a:operation b:0 c:0];
    [self send:operation selector:"release" a:0 b:0 c:0];
    [self send:operation selector:"performSelectorOnMainThread:withObject:waitUntilDone:"
             a:remote_sel(self.proc, "start") b:0 c:1];
    if (![self send:operation selector:"isFinished" a:0 b:0 c:0]) { self.failed = YES; self.failureReason = [NSString stringWithFormat:@"OPERATION_NOT_FINISHED: %s", name]; return 0; }
    if (returnsVoid) return 1;
    uint64_t value = [self send:operation selector:"result" a:0 b:0 c:0];
    if (value) [self send:self.operations selector:"addObject:" a:value b:0 c:0];
    return value;
}
@end

static uint64_t ig_diag_keys(IGDiagnosticBridge *bridge, const char **names, unsigned count) {
    uint64_t keys = [bridge send:remote_getClass(bridge.proc, "NSMutableArray") selector:"array" a:0 b:0 c:0];
    for (unsigned i = 0; i < count; i++) {
        uint64_t name = ig_string(bridge.proc, names[i]);
        [bridge send:keys selector:"addObject:" a:name b:0 c:0];
        ig_release(bridge.proc, name);
    }
    return keys;
}

static uint64_t ig_diag_value(IGDiagnosticBridge *bridge, uint64_t dict, const char *key) {
    uint64_t name = ig_string(bridge.proc, key);
    uint64_t value = [bridge send:dict selector:"objectForKey:" a:name b:0 c:0];
    ig_release(bridge.proc, name);
    uint64_t null = [bridge send:remote_getClass(bridge.proc, "NSNull") selector:"null" a:0 b:0 c:0];
    return value == null ? 0 : value;
}

static NSString *ig_diag_text(IGDiagnosticBridge *bridge, uint64_t value) {
    if (!value) return @"nil";
    uint64_t desc = [bridge send:value selector:"description" a:0 b:0 c:0];
    return ig_read_cstring(bridge.proc, [bridge send:desc selector:"UTF8String" a:0 b:0 c:0], 240);
}

static uint64_t ig_native_session_key(RemoteCall *proc) {
    return remote_sel(proc, "lara_nativeShadow_24A446_original_v4");
}

static BOOL ig_native_equal(IGDiagnosticBridge *bridge, uint64_t actual,
                             uint64_t wanted, BOOL approximate) {
    if (!actual || !wanted) return NO;
    uint64_t ac = ig_diag_value(bridge, actual, "shadowColor");
    uint64_t wc = ig_diag_value(bridge, wanted, "shadowColor");
    if ((ac || wc) && (!ac || !wc || !RemoteArbCall(bridge.proc, CFEqual, ac, wc))) return NO;
    if (!approximate) return RemoteArbCall(bridge.proc, CFEqual, actual, wanted) != 0;
    uint64_t actualOffset = ig_diag_value(bridge, actual, "shadowOffset");
    uint64_t wantedOffset = ig_diag_value(bridge, wanted, "shadowOffset");
    if (!actualOffset || !wantedOffset ||
        ![bridge send:actualOffset selector:"isEqual:" a:wantedOffset b:0 c:0]) return NO;
    const char *keys[] = {"shadowOpacity", "shadowRadius"};
    for (unsigned i = 0; i < 2; i++) {
        uint64_t av = ig_diag_value(bridge, actual, keys[i]);
        uint64_t wv = ig_diag_value(bridge, wanted, keys[i]);
        if (!av || !wv) return NO;
        // Native CALayer opacity is a float; compare through a decimal number
        // with explicit tolerance rather than requiring exact binary equality.
        NSString *desired = ig_diag_text(bridge, wv);
        NSScanner *scanner = [NSScanner scannerWithString:desired];
        double value;
        if (![scanner scanDouble:&value] || !scanner.isAtEnd || !isfinite(value)) return NO;
        if ((int64_t)[bridge send:av selector:"compare:" a:ig_number(bridge.proc, value - 0.00001) b:0 c:0] < 0 ||
            (int64_t)[bridge send:av selector:"compare:" a:ig_number(bridge.proc, value + 0.00001) b:0 c:0] > 0) return NO;
    }
    return YES;
}

// Keep only the dedicated native shadow visible. Ancestor visibility, geometry,
// sensor masking and the Island's content are left under system control.
static uint64_t ig_presentation_key(RemoteCall *proc) {
    return ig_string(proc, "lara.nativeGlow.presentation.v5");
}

static BOOL ig_main_two_objects(IGDiagnosticBridge *bridge, uint64_t target,
                                const char *selectorName, uint64_t first, uint64_t second) {
    uint64_t selector = remote_sel(bridge.proc, selectorName);
    uint64_t signature = [bridge send:target selector:"methodSignatureForSelector:" a:selector b:0 c:0];
    if (!signature || [bridge send:signature selector:"numberOfArguments" a:0 b:0 c:0] != 4) return NO;
    for (uint64_t i = 2; i < 4; i++) {
        uint64_t type = [bridge send:signature selector:"getArgumentTypeAtIndex:" a:i b:0 c:0];
        if (![ig_read_cstring(bridge.proc, type, 8) hasPrefix:@"@"]) return NO;
    }
    uint64_t invocation = [bridge send:remote_getClass(bridge.proc, "NSInvocation")
        selector:"invocationWithMethodSignature:" a:signature b:0 c:0];
    if (!invocation) return NO;
    [bridge send:bridge.operations selector:"addObject:" a:invocation b:0 c:0];
    [bridge send:invocation selector:"setTarget:" a:target b:0 c:0];
    [bridge send:invocation selector:"setSelector:" a:selector b:0 c:0];
    uint64_t scratch = RemoteArbCall(bridge.proc, malloc, sizeof(uint64_t));
    if (!scratch) return NO;
    @try {
        if (![bridge.proc remote_write64:scratch value:first]) return NO;
        [bridge send:invocation selector:"setArgument:atIndex:" a:scratch b:2 c:0];
        if (![bridge.proc remote_write64:scratch value:second]) return NO;
        [bridge send:invocation selector:"setArgument:atIndex:" a:scratch b:3 c:0];
        [bridge send:invocation selector:"retainArguments" a:0 b:0 c:0];
        return [bridge readOnMain:invocation selector:"invoke" argument:0] != 0 && !bridge.failed;
    } @finally {
        RemoteArbCall(bridge.proc, free, scratch);
    }
}

// NSValue boxes the CGSize for CALayer KVC and animation endpoints.
static uint64_t ig_shadow_zero_offset(IGDiagnosticBridge *bridge) {
    const CGSize offset = CGSizeZero;
    const char *type = @encode(CGSize);
    size_t length = sizeof(offset) + strlen(type) + 1;
    uint64_t buffer = RemoteArbCall(bridge.proc, malloc, length);
    if (!buffer) return 0;
    uint64_t value = 0;
    @try {
        if ([bridge.proc remote_write:buffer from:&offset size:sizeof(offset)] &&
            [bridge.proc remote_write:buffer + sizeof(offset) from:type size:strlen(type) + 1])
            value = [bridge send:remote_getClass(bridge.proc, "NSValue")
                selector:"valueWithBytes:objCType:" a:buffer b:buffer + sizeof(offset) c:0];
    } @finally {
        RemoteArbCall(bridge.proc, free, buffer);
    }
    return value;
}

static uint64_t ig_frozen_shadow_group(IGDiagnosticBridge *bridge, double radius, double opacity, uint64_t offset) {
    uint64_t children = [bridge send:remote_getClass(bridge.proc, "NSMutableArray") selector:"array" a:0 b:0 c:0];
    // Absolute values keep system shadow-opacity changes from brightening the glow.
    const char *paths[] = {"hidden", "shadowOpacity", "shadowRadius", "shadowOffset"};
    uint64_t values[] = {ig_number(bridge.proc, 0), ig_number(bridge.proc, opacity),
                         ig_number(bridge.proc, radius), offset};
    for (unsigned i = 0; i < 4; i++) {
        uint64_t path = ig_string(bridge.proc, paths[i]);
        uint64_t animation = ig_msg(bridge.proc, remote_getClass(bridge.proc, "CABasicAnimation"), "animationWithKeyPath:", path, 0);
        ig_release(bridge.proc, path);
        uint64_t config = [bridge send:remote_getClass(bridge.proc, "NSMutableDictionary") selector:"dictionary" a:0 b:0 c:0];
        BOOL ready = animation && ig_put(bridge.proc, config, "fromValue", values[i]) &&
            ig_put(bridge.proc, config, "toValue", values[i]) &&
            ig_put(bridge.proc, config, "duration", ig_number(bridge.proc, 1)) &&
            ig_put(bridge.proc, config, "additive", ig_number(bridge.proc, 0));
        if (!ready || ![bridge readOnMain:animation selector:"setValuesForKeysWithDictionary:" argument:config]) return 0;
        [bridge send:children selector:"addObject:" a:animation b:0 c:0];
    }
    uint64_t group = ig_msg(bridge.proc, remote_getClass(bridge.proc, "CAAnimationGroup"), "animation", 0, 0);
    uint64_t config = [bridge send:remote_getClass(bridge.proc, "NSMutableDictionary") selector:"dictionary" a:0 b:0 c:0];
    uint64_t fill = ig_string(bridge.proc, "both");
    BOOL ready = group && ig_put(bridge.proc, config, "animations", children) &&
        ig_put(bridge.proc, config, "duration", ig_number(bridge.proc, 1)) &&
        ig_put(bridge.proc, config, "speed", ig_number(bridge.proc, 0)) &&
        ig_put(bridge.proc, config, "timeOffset", ig_number(bridge.proc, 0.5)) &&
        ig_put(bridge.proc, config, "removedOnCompletion", ig_number(bridge.proc, 0)) &&
        ig_put(bridge.proc, config, "fillMode", fill);
    ig_release(bridge.proc, fill);
    if (!ready || ![bridge readOnMain:group selector:"setValuesForKeysWithDictionary:" argument:config]) return 0;
    return group;
}

static BOOL ig_restore_presentation(IGDiagnosticBridge *bridge, uint64_t layer, uint64_t old) {
    uint64_t key = ig_presentation_key(bridge.proc);
    BOOL sent = old ? ig_main_two_objects(bridge, layer, "addAnimation:forKey:", old, key)
        : [bridge readOnMain:layer selector:"removeAnimationForKey:" argument:key] != 0;
    uint64_t readback = [bridge readOnMain:layer selector:"animationForKey:" argument:key];
    ig_release(bridge.proc, key);
    return sent && !bridge.failed && (old ? readback != 0 : readback == 0);
}

static BOOL ig_attach_presentation(IGDiagnosticBridge *bridge, uint64_t layer, uint64_t group) {
    uint64_t key = ig_presentation_key(bridge.proc);
    BOOL sent = ig_main_two_objects(bridge, layer, "addAnimation:forKey:", group, key);
    uint64_t readback = sent ? [bridge readOnMain:layer selector:"animationForKey:" argument:key] : 0;
    ig_release(bridge.proc, key);
    uint64_t children = [bridge send:readback selector:"animations" a:0 b:0 c:0];
    if (bridge.failed || !readback || [bridge send:children selector:"count" a:0 b:0 c:0] != 4) return NO;
    uint64_t wantedChildren = [bridge send:group selector:"animations" a:0 b:0 c:0];
    for (unsigned i = 0; i < 4; i++) {
        uint64_t child = [bridge send:children selector:"objectAtIndex:" a:i b:0 c:0];
        uint64_t wantedChild = [bridge send:wantedChildren selector:"objectAtIndex:" a:i b:0 c:0];
        uint64_t path = [bridge send:child selector:"keyPath" a:0 b:0 c:0];
        uint64_t wantedPath = [bridge send:wantedChild selector:"keyPath" a:0 b:0 c:0];
        if (!path || ![bridge send:path selector:"isEqualToString:" a:wantedPath b:0 c:0] ||
            [bridge send:child selector:"isAdditive" a:0 b:0 c:0] != [bridge send:wantedChild selector:"isAdditive" a:0 b:0 c:0]) return NO;
        const char *endpoints[] = {"fromValue", "toValue"};
        for (unsigned j = 0; j < 2; j++) {
            uint64_t value = [bridge send:child selector:endpoints[j] a:0 b:0 c:0];
            uint64_t wantedValue = [bridge send:wantedChild selector:endpoints[j] a:0 b:0 c:0];
            if (!value || !wantedValue ||
                ![bridge send:value selector:"isEqual:" a:wantedValue b:0 c:0]) return NO;
        }
    }
    // Confirm the paused group and its property values survived CALayer's copy.
    const char *groupFields[] = {"speed", "timeOffset", "duration", "removedOnCompletion"};
    uint64_t keys = ig_diag_keys(bridge, groupFields, 4);
    uint64_t got = [bridge readOnMain:readback selector:"dictionaryWithValuesForKeys:" argument:keys];
    double expected[] = {0, 0.5, 1, 0};
    for (unsigned i = 0; i < 4; i++) {
        uint64_t value = ig_diag_value(bridge, got, groupFields[i]);
        if (!value || (int64_t)[bridge send:value selector:"compare:" a:ig_number(bridge.proc, expected[i]) b:0 c:0] != 0) return NO;
    }
    return !bridge.failed;
}

NSString *dynamic_island_apply_native(RemoteCall *proc, bool enabled,
                                      double red, double green, double blue,
                                      double radius, double opacity, bool keepVisible) {
    if (!proc) return @"Island Glow -> failed [NO_REMOTECALL]";
    if (!isfinite(red) || !isfinite(green) || !isfinite(blue) || !isfinite(radius) ||
        !isfinite(opacity) || red < 0 || red > 1 || green < 0 || green > 1 ||
        blue < 0 || blue > 1 || radius < 1 || radius > 40 || opacity < 0 || opacity > 1)
        return @"Island Glow -> failed [INVALID_PARAMETERS]";
    NSMutableString *trace = [NSMutableString stringWithFormat:
        @"Native Island shadow / %@\niOS: %@\nTarget pid: %d\n",
        enabled ? @"Apply" : @"Restore", [[NSProcessInfo processInfo] operatingSystemVersionString], proc.pid];
    // Cosmetic compatibility is checked against the instantiated native classes
    // and shadow properties below, rather than an OS build-string allowlist.
    IGDiagnosticBridge *bridge = [IGDiagnosticBridge new];
    bridge.proc = proc; bridge.selectors = [NSMutableDictionary dictionary];
    uint64_t pool = ig_msg(proc, ig_msg(proc, remote_getClass(proc, "NSAutoreleasePool"), "alloc", 0, 0), "init", 0, 0);
    bridge.operations = ig_msg(proc, ig_msg(proc, remote_getClass(proc, "NSMutableArray"), "alloc", 0, 0), "init", 0, 0);
    NSMutableArray<NSDictionary *> *targets = [NSMutableArray array];
    NSString *failure = nil;
    unsigned touched = 0;
    @try {
        uint64_t containerClass = remote_getClass(proc, "SBSystemApertureContainerView");
        uint64_t name = remote_alloc_str(proc, "_shadowView");
        uint64_t ivar = name && containerClass ? RemoteArbCall(proc, class_getInstanceVariable, containerClass, name) : 0;
        if (name && !proc.trojanMemIsStackFallback) RemoteArbCall(proc, free, name);
        if (!containerClass || !ivar) return @"Island Glow -> failed [NO_NATIVE_SHADOW_IVAR]";
        uint64_t threadClass = remote_getClass(proc, "NSThread");
        uint64_t actualThread = [bridge readOnMain:threadClass selector:"currentThread" argument:0];
        uint64_t mainThread = [bridge send:threadClass selector:"mainThread" a:0 b:0 c:0];
        if (bridge.failed || !actualThread || actualThread != mainThread)
            return [NSString stringWithFormat:@"Island Glow -> failed [MAIN_BRIDGE]: %@", bridge.failureReason ?: @"thread identity mismatch"];
        const char *viewNames[] = {"subviews", "hidden", "alpha"};
        const char *containerNames[] = {"shadowView", "shadowStyle", "frame", "hidden", "alpha"};
        const char *layerNames[] = {"shadowColor", "shadowOpacity", "shadowRadius", "shadowOffset"};
        uint64_t viewKeys = ig_diag_keys(bridge, viewNames, 3);
        uint64_t containerKeys = ig_diag_keys(bridge, containerNames, 5);
        uint64_t layerKeys = ig_diag_keys(bridge, layerNames, 4);
        uint64_t app = [bridge readOnMain:remote_getClass(proc, "UIApplication") selector:"sharedApplication" argument:0];
        uint64_t windows = [bridge readOnMain:app selector:"windows" argument:0];
        uint64_t n = [bridge send:windows selector:"count" a:0 b:0 c:0];
        uint64_t windowClass = remote_getClass(proc, "SBSystemApertureWindow");
        uint64_t queue[256]; unsigned head = 0, tail = 0;
        if (!windows || !windowClass || n > 64) return @"Island Glow -> failed [WINDOW_LIST]";
        for (uint64_t i = 0; i < n; i++) {
            uint64_t window = [bridge send:windows selector:"objectAtIndex:" a:i b:0 c:0];
            if ([bridge send:window selector:"isKindOfClass:" a:windowClass b:0 c:0]) queue[tail++] = window;
        }
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:20];
        while (head < tail && !bridge.failed && [deadline timeIntervalSinceNow] > 0) {
            uint64_t view = queue[head++];
            uint64_t snapshot = [bridge readOnMain:view selector:"dictionaryWithValuesForKeys:" argument:viewKeys];
            if (!snapshot) { failure = @"VIEW_SNAPSHOT"; break; }
            uint64_t hidden = ig_diag_value(bridge, snapshot, "hidden");
            uint64_t alpha = ig_diag_value(bridge, snapshot, "alpha");
            BOOL invisible = [bridge send:hidden selector:"boolValue" a:0 b:0 c:0] ||
                (alpha && (int64_t)[bridge send:alpha selector:"compare:" a:ig_number(proc, 0.001) b:0 c:0] <= 0);
            // Include pre-existing hidden containers, so they are prepared before
            // a tap makes them active. Their ancestors are not forced visible.
            (void)invisible;
            if ([bridge send:view selector:"isKindOfClass:" a:containerClass b:0 c:0]) {
                uint64_t data = [bridge readOnMain:view selector:"dictionaryWithValuesForKeys:" argument:containerKeys];
                uint64_t shadow = ig_diag_value(bridge, data, "shadowView");
                uint64_t layer = [bridge readOnMain:shadow selector:"layer" argument:0];
                [trace appendFormat:@"container=0x%llx frame=%@ style=%@ shadowView=0x%llx layer=0x%llx\n",
                    view, ig_diag_text(bridge, ig_diag_value(bridge, data, "frame")),
                    ig_diag_text(bridge, ig_diag_value(bridge, data, "shadowStyle")), shadow, layer];
                if (!layer) { failure = @"NATIVE_SHADOW_UNAVAILABLE"; break; }
                BOOL duplicate = NO;
                for (NSDictionary *target in targets) if ([target[@"layer"] unsignedLongLongValue] == layer) duplicate = YES;
                if (!duplicate) {
                    if (targets.count >= 8) { failure = @"TARGET_LIMIT"; break; }
                    uint64_t baseline = RemoteArbCall(proc, objc_getAssociatedObject, layer, ig_native_session_key(proc));
                    if (enabled || baseline) {
                        uint64_t before = [bridge readOnMain:layer selector:"dictionaryWithValuesForKeys:" argument:layerKeys];
                        if (!before) { failure = @"SHADOW_SNAPSHOT"; break; }
                        // Earlier sessions saved only color, opacity and radius. Offset has
                        // not been modified by those versions, so preserve its current value.
                        if (baseline && !ig_diag_value(bridge, baseline, "shadowOffset")) {
                            uint64_t extended = ig_msg(proc, remote_getClass(proc, "NSMutableDictionary"),
                                "dictionaryWithDictionary:", baseline, 0);
                            if (!extended || !ig_put(proc, extended, "shadowOffset",
                                ig_diag_value(bridge, before, "shadowOffset"))) {
                                failure = @"SHADOW_BASELINE"; break;
                            }
                            baseline = extended;
                        }
                        uint64_t animationKey = ig_presentation_key(proc);
                        uint64_t previousAnimation = [bridge readOnMain:layer selector:"animationForKey:" argument:animationKey];
                        ig_release(proc, animationKey);
                        uint64_t visibilityKey = ig_string(proc, "hidden");
                        uint64_t shadowHidden = [bridge readOnMain:shadow selector:"valueForKey:" argument:visibilityKey];
                        ig_release(proc, visibilityKey);
                        [trace appendFormat:@"  shadowHidden=%@ keepVisible=%d\n", ig_diag_text(bridge, shadowHidden), keepVisible];
                        [targets addObject:@{@"layer":@(layer), @"before":@(before), @"baseline":@(baseline), @"animation":@(previousAnimation), @"container":@(view)}];
                    }
                }
            }
            uint64_t children = ig_diag_value(bridge, snapshot, "subviews");
            uint64_t count = [bridge send:children selector:"count" a:0 b:0 c:0];
            if (count > 256 || tail + count > 256) { failure = @"TREE_LIMIT"; break; }
            for (uint64_t i = 0; i < count; i++) {
                uint64_t child = [bridge send:children selector:"objectAtIndex:" a:i b:0 c:0];
                if (child) queue[tail++] = child;
            }
        }
        if (!failure && (head < tail || bridge.failed)) failure = bridge.failureReason ?: @"TREE_TIME_LIMIT";
        if (failure) return [NSString stringWithFormat:@"Island Glow -> failed [%@]\n%@", failure, trace];
        if (!targets.count) return enabled
            ? @"Island Glow -> failed [NO_VISIBLE_NATIVE_SHADOW]: start music or a timer, reopen Lara, and Apply again. No app update is needed to retry."
            : @"No saved native shadows found in the current hierarchy.";
        uint64_t values = [bridge send:remote_getClass(proc, "NSMutableDictionary") selector:"dictionary" a:0 b:0 c:0];
        uint64_t centeredOffset = enabled ? ig_shadow_zero_offset(bridge) : 0;
        if (enabled && !centeredOffset) return @"Island Glow -> failed [OFFSET_PARAMETERS]";
        if (enabled) {
            char rgba[128]; snprintf(rgba, sizeof(rgba), "%.6f %.6f %.6f 1", red, green, blue);
            uint64_t text = ig_string(proc, rgba);
            uint64_t ci = ig_msg(proc, remote_getClass(proc, "CIColor"), "colorWithString:", text, 0);
            ig_release(proc, text);
            uint64_t color = ig_msg(proc, remote_getClass(proc, "UIColor"), "colorWithCIColor:", ci, 0);
            uint64_t cg = ig_msg(proc, color, "CGColor", 0, 0);
            if (!ig_put(proc, values, "shadowColor", cg) ||
                !ig_put(proc, values, "shadowOffset", centeredOffset) ||
                !ig_put(proc, values, "shadowRadius", ig_number(proc, radius)) ||
                !ig_put(proc, values, "shadowOpacity", ig_number(proc, keepVisible ? 0 : opacity)))
                return @"Island Glow -> failed [COLOR_PARAMETERS]";
        }
        uint64_t presentation = enabled && keepVisible ? ig_frozen_shadow_group(bridge, radius, opacity, centeredOffset) : 0;
        if (enabled && keepVisible && !presentation) return @"Island Glow -> failed [PRESENTATION_CONFIG]";
        for (NSDictionary *target in targets) {
            uint64_t layer = [target[@"layer"] unsignedLongLongValue];
            uint64_t before = [target[@"before"] unsignedLongLongValue];
            uint64_t baseline = [target[@"baseline"] unsignedLongLongValue];
            if (enabled) RemoteArbCall(proc, objc_setAssociatedObject, layer,
                ig_native_session_key(proc), baseline ?: before, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            uint64_t wanted = enabled ? values : baseline;
            touched++;
            [bridge readOnMain:layer selector:"setValuesForKeysWithDictionary:" argument:wanted];
            BOOL presentationOK = enabled && keepVisible ? ig_attach_presentation(bridge, layer, presentation)
                : ig_restore_presentation(bridge, layer, 0);
            uint64_t actual = [bridge readOnMain:layer selector:"dictionaryWithValuesForKeys:" argument:layerKeys];
            if (bridge.failed || !presentationOK || !ig_native_equal(bridge, actual, wanted, enabled)) {
                failure = bridge.failureReason ?: @"PARAMETER_VERIFICATION";
                break;
            }
        }
        if (failure) {
            BOOL restored = YES;
            for (unsigned i = 0; i < touched; i++) {
                NSDictionary *target = targets[i];
                uint64_t layer = [target[@"layer"] unsignedLongLongValue], before = [target[@"before"] unsignedLongLongValue];
                bridge.failed = NO; bridge.failureReason = nil;
                [bridge readOnMain:layer selector:"setValuesForKeysWithDictionary:" argument:before];
                uint64_t actual = [bridge readOnMain:layer selector:"dictionaryWithValuesForKeys:" argument:layerKeys];
                BOOL valuesOK = !bridge.failed && ig_native_equal(bridge, actual, before, NO);
                bridge.failed = NO; bridge.failureReason = nil;
                BOOL animationOK = ig_restore_presentation(bridge, layer, [target[@"animation"] unsignedLongLongValue]);
                BOOL ok = valuesOK && animationOK;
                restored = restored && ok;
                if (ok && enabled && ![target[@"baseline"] unsignedLongLongValue])
                    RemoteArbCall(proc, objc_setAssociatedObject, layer, ig_native_session_key(proc), 0, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            }
            return [NSString stringWithFormat:@"Island Glow -> failed [%@] rollbackVerified=%d\n%@", failure, restored, trace];
        }
        if (!enabled) for (NSDictionary *target in targets) RemoteArbCall(proc, objc_setAssociatedObject,
            [target[@"layer"] unsignedLongLongValue], ig_native_session_key(proc), 0, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        return [NSString stringWithFormat:@"%@ %lu native shadow layer(s); parameters verified.\n%@\n%@",
            enabled ? @"Configured" : @"Restored", (unsigned long)targets.count, trace,
            enabled ? (keepVisible ? @"Native shadow visibility/radius presentation pinned; absolute intensity and centered offset installed. Geometry and ancestor visibility remain system-controlled. " : @"Presentation hold disabled. iOS controls shadow visibility/intensity.") : @"Current discovered layers restored to saved values."];
    } @finally {
        ig_msg(proc, pool, "drain", 0, 0);
        if (bridge.operations) [bridge send:bridge.operations selector:"performSelectorOnMainThread:withObject:waitUntilDone:"
            a:remote_sel(proc, "release") b:0 c:1];
    }
}

// Status palette helpers and cleanup of obsolete v6 filters.
static NSArray<NSNumber *> *sb_parse_hex(id value) {
    if (![value isKindOfClass:[NSString class]] || [value length] != 7 || ![value hasPrefix:@"#"]) return nil;
    NSScanner *scanner = [NSScanner scannerWithString:[value substringFromIndex:1]];
    unsigned int rgb;
    if (![scanner scanHexInt:&rgb] || !scanner.isAtEnd) return nil;
    return @[@(((rgb >> 16) & 255) / 255.0), @(((rgb >> 8) & 255) / 255.0), @((rgb & 255) / 255.0)];
}

static BOOL sb_is_owned_filter(IGDiagnosticBridge *bridge, uint64_t filter) {
    if (![bridge send:filter selector:"respondsToSelector:" a:remote_sel(bridge.proc, "name") b:0 c:0]) return NO;
    uint64_t name = [bridge readOnMain:filter selector:"name" argument:0];
    uint64_t prefix = ig_string(bridge.proc, "lara.statusColors.");
    BOOL owned = [bridge send:name selector:"hasPrefix:" a:prefix b:0 c:0] != 0;
    ig_release(bridge.proc, prefix);
    return owned;
}


NSString *lara_inspect_effect_apis(RemoteCall *proc) {
    if (!proc || proc.isBroken || !proc.isTargetAlive)
        return @"Effect API inspection failed: RemoteCall is not ready.";

    // Query only Objective-C class/method metadata. No view creation, property
    // changes, timers or guesses about private layouts on another iOS build.
    NSArray<NSArray<NSString *> *> *checks = @[
        @[@"Lock-screen clock", @"CSProminentDisplayView", @"timeView"],
        @[@"Lock-screen time view", @"CSProminentTimeView"],
        @[@"Lock-screen window", @"SBCoverSheetWindow"],
        @[@"Dynamic Island", @"SBSystemApertureContainerView", @"shadowView"],
        @[@"Dynamic Island window", @"SBSystemApertureWindow"],
        @[@"Home Screen snow host", @"SBRootFolderView"],
        @[@"Home Screen snow fallback", @"SBIconContentView"],
        @[@"Gravity / icon shapes", @"SBIconView", @"iconImageView"],
        @[@"Icon artwork", @"SBIconImageView"],
        @[@"Status clock accessor", @"UIApplication", @"statusBarStateAggregator"]
    ];
    NSMutableString *report = [NSMutableString string];
    for (NSArray<NSString *> *check in checks) {
        if (proc.isBroken || !proc.isTargetAlive)
            return [@"Effect API inspection failed: RemoteCall session was lost.\n" stringByAppendingString:report];
        uint64_t cls = remote_getClass(proc, check[1].UTF8String);
        BOOL present = cls != 0;
        if (present && check.count == 3) {
            uint64_t selector = remote_sel(proc, check[2].UTF8String);
            present = selector && ig_msg(proc, cls, "instancesRespondToSelector:", selector, 0) != 0;
        }
        if (proc.isBroken || !proc.isTargetAlive)
            return [@"Effect API inspection failed: RemoteCall session was lost.\n" stringByAppendingString:report];
        [report appendFormat:@"%@: %@ (%@%@)\n", check[0],
            present ? @"API found" : @"API missing",
            check[1], check.count == 3 ? [@"." stringByAppendingString:check[2]] : @""];
    }
    return [@"Effect API inspection complete. API presence does not confirm visual compatibility.\n" stringByAppendingString:report];
}

#include "Gravity.h"

#include "StatusBarPalette.h"

#include "AnimeClock.h"

#include "HomeSnow.h"


#include "StatusBarClock.h"

#include "IconShapes.h"
