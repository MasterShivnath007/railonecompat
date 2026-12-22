#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <substrate.h>
#import <dlfcn.h>
#import <stdio.h>
#import <string.h>
#import <unistd.h>
#import <fcntl.h>
#import <dispatch/dispatch.h>
#import <mach-o/dyld.h>
#include <stdlib.h>
#include <stdint.h>
#include <strings.h>
#include <errno.h>
#include <sys/stat.h>

static void WLog(NSString *fmt, ...);

static void wr_hit(SEL cmd, const char *val) {
    @try {
        const char *home = getenv("HOME");
        if (!home) return;
        char path[512];
        snprintf(path, sizeof(path), "%s/Documents/rc-hits.txt", home);
        int fd = open(path, O_WRONLY|O_CREAT|O_APPEND, 0644);
        if (fd < 0) return;
        const char *sel = sel_getName(cmd);
        if (!sel) sel = "?";
        char buf[256];
        int n = snprintf(buf, sizeof(buf), "%s=%s\n", sel, val);
        if (n > 0) write(fd, buf, (size_t)n);
        close(fd);
    } @catch (id e) {
    }
}

static BOOL wr_retNO(id self, SEL _cmd) { wr_hit(_cmd, "NO"); return NO; }
static id wr_retObjNO(id self, SEL _cmd) { wr_hit(_cmd, "@NO"); return @NO; }
static id wr_retObjEmpty(id self, SEL _cmd) { wr_hit(_cmd, "@empty"); return @""; }
static id wr_retObjArray(id self, SEL _cmd) { wr_hit(_cmd, "@[]"); return @[]; }
static id wr_retZeroNum(id self, SEL _cmd) { wr_hit(_cmd, "@0"); return @0; }
static unsigned int wr_zeroInt(id self, SEL _cmd) { wr_hit(_cmd, "0"); return 0; }
static int wr_negOneInt(id self, SEL _cmd) { wr_hit(_cmd, "-1"); return -1; }
static long long wr_zeroLong(id self, SEL _cmd) { wr_hit(_cmd, "0"); return 0; }

static BOOL WRHas(NSString *low, NSArray *keys) {
    for (NSString *k in keys) if ([low rangeOfString:k].location != NSNotFound) return YES;
    return NO;
}

static void RCHookByEncoding(Class c, Method m, NSString *selectorName, BOOL isClass) {
    @try {
        const char *enc = method_getTypeEncoding(m);
        char t = enc ? enc[0] : 0;
        NSString *low = [selectorName lowercaseString];
        IMP imp = NULL;
        NSString *kind = nil;
        NSArray *boolKeys = @[@"jail", @"root", @"harm", @"detect", @"tamper", @"hook", @"debug", @"emul", @"integrity", @"proxy", @"screen", @"vulner", @"runtimehook", @"checkmethod", @"checkfor"];
        NSArray *intKeys = @[@"checkmethod", @"getrootbeer", @"count", @"detected"];
        if (t == 'B' || t == 'c') {
            if (!WRHas(low, boolKeys)) { WLog(@"hook SKIP bool-class %@ %@", NSStringFromClass(c), selectorName); return; }
            imp = (IMP)wr_retNO; kind = @"BOOL";
        } else if (t == '@') {
            if ([low rangeOfString:@"getrootbeercount"].location != NSNotFound) { imp = (IMP)wr_retZeroNum; kind = @"id(@0)"; }
            else if ([low rangeOfString:@"list"].location != NSNotFound || [low rangeOfString:@"array"].location != NSNotFound) { imp = (IMP)wr_retObjArray; kind = @"id(@[])"; }
            else if ([low rangeOfString:@"string"].location != NSNotFound || [low rangeOfString:@"detection"].location != NSNotFound || [low rangeOfString:@"detectin"].location != NSNotFound || [low rangeOfString:@"sniff"].location != NSNotFound) { imp = (IMP)wr_retObjEmpty; kind = @"id(@empty)"; }
            else if ([low rangeOfString:@"isjailbroken"].location != NSNotFound || [low rangeOfString:@"isdevicejailbroken"].location != NSNotFound || [low rangeOfString:@"jailbroken"].location != NSNotFound || [low rangeOfString:@"isrooted"].location != NSNotFound || [low rangeOfString:@"isjail"].location != NSNotFound) { imp = (IMP)wr_retObjNO; kind = @"id(@NO)"; }
            else { WLog(@"hook SKIP unknown-id %@ %@ enc=%s", NSStringFromClass(c), selectorName, enc ? enc : "?"); return; }
        } else if (t == 'q' || t == 'Q' || t == 'l' || t == 'L') {
            if (!WRHas(low, intKeys)) { WLog(@"hook SKIP int-class %@ %@", NSStringFromClass(c), selectorName); return; }
            imp = (IMP)wr_zeroLong; kind = @"long";
        } else if (t == 'i' || t == 'I' || t == 's' || t == 'S') {
            if (!WRHas(low, intKeys)) { WLog(@"hook SKIP int-class %@ %@", NSStringFromClass(c), selectorName); return; }
            // AppProtecttXC TweakCheck -checkMethod returns an open() fd for
            // /var/lib/dpkg/status, or -1 when absent. -1 is the clean value.
            if ([low rangeOfString:@"checkmethod"].location != NSNotFound) { imp = (IMP)wr_negOneInt; kind = @"int(-1)"; }
            else { imp = (IMP)wr_zeroInt; kind = @"int"; }
        } else {
            WLog(@"hook SKIP enc=%s %@ %@", enc ? enc : "?", NSStringFromClass(c), selectorName);
            return;
        }
        method_setImplementation(m, imp);
        WLog(@"hooked %@ %@%@ enc=%s kind=%@", NSStringFromClass(c), isClass ? @"+" : @"-", selectorName, enc, kind);
    } @catch (id ex) {
        WLog(@"hook encoding error %@", [ex description]);
    }
}

static void RCScanClasses(void) {
    @try {
        unsigned int n = objc_getClassList(NULL, 0);
        Class *buf = (Class *)calloc(n ? n : 1, sizeof(Class));
        if (!buf) return;
        unsigned int got = objc_getClassList(buf, n);
        WLog(@"objc class count=%u got=%u", n, got);
        int lines = 0;
        NSArray *keepKeys = @[@"appprotectt", @"iossecurity", @"jailbreak", @"tweakcheck", @"cyf", @"rjsniffer"];
        NSArray *hookKeys = @[@"appprotectt", @"iossecurity", @"jailbreak", @"harm", @"tweakcheck"];
        NSArray *methodKeys = @[@"jail", @"rootbeer", @"root", @"harm", @"detect", @"tamper", @"hook", @"debug", @"emul", @"integrity", @"proxy", @"screen", @"check", @"verify", @"sniff"];
        NSArray *skipNames = @[@"init", @"dealloc", @"class", @"self", @"hash", @"isequal:", @"description", @"debugdescription", @"respondstoselector:", @"methodsignatureforselector:", @"forwardinvocation:", @"superclass", @"zone", @"copy", @"mutablecopy", @"setvalue:forkey:", @"valueforkey:"];
        for (unsigned int i = 0; i < got && lines < 800; i++) {
            NSString *cn = [NSString stringWithUTF8String:class_getName(buf[i])];
            NSString *low = [cn lowercaseString];
            BOOL keep = NO;
            for (NSString *k in keepKeys) if ([low rangeOfString:k].location != NSNotFound) { keep = YES; break; }
            if (!keep) continue;
            WLog(@"classlist %@", cn); lines++;
            if ([low rangeOfString:@"appprotecttalertviewcontroller"].location != NSNotFound) {
                WLog(@"ALERT VC FOUND %@ (no hooks)", cn);
            }
            BOOL doHooks = NO;
            for (NSString *k in hookKeys) if ([low rangeOfString:k].location != NSNotFound) { doHooks = YES; break; }
            if (!doHooks) continue;
            Class c = buf[i];
            for (int cm = 0; cm < 2; cm++) {
                Class target = cm ? object_getClass(c) : c;
                unsigned int mn = 0;
                Method *ms = class_copyMethodList(target, &mn);
                for (unsigned int j = 0; j < mn && lines < 800; j++) {
                    NSString *sn = NSStringFromSelector(method_getName(ms[j]));
                    NSString *slow = [sn lowercaseString];
                    BOOL skip = NO;
                    for (NSString *b in skipNames) if ([slow isEqualToString:b]) { skip = YES; break; }
                    if (skip) continue;
                    BOOL mkeep = NO;
                    for (NSString *k in methodKeys) if ([slow rangeOfString:k].location != NSNotFound) { mkeep = YES; break; }
                    if (!mkeep) continue;
                    const char *enc = method_getTypeEncoding(ms[j]);
                    WLog(@"method %@ %@%@ enc=%s", cn, cm ? @"+" : @"-", sn, enc ? enc : "?"); lines++;
                    if (enc && (enc[0] == 'v')) { WLog(@"hook SKIP void %@ %@", cn, sn); continue; }
                    RCHookByEncoding(c, ms[j], sn, cm ? YES : NO);
                }
                if (ms) free(ms);
            }
        }
        WLog(@"scan done lines=%d", lines);
        free(buf);
    } @catch (id ex) {
        WLog(@"scan error %@", [ex description]);
    }
}

static void WLog(NSString *fmt, ...) {
    @try {
        va_list args;
        va_start(args, fmt);
        NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
        va_end(args);
        NSDateFormatter *df = [[NSDateFormatter alloc] init];
        [df setDateFormat:@"yyyy-MM-dd HH:mm:ss"];
        NSString *line = [NSString stringWithFormat:@"[%@] %@\n", [df stringFromDate:[NSDate date]], msg];
        const char *u = [line UTF8String];
        const char *paths[4] = { NULL, NULL, NULL, NULL };
        paths[0] = "/var/mobile/Library/Logs/RailOneCompat.log";
        NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        if (docs) paths[1] = [[docs stringByAppendingPathComponent:@"RailOneCompat.log"] UTF8String];
        for (int i = 0; i < 2; i++) {
            @try {
                if (paths[i]) {
                    FILE *f = fopen(paths[i], "a");
                    if (f) { fputs(u, f); fclose(f); }
                }
            } @catch (id ex) {
            }
        }
        NSLog(@"[RC] %@", msg);
    } @catch (id ex) {
    }
}

static BOOL wr_no(id self, SEL _cmd) { wr_hit(_cmd, "NO"); return NO; }
static id wr_nsno(id self, SEL _cmd) { wr_hit(_cmd, "@NO"); return @NO; }
static id wr_empty(id self, SEL _cmd) { wr_hit(_cmd, "@empty"); return @""; }
static BOOL wr_harmNo(id self, SEL _cmd) { wr_hit(_cmd, "NO"); return NO; }
static id wr_harmNsNo(id self, SEL _cmd) { wr_hit(_cmd, "@[]"); return @[]; }

static void WRHookInst(Class c, const char *sel, IMP imp) {
    @try {
        if (!c) { WLog(@"hook missing class sel=%s", sel); return; }
        Method m = class_getInstanceMethod(c, sel_registerName(sel));
        if (m) {
            method_setImplementation(m, imp);
            WLog(@"hooked %@ %@", NSStringFromClass(c), [NSString stringWithUTF8String:sel]);
        } else {
            WLog(@"missing %@ %@", NSStringFromClass(c), [NSString stringWithUTF8String:sel]);
        }
    } @catch (id ex) {
    }
}

static void WRHookEither(Class c, const char *sel, IMP imp) {
    @try {
        WLog(@"class %@ present=%d", c ? NSStringFromClass(c) : @"(nil)", c ? 1 : 0);
        if (!c) return;
        SEL s = sel_registerName(sel);
        Method im = class_getInstanceMethod(c, s);
        Method cm = class_getClassMethod(c, s);
        WLog(@"method %@ inst=%d class=%d", [NSString stringWithUTF8String:sel], im ? 1 : 0, cm ? 1 : 0);
        if (im) { method_setImplementation(im, imp); WLog(@"hooked(inst) %@ %@", NSStringFromClass(c), [NSString stringWithUTF8String:sel]); }
        if (cm) { method_setImplementation(cm, imp); WLog(@"hooked(class) %@ %@", NSStringFromClass(c), [NSString stringWithUTF8String:sel]); }
    } @catch (id ex) {
        WLog(@"either error %@", [ex description]);
    }
}

static void RCListMethods(Class c, BOOL classMethods) {
    @try {
        if (!c) { WLog(@"class ABSENT introspection"); return; }
        WLog(@"class PRESENT %@ (%@)", NSStringFromClass(c), classMethods ? @"meta" : @"instance");
        unsigned int n = 0;
        Method *ms = classMethods ? class_copyMethodList(object_getClass(c), &n) : class_copyMethodList(c, &n);
        int shown = 0;
        NSArray *keys = @[@"jail", @"root", @"tamper", @"hook", @"debug", @"emul", @"detect", @"ami", @"check", @"secure", @"fake", @"proxy"];
        for (unsigned int i = 0; i < n && shown < 40; i++) {
            NSString *nm = NSStringFromSelector(method_getName(ms[i]));
            NSString *low = [nm lowercaseString];
            BOOL keep = NO;
            for (NSString *k in keys) if ([low rangeOfString:k].location != NSNotFound) { keep = YES; break; }
            if (keep) {
                WLog(@"method %@ %@ enc=%s", classMethods ? @"+" : @"-", nm, method_getTypeEncoding(ms[i]));
                shown++;
            }
        }
        if (ms) free(ms);
    } @catch (id ex) {
        WLog(@"introspect error %@", [ex description]);
    }
}

static void RCHookMetaBOOL(Class c, NSArray *names) {
    @try {
        if (!c) return;
        Class mc = object_getClass(c);
        unsigned int n = 0;
        Method *ms = class_copyMethodList(mc, &n);
        for (unsigned int i = 0; i < n; i++) {
            NSString *nm = NSStringFromSelector(method_getName(ms[i]));
            for (NSString *want in names) {
                if ([nm caseInsensitiveCompare:want] == NSOrderedSame) {
                    const char *enc = method_getTypeEncoding(ms[i]);
                    WLog(@"metahook %@ +%@ enc=%s", NSStringFromClass(c), nm, enc);
                    if (enc && (enc[0] == 'B' || enc[0] == 'c')) method_setImplementation(ms[i], (IMP)wr_retNO);
                    else WLog(@"metahook SKIP ABI %@", nm);
                }
            }
        }
        if (ms) free(ms);
    } @catch (id ex) {
        WLog(@"metahook error %@", [ex description]);
    }
}

static void (*origHMC)(id, SEL, id, id) = NULL;

static void replHMC(id self, SEL _cmd, id call, id result) {
    @try {
        NSString *m = nil;
        @try { m = [call valueForKey:@"method"]; } @catch (id e) { m = nil; }
        if ([m isEqualToString:@"runprog"] || [m isEqualToString:@"runprog2"] || [m isEqualToString:@"runprog3"]) {
            WLog(@"plugin %@ -> NO", m);
            void (^cb)(id) = (void (^)(id))result;
            if (cb) cb(@NO);
            return;
        }
        if (origHMC) {
            origHMC(self, _cmd, call, result);
        } else {
            void (^cb)(id) = (void (^)(id))result;
            if (cb) cb(@NO);
        }
    } @catch (id ex) {
        WLog(@"plugin error %@", [ex description]);
    }
}

static void WRInstallPluginHook(void) {
    @autoreleasepool {
        @try {
            Class c = objc_getClass("_TtC22root_jailbreak_sniffer15RjsnifferPlugin");
            if (c) {
                SEL s = sel_registerName("handleMethodCall:result:");
                Method m = class_getInstanceMethod(c, s);
                if (m) {
                    MSHookMessageEx(c, s, (IMP)replHMC, (IMP *)&origHMC);
                    WLog(@"plugin hooked");
                    return;
                }
            }
        } @catch (id ex) {
        }
        static int tries = 0;
        if (tries++ < 160) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                WRInstallPluginHook();
            });
        } else {
            WLog(@"plugin NOT FOUND");
        }
    }
}

static void wra_logmsg(const char *key, const char *val) {
    @try {
        const char *home = getenv("HOME");
        if (!home) return;
        char path[512];
        snprintf(path, sizeof(path), "%s/Documents/rc-hits.txt", home);
        int fd = open(path, O_WRONLY|O_CREAT|O_APPEND, 0644);
        if (fd < 0) return;
        char buf[256];
        int n = snprintf(buf, sizeof(buf), "%s=%s\n", key, val);
        if (n > 0) write(fd, buf, (size_t)n);
        close(fd);
    } @catch (id e) {
    }
}

#if 0
static BOOL wra_sendControlAction(UIView *rootView, id target, NSString *selName) {
    if (!rootView) return NO;
    @try {
        if ([rootView isKindOfClass:[UIControl class]]) {
            UIControl *ctl = (UIControl *)rootView;
            NSArray *acts = [ctl actionsForTarget:target forControlEvent:UIControlEventTouchUpInside];
            if ([acts containsObject:selName] || [acts count] > 0) {
                [ctl sendActionsForControlEvents:UIControlEventTouchUpInside];
                wra_logmsg("alertAction", [selName UTF8String]);
                return YES;
            }
            NSArray *acts2 = [ctl actionsForTarget:nil forControlEvent:UIControlEventTouchUpInside];
            if ([acts2 containsObject:selName] || [acts2 count] > 0) {
                [ctl sendActionsForControlEvents:UIControlEventTouchUpInside];
                wra_logmsg("alertAction", [selName UTF8String]);
                return YES;
            }
        }
        for (UIView *sub in [rootView subviews]) {
            if (wra_sendControlAction(sub, target, selName)) return YES;
        }
    } @catch (id e) {
    }
    return NO;
}

#endif

#if 0
static UIViewController *wra_findAlertVC(void) {
    @try {
        for (UIWindow *w in [UIApplication sharedApplication].windows) {
            UIViewController *vc = [w rootViewController];
            while (vc) {
                NSString *cn = NSStringFromClass([vc class]);
                if ([cn rangeOfString:@"AppProtecttAlertViewController"].location != NSNotFound) return vc;
                UIViewController *next = [vc presentedViewController];
                if (next) { vc = next; continue; }
                break;
            }
        }
    } @catch (id e) {
    }
    return nil;
}

#if 0
static void wra_perform(id vc, NSString *selName) {
    @try {
        SEL s = NSSelectorFromString(selName);
        if ([vc respondsToSelector:s]) {
            ((void (*)(id, SEL, id))objc_msgSend)(vc, s, nil);
            wra_logmsg("alertPerform", [selName UTF8String]);
        }
    } @catch (id e) {
    }
}
#endif

#if 0
static void wra_collectViews(UIView *v, NSMutableString *out) {
    if (!v) return;
    @try {
        NSString *cls = NSStringFromClass([v class]);
        NSString *text = nil;
        if ([v isKindOfClass:[UILabel class]]) text = ((UILabel *)v).text;
        else if ([v isKindOfClass:[UIButton class]]) {
            UIButton *b = (UIButton *)v;
            text = [b currentTitle];
            if (!text || text.length == 0) text = [b accessibilityLabel];
        } else if ([v isKindOfClass:[UITextField class]]) {
            UITextField *tf = (UITextField *)v;
            text = [NSString stringWithFormat:@"%@ | ph=%@", tf.text ?: @"", tf.placeholder ?: @""];
        } else if ([v isKindOfClass:[UITextView class]]) text = ((UITextView *)v).text;
        BOOL sel = NO, en = YES;
        if ([v isKindOfClass:[UIControl class]]) { sel = ((UIControl *)v).selected; en = ((UIControl *)v).enabled; }
        if (text && text.length) {
            [out appendFormat:@"%@|%@|sel=%d|en=%d\n", cls, text, sel ? 1 : 0, en ? 1 : 0];
        }
        for (UIView *sub in [v subviews]) wra_collectViews(sub, out);
    } @catch (id e) {
    }
}

static void wra_dumpScreenTo(UIViewController *vc, NSString *pngName, NSString *txtName) {
    @try {
        UIWindow *win = vc ? [[vc view] window] : nil;
        if (!win) win = ((UIWindow *(*)(id, SEL))objc_msgSend)([UIApplication sharedApplication], sel_registerName("keyWindow"));
        if (!win) { for (UIWindow *w in [UIApplication sharedApplication].windows) { win = w; break; } }
        if (!win) return;
        UIGraphicsBeginImageContextWithOptions(win.bounds.size, NO, 0.0);
        [win drawViewHierarchyInRect:win.bounds afterScreenUpdates:YES];
        UIImage *img = UIGraphicsGetImageFromCurrentImageContext();
        UIGraphicsEndImageContext();
        NSData *png = img ? UIImagePNGRepresentation(img) : nil;
        NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSString *dir = [dirs firstObject];
        if (png && dir) [png writeToFile:[dir stringByAppendingPathComponent:pngName] atomically:YES];
        NSMutableString *ui = [NSMutableString string];
        [ui appendFormat:@"VC=%@ WIN=%@\n", vc ? NSStringFromClass([vc class]) : @"(gone)", NSStringFromClass([win class])];
        wra_collectViews(vc ? [vc view] : win, ui);
        if (dir) [ui writeToFile:[dir stringByAppendingPathComponent:txtName] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    } @catch (id e) {
    }
}

static void wra_dumpScreen(UIViewController *vc) {
    wra_dumpScreenTo(vc, @"rc-screen.png", @"rc-ui.txt");
    wra_logmsg("diagDump", "ok");
}

#endif

#if 0
static UIButton *wra_findButtonByTitle(UIView *root, NSString *needle) {
    if (!root) return nil;
    @try {
        if ([root isKindOfClass:[UIButton class]]) {
            UIButton *b = (UIButton *)root;
            NSString *t = [b currentTitle] ?: [b accessibilityLabel];
            if (b.enabled && t && [t rangeOfString:needle options:NSCaseInsensitiveSearch].location != NSNotFound) return b;
        }
        for (UIView *sub in [root subviews]) {
            UIButton *r = wra_findButtonByTitle(sub, needle);
            if (r) return r;
        }
    } @catch (id e) {
    }
    return nil;
}

static void wra_tapButton(UIButton *b) {
    if (b) [b sendActionsForControlEvents:UIControlEventTouchUpInside];
}

#endif

#if 0
static void wra_append(NSMutableString *out, int *count, NSString *line) {
    if (*count >= 200 || !line) return;
    [out appendString:line];
    [out appendString:@"\n"];
    (*count)++;
}

static void wra_walkControls(UIView *v, NSString *prefix, NSMutableString *out, int *count) {
    if (!v || *count >= 200) return;
    @try {
        if ([v isKindOfClass:[UIControl class]]) {
            UIControl *ctl = (UIControl *)v;
            NSString *title = @"";
            if ([v isKindOfClass:[UIButton class]]) {
                NSString *t = [(UIButton *)v currentTitle];
                if (t) title = t;
            }
            NSString *label = [v accessibilityLabel] ?: @"";
            NSMutableString *acts = [NSMutableString string];
            NSArray *eventDefs = @[@[@64,@"TouchUpInside"], @[@1,@"TouchDown"], @[@2,@"TouchDownRepeat"], @[@4,@"TouchDragInside"], @[@8,@"TouchDragOutside"], @[@16,@"TouchDragEnter"], @[@32,@"TouchDragExit"], @[@128,@"TouchUpOutside"], @[@256,@"TouchCancel"], @[@4096,@"ValueChanged"], @[@65536,@"EditingDidBegin"], @[@131072,@"EditingChanged"], @[@262144,@"EditingDidEnd"], @[@524288,@"EditingDidEndOnExit"]];
            UIControlEvents all = [ctl allControlEvents];
            for (id t in [ctl allTargets]) {
                NSString *tc = t ? NSStringFromClass([t class]) : @"nil";
                for (NSArray *ed in eventDefs) {
                    UIControlEvents bit = (UIControlEvents)[[ed objectAtIndex:0] unsignedLongValue];
                    if (!(all & bit)) continue;
                    for (NSString *a in [ctl actionsForTarget:t forControlEvent:bit]) {
                        if ([acts length]) [acts appendString:@","];
                        [acts appendFormat:@"%@:%@", tc, a];
                    }
                }
            }
            for (NSString *a in [ctl actionsForTarget:nil forControlEvent:UIControlEventTouchUpInside]) {
                if ([acts length]) [acts appendString:@","];
                [acts appendFormat:@"nil:%@", a];
            }
            CGRect f = [v frame];
            NSString *sup = [v superview] ? NSStringFromClass([[v superview] class]) : @"(none)";
            wra_append(out, count, [NSString stringWithFormat:@"%@CTRL %@ title=\"%@\" label=\"%@\" sel=%d en=%d frame=%g,%g,%g,%g super=%@ events=0x%lx actions=%@", prefix, NSStringFromClass([v class]), title, label, [ctl isSelected] ? 1 : 0, [ctl isEnabled] ? 1 : 0, f.origin.x, f.origin.y, f.size.width, f.size.height, sup, (unsigned long)all, acts]);
        } else if ([v isKindOfClass:[UILabel class]] || [v isKindOfClass:[UITextView class]] || [v isKindOfClass:[UITextField class]]) {
            NSString *text = nil;
            if ([v isKindOfClass:[UILabel class]]) text = ((UILabel *)v).text;
            else if ([v isKindOfClass:[UITextView class]]) text = ((UITextView *)v).text;
            else text = ((UITextField *)v).text;
            CGRect f = [v frame];
            wra_append(out, count, [NSString stringWithFormat:@"%@TEXT %@ \"%@\" frame=%g,%g,%g,%g hidden=%d", prefix, NSStringFromClass([v class]), text ?: @"", f.origin.x, f.origin.y, f.size.width, f.size.height, [v isHidden] ? 1 : 0]);
        }
        for (UIView *sub in [v subviews]) wra_walkControls(sub, prefix, out, count);
    } @catch (id e) {
    }
}

static void wra_dumpControls(void) {
    @try {
        UIViewController *vc = wra_findAlertVC();
        if (!vc) { wra_logmsg("alertNotFound", "1"); return; }
        wra_logmsg("alertFound", "1");
        NSMutableString *out = [NSMutableString string];
        int count = 0;
        UIViewController *top = vc;
        for (int i = 0; i < 6 && top; i++) top = [top presentingViewController];
        UIViewController *c = top ?: vc;
        for (int i = 0; i < 6 && c; i++) {
            NSString *pres = [c presentedViewController] ? NSStringFromClass([[c presentedViewController] class]) : @"(none)";
            NSString *par = [c presentingViewController] ? NSStringFromClass([[c presentingViewController] class]) : @"(none)";
            wra_append(out, &count, [NSString stringWithFormat:@"VC %@ presented=%@ parent=%@", NSStringFromClass([c class]), pres, par]);
            c = [c presentedViewController];
        }
        wra_walkControls([vc view], @"root:", out, &count);
        UIViewController *base = [vc presentingViewController];
        if (base && [base view] && [base view] != [vc view]) wra_walkControls([base view], @"base:", out, &count);
        UIViewController *pres = [vc presentedViewController];
        if (pres && [pres view] && [pres view] != [vc view]) wra_walkControls([pres view], @"presented:", out, &count);
        const char *home = getenv("HOME");
        if (home) {
            char path[512];
            snprintf(path, sizeof(path), "%s/Documents/rc-controls.txt", home);
            NSData *data = [out dataUsingEncoding:NSUTF8StringEncoding];
            if (data) [data writeToFile:[NSString stringWithUTF8String:path] atomically:YES];
        }
        wra_logmsg("controlsDump", "ok");
    } @catch (id e) {
        wra_logmsg("controlsDump", "err");
    }
}

#endif

#if 0
static BOOL wra_toggleCheckbox(UIView *root) {
    if (!root) return NO;
    @try {
        if ([root isKindOfClass:[UIControl class]]) {
            UIControl *c = (UIControl *)root;
            for (id t in [c allTargets]) {
                if ([[c actionsForTarget:t forControlEvent:UIControlEventTouchUpInside] containsObject:@"checkboxTapped:"]) {
                    if (![c isSelected]) { [c sendActionsForControlEvents:UIControlEventTouchUpInside]; return YES; }
                    return NO;
                }
            }
            if ([[c actionsForTarget:nil forControlEvent:UIControlEventTouchUpInside] containsObject:@"checkboxTapped:"]) {
                if (![c isSelected]) { [c sendActionsForControlEvents:UIControlEventTouchUpInside]; return YES; }
                return NO;
            }
        }
        for (UIView *s in [root subviews]) if (wra_toggleCheckbox(s)) return YES;
    } @catch (id e) {
    }
    return NO;
}

#endif

#if 0
static UIViewController *wra_gateVC = nil;
static UIViewController *wra_gateParent = nil;

static void wra_afterDiag(void) {
    @autoreleasepool {
        dispatch_async(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                @try {
                    NSMutableString *out = [NSMutableString string];
                    NSArray *wins = [UIApplication sharedApplication].windows;
                    [out appendFormat:@"WINDOWS %lu\n", (unsigned long)[wins count]];
                    for (UIWindow *w in wins) {
                        @try {
                            BOOL key = ((BOOL (*)(id, SEL))objc_msgSend)(w, sel_registerName("isKeyWindow"));
                            NSString *wc = NSStringFromClass([w class]);
                            UIViewController *r = [w rootViewController];
                            CGRect f = [w frame];
                            [out appendFormat:@"WIN %@ key=%d root=%@ uie=%d frame=%g,%g,%g,%g\n", wc, key ? 1 : 0, r ? NSStringFromClass([r class]) : @"(none)", [w isUserInteractionEnabled] ? 1 : 0, f.origin.x, f.origin.y, f.size.width, f.size.height];
                            if ([wc rangeOfString:@"Runner"].location != NSNotFound || key) [w setUserInteractionEnabled:YES];
                        } @catch (id e) {
                        }
                    }
                    UIViewController *p = wra_gateParent;
                    if (p) {
                        UIView *pv = [p view];
                        BOOL origUIE = [pv isUserInteractionEnabled];
                        BOOL origHidden = [pv isHidden];
                        CGFloat origAlpha = [pv alpha];
                        [pv setUserInteractionEnabled:YES];
                        [pv setHidden:NO];
                        [pv setAlpha:1.0];
                        NSArray *subs = [pv subviews];
                        [out appendFormat:@"PARENT %@ view=%@ uie=%d hidden=%d alpha=%g gestures=%lu subviews=%lu\n", NSStringFromClass([p class]), NSStringFromClass([pv class]), origUIE ? 1 : 0, origHidden ? 1 : 0, origAlpha, (unsigned long)[[pv gestureRecognizers] count], (unsigned long)[subs count]];
                        for (UIView *s in subs) {
                            @try {
                                NSString *sc = NSStringFromClass([s class]);
                                BOOL flutter = [sc rangeOfString:@"Flutter"].location != NSNotFound;
                                [s setUserInteractionEnabled:flutter];
                                CGRect f = [s frame];
                                [out appendFormat:@"SUB %@ frame=%g,%g,%g,%g hidden=%d uie=%d alpha=%g setUIE=%d\n", sc, f.origin.x, f.origin.y, f.size.width, f.size.height, [s isHidden] ? 1 : 0, [s isUserInteractionEnabled] ? 1 : 0, [s alpha], flutter ? 1 : 0];
                            } @catch (id e) {
                            }
                        }
                    } else {
                        [out appendString:@"PARENT (none)\n"];
                    }
                    UIViewController *still = wra_findAlertVC();
                    [out appendFormat:@"GATE stillFound=%d\n", still ? 1 : 0];
                    UIView *gv = [wra_gateVC view];
                    [out appendFormat:@"GATEVIEW class=%@ superview=%@ window=%@\n", gv ? NSStringFromClass([gv class]) : @"(nil)", [gv superview] ? NSStringFromClass([[gv superview] class]) : @"(nil)", [gv window] ? NSStringFromClass([[gv window] class]) : @"(nil)"];
                    const char *home = getenv("HOME");
                    if (home) {
                        char path[512];
                        snprintf(path, sizeof(path), "%s/Documents/rc-after.txt", home);
                        NSData *data = [out dataUsingEncoding:NSUTF8StringEncoding];
                        if (data) [data writeToFile:[NSString stringWithUTF8String:path] atomically:YES];
                    }
                    wra_logmsg("afterDiag", "ok");
                } @catch (id e) {
                    wra_logmsg("afterDiag", "err");
                }
            }
        });
    }
}

#endif

#endif

static UIViewController *wra_rootVC(void) {
    UIWindow *win = ((UIWindow *(*)(id, SEL))objc_msgSend)([UIApplication sharedApplication], sel_registerName("keyWindow"));
    if (!win) { for (UIWindow *w in [UIApplication sharedApplication].windows) { win = w; break; } }
    return win ? [win rootViewController] : nil;
}

static UIViewController *wra_findPresentedGate(UIViewController *root) {
    UIViewController *c = root;
    for (int i = 0; i < 5 && c; i++) {
        NSString *cn = NSStringFromClass([c class]);
        if ([cn rangeOfString:@"AppProtecttAlertViewController"].location != NSNotFound) return c;
        c = [c presentedViewController];
    }
    return nil;
}

static void wra_afterDismiss(UIViewController *root) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        @autoreleasepool {
            @try {
                UIViewController *r = root ?: wra_rootVC();
                UIViewController *g = wra_findPresentedGate(r);
                wra_logmsg(g ? "alertStill" : "alertGone", "1");
                if (r) { [r.view setUserInteractionEnabled:YES]; [r.view setHidden:NO]; }
            } @catch (id e) {
            }
        }
    });
}

static void wra_dismissTick(int attempt) {
    static BOOL loggedPresented = NO, loggedDismiss = NO, loggedNotFound = NO;
    @autoreleasepool {
        dispatch_async(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                @try {
                    UIViewController *root = wra_rootVC();
                    UIViewController *gate = wra_findPresentedGate(root);
                    if (!gate) {
                        if (!loggedNotFound && attempt >= 5) { loggedNotFound = YES; wra_logmsg("gateNotFound", "1"); }
                        if (attempt < 10) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ wra_dismissTick(attempt + 1); });
                        return;
                    }
                    if (!loggedPresented) { loggedPresented = YES; wra_logmsg("gatePresented", "1"); }
                    UIViewController *presenter = [gate presentingViewController] ?: root;
                    if (!loggedDismiss) {
                        loggedDismiss = YES;
                        void (^done)(void) = ^{ wra_logmsg("dismissDone", "1"); };
                        @try {
                            ((void (*)(id, SEL, BOOL, void (^)(void)))objc_msgSend)(presenter, sel_registerName("dismissViewControllerAnimated:completion:"), NO, done);
                        } @catch (id e) {
                            wra_logmsg("dismissError", "1");
                        }
                        wra_afterDismiss(root);
                    }
                } @catch (id e) {
                }
            }
        });
    }
}

static void wra_watchTick(void) {
    static BOOL inFlight = NO;
    @autoreleasepool {
        dispatch_async(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                @try {
                    UIViewController *root = wra_rootVC();
                    UIViewController *gate = wra_findPresentedGate(root);
                    if (!gate) return;
                    wra_logmsg("gateAgain", "1");
                    if (inFlight) return;
                    inFlight = YES;
                    UIViewController *presenter = [gate presentingViewController] ?: root;
                    void (^done)(void) = ^{
                        inFlight = NO;
                        wra_logmsg("dismissDone", "1");
                    };
                    @try {
                        ((void (*)(id, SEL, BOOL, void (^)(void)))objc_msgSend)(presenter, sel_registerName("dismissViewControllerAnimated:completion:"), NO, done);
                    } @catch (id e) {
                        inFlight = NO;
                        wra_logmsg("watchDismissError", "1");
                    }
                    if (root) [root.view setUserInteractionEnabled:YES];
                } @catch (id e) {
                }
            }
        });
    }
}

static void wra_watchSchedule(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        wra_watchTick();
        wra_watchSchedule();
    });
}

static id wra_notifTokens[2] = {nil, nil};

static void wra_registerWatchNotifications(void) {
    @try {
        NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
        wra_notifTokens[0] = [nc addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *note) { wra_watchTick(); }];
        wra_notifTokens[1] = [nc addObserverForName:UIApplicationWillEnterForegroundNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *note) { wra_watchTick(); }];
    } @catch (id e) {
    }
}

// ===== 0.22.2 runtime concealment primitives (AppProtectt rule 54/80/81) =====

static const char *rc_suspiciousPathKeys[] = {
    "abpattern", "cydia", "sileo", "zebra", "/var/jb", "/var/lib/dpkg",
    "/var/cache/apt", "/etc/apt", "/usr/sbin/sshd", "/usr/bin/ssh", "/bin/bash",
    "/usr/libexec/ssh-keysign", "/library/mobilesubstrate", "/usr/lib/tweakinject",
    "libsubstrate", "libsubstitute", "libhooker", "/private/var/lib/apt",
    "/var/mobile/library/sileo", "/var/mobile/library/cydia",
    "/applications/cydia.app", "/applications/sileo.app", "/applications/zebra.app",
    "/.installed_unc0ver", "/.bootstrapped", "/.cydia_no_stash", "/.bootstrapped_electra",
    "/usr/lib/abdyl", "/usr/lib/absubloader", "frida-server", "frida",
    "/usr/lib/libjailbreak", "/usr/libexec/cydia", "/var/lib/cydia", "/private/var/lib/cydia",
    "/private/var/tmp/cydia.log", "/usr/share/jailbreak", "/jb/", "/var/lib/undecimus",
    "/library/preferencebundles/", "/applications/flyjb.app", "/applications/icy.app",
    "/applications/rockapp.app", "/applications/blackra1n.app", "/applications/sbsettings.app",
    "/applications/winterboard.app", "/applications/intelliscreen.app", "/applications/fakecarrier.app",
    "/usr/lib/substrate", "/var/binpack", "/private/var/stash", "/var/log/syslog",
    "/var/log/apt", "/private/var/log/apt", "/var/lib/apt", NULL
};

static const char *rc_suspiciousImageKeys[] = {
    "tweakinject", "dynamiclibraries", "substrate", "substitute", "libhooker",
    "appsync", "railonecompat", "/var/jb", "cydia", "sileo", "zebra", "unc0ver",
    "taurine", "checkra1n", "frida", "abypass", "flyjb", "roothide", "systemhook",
    "electra", "abdyld", "absubloader", "sslkillswitch", "cynject", "rocketbootstrap",
    "preferenceloader", "cephei", "weeloader", "mobilesubstrate", "substrateloader",
    "substrateinserter", "substratebootstrap", "libsubstitute", "libinject", NULL
};

static NSArray *RCSuspiciousSchemes(void) {
    static NSArray *a = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        a = @[@"sileo", @"cydia", @"zebra", @"zbra", @"installer", @"filza", @"activator",
              @"newterm", @"undecimus", @"checkra1n", @"unc0ver", @"taurine", @"jailbreak",
              @"trollstore", @"substrate", @"libhooker"];
    });
    return a;
}

static BOOL rc_isSuspiciousCStringPath(const char *p) {
    if (!p) return NO;
    for (int i = 0; rc_suspiciousPathKeys[i]; i++) {
        if (strcasestr(p, rc_suspiciousPathKeys[i])) return YES;
    }
    return NO;
}

static BOOL rc_isSuspiciousPath(NSString *p) {
    if (![p isKindOfClass:[NSString class]] || [p length] == 0) return NO;
    return rc_isSuspiciousCStringPath([p UTF8String]);
}

static BOOL rc_isSuspiciousImageName(const char *n) {
    if (!n) return NO;
    for (int i = 0; rc_suspiciousImageKeys[i]; i++) {
        if (strcasestr(n, rc_suspiciousImageKeys[i])) return YES;
    }
    return NO;
}

static BOOL (*orig_rc_fileExists)(id, SEL, NSString *) = NULL;
static BOOL (*orig_rc_fileExistsIsDir)(id, SEL, NSString *, BOOL *) = NULL;
static BOOL (*orig_rc_canOpenURL)(id, SEL, NSURL *) = NULL;
static unsigned int (*orig_rc_dyld_image_count)(void) = NULL;
static const char *(*orig_rc_dyld_get_image_name)(uint32_t) = NULL;
static FILE *(*orig_rc_fopen)(const char *, const char *) = NULL;
static int (*orig_rc_stat)(const char *, struct stat *) = NULL;
static int (*orig_rc_lstat)(const char *, struct stat *) = NULL;
static int (*orig_rc_access)(const char *, int) = NULL;

static BOOL repl_rc_fileExists(id self, SEL _cmd, NSString *path) {
    if (rc_isSuspiciousPath(path)) return NO;
    return orig_rc_fileExists ? orig_rc_fileExists(self, _cmd, path) : NO;
}

static BOOL repl_rc_fileExistsIsDir(id self, SEL _cmd, NSString *path, BOOL *isDir) {
    if (rc_isSuspiciousPath(path)) { if (isDir) *isDir = NO; return NO; }
    return orig_rc_fileExistsIsDir ? orig_rc_fileExistsIsDir(self, _cmd, path, isDir) : NO;
}

static BOOL repl_rc_canOpenURL(id self, SEL _cmd, NSURL *url) {
    if ([url isKindOfClass:[NSURL class]]) {
        NSString *sch = [[url scheme] lowercaseString];
        if (sch) {
            for (NSString *k in RCSuspiciousSchemes()) {
                if ([sch rangeOfString:k].location != NSNotFound) return NO;
            }
        }
        NSString *abs = [[url absoluteString] lowercaseString];
        if (abs) {
            for (NSString *k in RCSuspiciousSchemes()) {
                if ([abs rangeOfString:[k stringByAppendingString:@"://"]].location != NSNotFound) return NO;
            }
        }
    }
    return orig_rc_canOpenURL ? orig_rc_canOpenURL(self, _cmd, url) : NO;
}

static unsigned int repl_rc_dyld_image_count(void) {
    return orig_rc_dyld_image_count ? orig_rc_dyld_image_count() : 0;
}

static const char *repl_rc_dyld_get_image_name(uint32_t idx) {
    const char *n = orig_rc_dyld_get_image_name ? orig_rc_dyld_get_image_name(idx) : NULL;
    if (rc_isSuspiciousImageName(n)) return "/usr/lib/libSystem.B.dylib";
    return n;
}

static FILE *repl_rc_fopen(const char *path, const char *mode) {
    if (rc_isSuspiciousCStringPath(path)) return NULL;
    return orig_rc_fopen ? orig_rc_fopen(path, mode) : NULL;
}

static int repl_rc_stat(const char *path, struct stat *sb) {
    if (rc_isSuspiciousCStringPath(path)) { errno = ENOENT; return -1; }
    return orig_rc_stat ? orig_rc_stat(path, sb) : -1;
}

static int repl_rc_lstat(const char *path, struct stat *sb) {
    if (rc_isSuspiciousCStringPath(path)) { errno = ENOENT; return -1; }
    return orig_rc_lstat ? orig_rc_lstat(path, sb) : -1;
}

static int repl_rc_access(const char *path, int mode) {
    if (rc_isSuspiciousCStringPath(path)) { errno = ENOENT; return -1; }
    return orig_rc_access ? orig_rc_access(path, mode) : -1;
}

static void RCHookInstRaw(Class c, const char *sel, IMP repl, IMP *origp) {
    @try {
        Method m = c ? class_getInstanceMethod(c, sel_registerName(sel)) : NULL;
        if (!m) { WLog(@"conceal missing %@ %@", c ? NSStringFromClass(c) : @"(nil)", [NSString stringWithUTF8String:sel]); return; }
        *origp = method_getImplementation(m);
        method_setImplementation(m, repl);
        WLog(@"conceal hooked %@ %@", NSStringFromClass(c), [NSString stringWithUTF8String:sel]);
    } @catch (id ex) {
    }
}

static void RCHookClassRaw(Class c, const char *sel, IMP repl, IMP *origp) {
    @try {
        Method m = c ? class_getClassMethod(c, sel_registerName(sel)) : NULL;
        if (!m) { WLog(@"result missing %@ %@", c ? NSStringFromClass(c) : @"(nil)", [NSString stringWithUTF8String:sel]); return; }
        if (origp) *origp = method_getImplementation(m);
        method_setImplementation(m, repl);
        WLog(@"result hooked %@ +%@", NSStringFromClass(c), [NSString stringWithUTF8String:sel]);
    } @catch (id ex) {
    }
}

// ----- 0.22.5 failproof rule-result sanitising + gate presentation block -----
static BOOL rc_isThreatRuleId(id x) {
    @try {
        if ([x isKindOfClass:[NSString class]]) {
            NSString *s = [(NSString *)x stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            return [s isEqualToString:@"54"] || [s isEqualToString:@"80"] || [s isEqualToString:@"81"];
        }
        if ([x isKindOfClass:[NSNumber class]]) {
            int v = [(NSNumber *)x intValue];
            return v == 54 || v == 80 || v == 81;
        }
    } @catch (id e) {}
    return NO;
}

static NSArray *rc_filteredRuleArray(id obj) {
    if (![obj isKindOfClass:[NSArray class]]) return obj;
    NSMutableArray *kept = [NSMutableArray array];
    for (id e in (NSArray *)obj) {
        BOOL drop = NO;
        id rid = nil, mn = nil;
        if ([e isKindOfClass:[NSDictionary class]]) {
            NSDictionary *d = (NSDictionary *)e;
            rid = [d objectForKey:@"ruleid"] ?: [d objectForKey:@"ruleId"];
            mn = [d objectForKey:@"methodname"];
        } else {
            @try { rid = [e valueForKey:@"ruleid"]; } @catch (id ex) { rid = nil; }
            @try { mn = [e valueForKey:@"methodname"]; } @catch (id ex) { mn = nil; }
            if (!rid && [e respondsToSelector:sel_registerName("ruleid")]) {
                @try { rid = ((id (*)(id, SEL))objc_msgSend)(e, sel_registerName("ruleid")); } @catch (id ex) { rid = nil; }
            }
        }
        if (rc_isThreatRuleId(rid)) drop = YES;
        if ([mn isKindOfClass:[NSString class]] && ([mn isEqualToString:@"isJailbreak"] || [mn isEqualToString:@"jailBreakReValidaiton"] || [mn isEqualToString:@"deviceBlockListing"] || [mn isEqualToString:@"isJailbreakV7"])) drop = YES;
        if (![e isKindOfClass:[NSDictionary class]] && !rid && ![e isKindOfClass:[NSString class]] && ![e isKindOfClass:[NSNumber class]]) {
            // Unknown model object: keep only if it has no threat marker.
        }
        if (!drop) [kept addObject:e];
    }
    return kept;
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
__attribute__((unused)) static id rc_filterFinalScanData(id value) {
    @try {
        if (![value isKindOfClass:[NSData class]]) return value;
        id obj = nil;
        @try { obj = [NSKeyedUnarchiver unarchiveObjectWithData:(NSData *)value]; } @catch (id e) { return value; }
        if ([obj isKindOfClass:[NSArray class]]) {
            NSArray *f = rc_filteredRuleArray(obj);
            if ([f count] != [(NSArray *)obj count]) {
                NSData *d = [NSKeyedArchiver archivedDataWithRootObject:f];
                if (d) {
                    WLog(@"filtered finalScanList (%lu -> %lu)", (unsigned long)[(NSArray *)obj count], (unsigned long)[f count]);
                    return d;
                }
            }
        }
    } @catch (id e) {
        WLog(@"finalScanList filter error %@", [e description]);
    }
    return value;
}
#pragma clang diagnostic pop

static void (*orig_rc_setObject)(id, SEL, id, id) = NULL;
static void repl_rc_setObject(id self, SEL _cmd, id value, id key) {
    @try {
        if ([key isKindOfClass:[NSString class]]) {
            NSString *k = (NSString *)key;
            if ([k isEqualToString:@"All_RuleResult_Array"] || [k isEqualToString:@"default_Scan_RuleResult"] || [k isEqualToString:@"offLine_RuleResult_Array"]) {
                id f = rc_filteredRuleArray(value);
                if (f != value) { WLog(@"filtered %@ (%lu -> %lu)", k, (unsigned long)[(NSArray *)value count], (unsigned long)[(NSArray *)f count]); wra_logmsg("ruleFiltered", [k UTF8String]); }
                value = f;
            } else if ([k isEqualToString:@"finalScanList"]) {
                NSData *empty = [NSKeyedArchiver archivedDataWithRootObject:@[] requiringSecureCoding:NO error:NULL];
                if (empty) {
                    WLog(@"filtered finalScanList (forced empty)");
                    wra_logmsg("ruleFiltered", "finalScanList");
                    value = empty;
                }
            } else if ([k isEqualToString:@"vulIDArray"]) {
                value = @[];
            }
        }
    } @catch (id e) {}
    if (orig_rc_setObject) orig_rc_setObject(self, _cmd, value, key);
}

static void (*orig_rc_presentVC)(id, SEL, UIViewController *, BOOL, id) = NULL;
static void repl_rc_presentVC(id self, SEL _cmd, UIViewController *vc, BOOL animated, id completion) {
    @try {
        NSString *cn = vc ? NSStringFromClass([vc class]) : @"";
        if ([cn rangeOfString:@"AppProtecttAlert" options:NSCaseInsensitiveSearch].location != NSNotFound) {
            WLog(@"gate prevented %@", cn);
            wra_logmsg("gatePrevented", "1");
            return;
        }
    } @catch (id e) {}
    if (orig_rc_presentVC) orig_rc_presentVC(self, _cmd, vc, animated, completion);
}

static id repl_rc_emptyArray(id self, SEL _cmd) { return @[]; }

static void RCSanitizeRulePrefs(void) {
    @try {
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        NSArray *keys = @[@"All_RuleResult_Array", @"default_Scan_RuleResult", @"offLine_RuleResult_Array"];
        for (NSString *k in keys) {
            id v = [ud objectForKey:k];
            if ([v isKindOfClass:[NSArray class]]) {
                NSArray *f = rc_filteredRuleArray(v);
                if ([f count] != [(NSArray *)v count]) {
                    [ud setObject:f forKey:k];
                    WLog(@"prefs sanitized %@ (%lu -> %lu)", k, (unsigned long)[(NSArray *)v count], (unsigned long)[f count]);
                }
            }
        }
        id fsl = [ud objectForKey:@"finalScanList"];
        if ([fsl isKindOfClass:[NSData class]] && [(NSData *)fsl length] > 0) {
            NSData *empty = [NSKeyedArchiver archivedDataWithRootObject:@[] requiringSecureCoding:NO error:NULL];
            if (empty) { [ud setObject:empty forKey:@"finalScanList"]; WLog(@"prefs sanitized finalScanList -> empty"); }
        }
        id vid = [ud objectForKey:@"vulIDArray"];
        if ([vid isKindOfClass:[NSArray class]]) {
            NSMutableArray *kept = [NSMutableArray array];
            for (id x in (NSArray *)vid) if (!rc_isThreatRuleId(x)) [kept addObject:x];
            if ([kept count] != [(NSArray *)vid count]) {
                [ud setObject:kept forKey:@"vulIDArray"];
                WLog(@"prefs sanitized vulIDArray -> %@", kept);
            }
        }
        [ud synchronize];
    } @catch (id e) {}
}

static void RCInstallGateAndResultHooks(void) {
    @try {
        RCHookInstRaw(objc_getClass("UIViewController"), "presentViewController:animated:completion:", (IMP)repl_rc_presentVC, (IMP *)&orig_rc_presentVC);
        RCHookInstRaw(objc_getClass("NSUserDefaults"), "setObject:forKey:", (IMP)repl_rc_setObject, (IMP *)&orig_rc_setObject);
        Class impl = objc_getClass("_TtC13AppProtecttXC25AppProtecttImplementation");
        if (!impl) impl = objc_getClass("AppProtecttXC.AppProtecttImplementation");
        if (impl) {
            RCHookClassRaw(impl, "getAllScannedVulList", (IMP)repl_rc_emptyArray, NULL);
            RCHookClassRaw(impl, "vulIDArray", (IMP)repl_rc_emptyArray, NULL);
        } else {
            WLog(@"result AppProtecttImplementation class not found");
        }
    } @catch (id ex) {
        WLog(@"gate/result hook error %@", [ex description]);
    }
    for (int i = 0; i < 6; i++) {
        int64_t delay = (i == 0) ? 1.0 : (i == 1 ? 2.0 : 3.0);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delay * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            @autoreleasepool { RCSanitizeRulePrefs(); }
        });
    }
}

static void RCInstallConcealHooks(void) {
    @try {
        RCHookInstRaw(objc_getClass("NSFileManager"), "fileExistsAtPath:", (IMP)repl_rc_fileExists, (IMP *)&orig_rc_fileExists);
        RCHookInstRaw(objc_getClass("NSFileManager"), "fileExistsAtPath:isDirectory:", (IMP)repl_rc_fileExistsIsDir, (IMP *)&orig_rc_fileExistsIsDir);
        RCHookInstRaw(objc_getClass("UIApplication"), "canOpenURL:", (IMP)repl_rc_canOpenURL, (IMP *)&orig_rc_canOpenURL);
        void *h = dlsym(RTLD_DEFAULT, "_dyld_image_count");
        if (h) { MSHookFunction(h, (void *)repl_rc_dyld_image_count, (void **)&orig_rc_dyld_image_count); WLog(@"conceal hooked _dyld_image_count"); }
        else WLog(@"conceal missing _dyld_image_count");
        h = dlsym(RTLD_DEFAULT, "_dyld_get_image_name");
        if (h) { MSHookFunction(h, (void *)repl_rc_dyld_get_image_name, (void **)&orig_rc_dyld_get_image_name); WLog(@"conceal hooked _dyld_get_image_name"); }
        else WLog(@"conceal missing _dyld_get_image_name");
        h = dlsym(RTLD_DEFAULT, "fopen");
        if (h) { MSHookFunction(h, (void *)repl_rc_fopen, (void **)&orig_rc_fopen); WLog(@"conceal hooked fopen"); }
        else WLog(@"conceal missing fopen");
        h = dlsym(RTLD_DEFAULT, "stat");
        if (h) { MSHookFunction(h, (void *)repl_rc_stat, (void **)&orig_rc_stat); WLog(@"conceal hooked stat"); }
        else WLog(@"conceal missing stat");
        h = dlsym(RTLD_DEFAULT, "lstat");
        if (h) { MSHookFunction(h, (void *)repl_rc_lstat, (void **)&orig_rc_lstat); WLog(@"conceal hooked lstat"); }
        else WLog(@"conceal missing lstat");
        h = dlsym(RTLD_DEFAULT, "access");
        if (h) { MSHookFunction(h, (void *)repl_rc_access, (void **)&orig_rc_access); WLog(@"conceal hooked access"); }
        else WLog(@"conceal missing access");
    } @catch (id ex) {
        WLog(@"conceal error %@", [ex description]);
    }
}

__attribute__((constructor)) static void RCStart(void) {
    @autoreleasepool {
        WLog(@"ctor entered");
        NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
        WLog(@"bid=%@", bid);
        if (![bid isEqualToString:@"org.cris.aikyam"]) return;
        @try {
            RCInstallConcealHooks();
            RCInstallGateAndResultHooks();
            WRHookInst(objc_getClass("CYFPomonDetection"), "isRooted", (IMP)wr_no);
            WRHookInst(objc_getClass("CYFPomonDetection"), "isDebuggerDetected", (IMP)wr_no);
            WRHookInst(objc_getClass("CYFPomonDetection"), "isEmulator", (IMP)wr_no);
            WRHookInst(objc_getClass("CYFPomonDetection"), "getDetectinString", (IMP)wr_empty);
            WRHookInst(objc_getClass("CYFDetection"), "getDetectinString", (IMP)wr_empty);
            WRHookInst(objc_getClass("CYFDetection"), "getDetectionString", (IMP)wr_empty);
            WRHookInst(objc_getClass("NegraYrSgBgqrRDr"), "isDeviceJailBroken", (IMP)wr_nsno);
            WRHookInst(objc_getClass("NegraYrSgBgqrRDr"), "getDetectionString", (IMP)wr_empty);
            WRHookEither(objc_getClass("AppProtecttJailbreakPathChecker"), "getRootBeerCount", (IMP)wr_retZeroNum);
            WRHookEither(objc_getClass("AppProtecttHarmFullAppsDetection"), "isHarmAppsListDetected", (IMP)wr_harmNsNo);
            WRHookEither(objc_getClass("AppProtecttHarmFullAppsDetection"), "isHarmfulAppDetection", (IMP)wr_harmNo);
            NSArray *introspect = @[
                @"_TtC16IOSSecuritySuite16JailbreakChecker",
                @"_TtC16IOSSecuritySuite16RuntimeHookChecker",
                @"_TtC16IOSSecuritySuite15DebuggerChecker",
                @"_TtC16IOSSecuritySuite15EmulatorChecker",
                @"_TtC16IOSSecuritySuite11FileChecker",
                @"AppProtecttJailbreakPathChecker",
                @"AppProtecttHarmFullAppsDetection",
                @"AppProtecttJBDetection",
                @"JailbreakCheck",
                @"TweakCheck",
                @"CYFDetection",
                @"CYFPomonDetection",
                @"NegraYrSgBgqrRDr"
            ];
            for (NSString *cn in introspect) {
                Class c = objc_getClass([cn UTF8String]);
                RCListMethods(c, NO);
                RCListMethods(c, YES);
            }
            @try {
                Class tc = objc_getClass("TweakCheck");
                if (tc) {
                    Method m = class_getInstanceMethod(tc, sel_registerName("checkMethod"));
                    if (m) { method_setImplementation(m, (IMP)wr_negOneInt); WLog(@"hooked TweakCheck checkMethod -> -1"); }
                    else WLog(@"missing TweakCheck checkMethod");
                } else WLog(@"TweakCheck class ABSENT");
            } @catch (id ex) { WLog(@"TweakCheck hook error %@", [ex description]); }
            RCHookMetaBOOL(objc_getClass("_TtC16IOSSecuritySuite16JailbreakChecker"), @[@"amIJailbroken", @"amITampered", @"amIRunInEmulator", @"amIDebugged"]);
            RCHookMetaBOOL(objc_getClass("_TtC16IOSSecuritySuite15DebuggerChecker"), @[@"amIDebugged"]);
            RCHookMetaBOOL(objc_getClass("_TtC16IOSSecuritySuite15EmulatorChecker"), @[@"amIRunInEmulator"]);
            RCScanClasses();
            WRInstallPluginHook();
            WLog(@"JailbreakChecker %@", objc_getClass("_TtC16IOSSecuritySuite16JailbreakChecker") ? @"present" : @"absent");
            WLog(@"auto-accept driver starting");
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                @autoreleasepool { wra_dismissTick(0); }
            });
            wra_registerWatchNotifications();
            wra_watchSchedule();
            WLog(@"gate watcher started");
        } @catch (id ex) {
            WLog(@"hook error %@", [ex description]);
        }
    }
}
