/* PageDumper.c - dump the decrypted FairPlay page of RailOne's Flutter Runner.
 *
 * Why: Runner is FairPlay-encrypted (LC_ENCRYPTION_INFO_64 cryptoff=0x18000,
 * cryptsize=0x1000). The single encrypted 4 KB page holds the app entry point
 * (LC_MAIN entryoff 0x1812c). If you only set cryptid=0, dyld loads the still-
 * encrypted file bytes as code and the app dies with SIGILL at 0x1812c/0x18158.
 * Running the ORIGINAL Apple-signed binary lets dyld decrypt the page in memory;
 * this dylib copies that in-memory page to a file so you can splice it into
 * the patched binary.
 *
 * Build (macOS with Xcode):
 *   xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=14.0 \
 *       -dynamiclib -framework Foundation -o PageDumper.dylib PageDumper.c
 *
 * Use on device (root shell, original signed binary; needs libRailOneCompat
 * for the missing libc++ symbol):
 *   DYLD_FORCE_FLAT_NAMESPACE=1 \
 *   DYLD_INSERT_LIBRARIES=/var/root/PageDumper.dylib:/usr/lib/libRailOneCompat.dylib \
 *   /var/root/Runner-orig
 * Output: /var/mobile/Library/Logs/RailOnePage.bin (4096 bytes)
 */
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PAGE_OFF   0x18000u   /* v2.1.86 cryptoff; header + 0x18000 */
#define PAGE_SIZE  0x1000u    /* cryptsize */
#define OUT_PATH   "/var/mobile/Library/Logs/RailOnePage.bin"
#define LOG_PATH   "/var/mobile/Library/Logs/RailOnePage.log"

static void logmsg(const char *s) {
    int fd = open(LOG_PATH, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        write(fd, s, strlen(s));
        write(fd, "\n", 1);
        close(fd);
    }
}

/* A real code page is not all-zero, not a single repeated byte, and has a
 * reasonable number of non-zero bytes. */
static int plausible(const unsigned char *p) {
    unsigned int nz = 0;
    int same = 1;
    for (unsigned int i = 0; i < PAGE_SIZE; i++) {
        if (p[i] != 0) nz++;
        if (p[i] != p[0]) same = 0;
    }
    return (nz > PAGE_SIZE / 4) && !same;
}

static void dump_now(void) {
    const unsigned char *base = (const unsigned char *)_dyld_get_image_header(0);
    unsigned char buf[PAGE_SIZE];
    char msg[256];

    if (!base) { logmsg("PageDumper: no main image header"); return; }
    snprintf(msg, sizeof(msg), "PageDumper: base=%p page=%p", (const void *)base,
             (const void *)(base + PAGE_OFF));
    logmsg(msg);

    /* dyld decrypts before running initializers, but retry up to ~2 s. */
    int ok = 0;
    for (int i = 0; i < 20; i++) {
        memcpy(buf, base + PAGE_OFF, PAGE_SIZE);
        if (plausible(buf)) { ok = 1; break; }
        usleep(100 * 1000);
    }

    /* Write via temp file + rename so a partial read is never left behind. */
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s.tmp", OUT_PATH);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { logmsg("PageDumper: cannot open output"); return; }
    ssize_t w = write(fd, buf, PAGE_SIZE);
    close(fd);
    if (w != (ssize_t)PAGE_SIZE) { logmsg("PageDumper: short write"); return; }
    chown(tmp, 501, 501); /* mobile */
    rename(tmp, OUT_PATH);
    snprintf(msg, sizeof(msg), "PageDumper: wrote %u bytes plausible=%d head=%02x%02x%02x%02x",
             PAGE_SIZE, ok, buf[0], buf[1], buf[2], buf[3]);
    logmsg(msg);
}

static void *dump_thread(void *arg) {
    (void)arg;
    usleep(300 * 1000); /* let dyld finish loading the main image */
    dump_now();
    return NULL;
}

__attribute__((constructor))
static void page_dumper_init(void) {
    pthread_t t;
    if (pthread_create(&t, NULL, dump_thread, NULL) == 0) {
        pthread_detach(t);
    }
}
