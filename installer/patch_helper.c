/* railonecompat-patch: add libRailOneCompat LC_LOAD_DYLIB and fix two chained-fixup ordinals.
 * Usage: railonecompat-patch <source> <dest>
 * Exit: 0 patched, 2 already patched, 1 error.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff); p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff); p[3] = (unsigned char)((v >> 24) & 0xff);
}
static uint16_t rd16(const unsigned char *p) { return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8)); }
static void wr16(unsigned char *p, uint16_t v) { p[0] = (unsigned char)(v & 0xff); p[1] = (unsigned char)((v >> 8) & 0xff); }

static int is_dylib_cmd(uint32_t c) {
    return c == 0xc || c == 0x80000018 || c == 0x8000001f || c == 0x80000023 || c == 0x20;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s <source> <dest>\n", argv[0]); return 1; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("open source"); return 1; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 4096) { fclose(f); fprintf(stderr, "file too small\n"); return 1; }
    unsigned char *b = (unsigned char *)malloc((size_t)sz);
    if (!b) { fclose(f); return 1; }
    if (fread(b, 1, (size_t)sz, f) != (size_t)sz) { fclose(f); free(b); return 1; }
    fclose(f);

    uint32_t magic = rd32(b);
    if (magic != 0xfeedfacf) { fprintf(stderr, "not 64-bit Mach-O\n"); free(b); return 1; }
    uint32_t ncmds = rd32(b + 16);
    uint32_t sizeofcmds = rd32(b + 20);
    uint32_t end = 32 + sizeofcmds;
    if (end > (uint32_t)sz) { free(b); return 1; }

    uint32_t off = 32;
    int ndylibs = 0;
    uint32_t first_sect = 0;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (off + 8 > end) break;
        uint32_t cmd = rd32(b + off), cs = rd32(b + off + 4);
        if (cs < 8 || off + cs > end) break;
        if (is_dylib_cmd(cmd)) {
            uint32_t noff = rd32(b + off + 8);
            if (noff < cs) {
                const char *nm = (const char *)(b + off + noff);
                if (strstr(nm, "libRailOneCompat.dylib")) { printf("ALREADY_PATCHED\n"); free(b); return 2; }
            }
            ndylibs++;
        }
        if (cmd == 0x19 && first_sect == 0) {
            uint32_t nsects = rd32(b + off + 64);
            if (nsects) first_sect = rd32(b + off + 72 + 48);
        }
        off += cs;
    }

    const char *lib = "/usr/lib/libRailOneCompat.dylib";
    size_t nl = strlen(lib) + 1;
    uint32_t cmdsize = (uint32_t)((24 + nl + 7) & ~7u);
    /* Write the new LC into the EXISTING padding between end-of-load-commands
     * and the first section's file data. Never shift bytes: section file
     * offsets (and the chained-fixup ordinal offsets below) are absolute and
     * would be corrupted by insertion. */
    if (first_sect == 0 || first_sect < end || first_sect - end < cmdsize) {
        fprintf(stderr, "insufficient load-command padding: end=%u first_sect=%u need=%u\n",
                end, first_sect, cmdsize);
        free(b); return 1;
    }
    uint16_t ordinal = (uint16_t)(ndylibs + 1);

    wr32(b + end, 0xc);          /* LC_LOAD_DYLIB */
    wr32(b + end + 4, cmdsize);
    wr32(b + end + 8, 24);
    wr32(b + end + 12, 2);
    wr32(b + end + 16, 0x10000);
    wr32(b + end + 20, 0x10000);
    memcpy(b + end + 24, lib, nl);
    wr32(b + 16, ncmds + 1);
    wr32(b + 20, sizeofcmds + cmdsize);

    const uint32_t fixoffs[2] = { 42158760u, 42158808u };
    for (int i = 0; i < 2; i++) {
        size_t fo = fixoffs[i];
        if (fo + 2 <= (size_t)sz) {
            uint16_t old = rd16(b + fo);
            wr16(b + fo, ordinal);
            printf("ORDINAL_PATCH off=%u old=%u new=%u\n", fixoffs[i], old, ordinal);
        }
    }

    FILE *o = fopen(argv[2], "wb");
    if (!o) { perror("open dest"); free(b); return 1; }
    if (fwrite(b, 1, (size_t)sz, o) != (size_t)sz) { fclose(o); free(b); return 1; }
    fclose(o);
    printf("PATCHED ncmds=%u ordinal=%u size=%zu\n", ncmds + 1, ordinal, (size_t)sz);
    free(b);
    return 0;
}
