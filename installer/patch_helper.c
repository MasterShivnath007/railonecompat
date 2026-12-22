/* railonecompat-patch: full RailOne Runner fix.
 * Usage: railonecompat-patch <source> <dest> <page.bin>
 *   - adds LC_LOAD_DYLIB for /usr/lib/libRailOneCompat.dylib (if absent)
 *   - fixes the two chained-fixup ordinals (if LC was absent)
 *   - sets LC_ENCRYPTION_INFO_64 cryptid = 0 (FairPlay workaround)
 *   - copies the 4096-byte plaintext page (page.bin) to offset 0x18000
 * Exit: 0 fixed, 2 already fixed, 1 error.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define ENC_OFF   0x18000u
#define ENC_SIZE  0x1000u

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
    if (argc != 4) {
        fprintf(stderr, "usage: %s <source> <dest> <page.bin>\n", argv[0]);
        return 1;
    }
    unsigned char page[ENC_SIZE];
    {
        FILE *pf = fopen(argv[3], "rb");
        if (!pf) { perror("open page"); return 1; }
        size_t got = fread(page, 1, ENC_SIZE, pf);
        int extra = fgetc(pf);
        fclose(pf);
        if (got != ENC_SIZE || extra != EOF) {
            fprintf(stderr, "page file must be exactly %u bytes (got %zu)\n", ENC_SIZE, got);
            return 1;
        }
    }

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
    int has_lc = 0;
    int has_enc = 0;
    uint32_t cryptoff = 0, cryptsize = 0, cryptid = 0, cryptid_off = 0;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (off + 8 > end) break;
        uint32_t cmd = rd32(b + off), cs = rd32(b + off + 4);
        if (cs < 8 || off + cs > end) break;
        if (cmd == 0x2c) { /* LC_ENCRYPTION_INFO_64 */
            if (cs >= 24) {
                has_enc = 1;
                cryptoff = rd32(b + off + 8);
                cryptsize = rd32(b + off + 12);
                cryptid = rd32(b + off + 16);
                cryptid_off = off + 16;
            }
        }
        if (is_dylib_cmd(cmd)) {
            uint32_t noff = rd32(b + off + 8);
            if (noff < cs) {
                const char *nm = (const char *)(b + off + noff);
                if (strstr(nm, "libRailOneCompat.dylib")) has_lc = 1;
            }
            ndylibs++;
        }
        if (cmd == 0x19 && first_sect == 0) {
            uint32_t nsects = rd32(b + off + 64);
            if (nsects) first_sect = rd32(b + off + 72 + 48);
        }
        off += cs;
    }

    if (!has_enc) {
        fprintf(stderr, "LC_ENCRYPTION_INFO_64 not found\n");
        free(b); return 1;
    }
    if (cryptoff != ENC_OFF || cryptsize != ENC_SIZE) {
        fprintf(stderr, "unexpected encryption range: off=0x%x size=0x%x (need 0x18000/0x1000)\n",
                cryptoff, cryptsize);
        free(b); return 1;
    }
    if ((size_t)cryptoff + ENC_SIZE > (size_t)sz) {
        fprintf(stderr, "encryption range beyond EOF\n");
        free(b); return 1;
    }

    int page_ok = (memcmp(b + ENC_OFF, page, ENC_SIZE) == 0);
    if (has_lc && cryptid == 0 && page_ok) {
        printf("ALREADY_FIXED\n");
        free(b); return 2;
    }
    printf("STATE lc=%d cryptid=%u page_ok=%d\n", has_lc, cryptid, page_ok);

    if (!has_lc) {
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
        printf("LC_ADDED ncmds=%u ordinal=%u\n", ncmds + 1, ordinal);
    } else {
        printf("LC_ALREADY_PRESENT\n");
    }

    /* FairPlay workaround: cryptid=0 and plaintext page. */
    wr32(b + cryptid_off, 0);
    memcpy(b + ENC_OFF, page, ENC_SIZE);
    printf("CRYPTID_ZERO off=%u\nPAGE_WRITTEN off=0x%x len=0x%x\n", cryptid_off, ENC_OFF, ENC_SIZE);

    FILE *o = fopen(argv[2], "wb");
    if (!o) { perror("open dest"); free(b); return 1; }
    if (fwrite(b, 1, (size_t)sz, o) != (size_t)sz) { fclose(o); free(b); return 1; }
    fclose(o);
    printf("FIXED size=%zu\n", (size_t)sz);
    free(b);
    return 0;
}
