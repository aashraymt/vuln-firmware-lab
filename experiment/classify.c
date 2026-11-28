/* classify.c, fast first-event classifier for crash files.
 *
 * Replays many inputs in one process through fw_feed(), with the four command
 * handlers wrapped (-Wl,--wrap). Each wrapper checks its bug's trigger
 * condition (mirroring experiment/oracle.c and firmware/commands.c) BEFORE
 * running the real handler. The first event ends the input via longjmp, like a
 * sanitizer abort at the first fault. No sanitizer, no coverage.
 *
 * Usage: classify FILE...        or   classify < list-of-paths (one per line)
 * Output, one line per file: "<label> <path>". Labels:
 *   B1 B2 B3     predicted ASAN bug
 *   B4?          message has a printf conversion (tentative, %x may not crash)
 *   B4?+<lbl>    B4? first, then a later event <lbl>
 *   OTHER        UBSAN left shift of a negative hi nibble in hexdecode
 *   NONE         no event (clean exit, ASAN would say norepro)
 *   ERR          file unreadable
 *
 * B4? messages are never passed to the real printf (a %s or %n could crash us).
 * Processing continues past a B4? message (as if printf returned); a later
 * event gives the label "B4?+Bn" / "B4?+OTHER". A file labelled plain "B4?"
 * has no later event.
 * Build: see experiment/dedup_fast.py (builds it if missing) or
 *   clang-17 -O1 -DFW_NO_MAIN firmware/firmware.c firmware/commands.c \
 *     experiment/classify.c -Wl,--wrap=cmd_auth,--wrap=cmd_cfg,--wrap=cmd_write,--wrap=cmd_log \
 *     -o build/exp/bin/classify
 */
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../firmware/firmware.h"

void __real_cmd_auth(const char *arg);
void __real_cmd_write(const char *count_str, const char *hexdata);
void __real_cmd_cfg(const char *key);
void __real_cmd_log(const char *msg);

static jmp_buf g_jb;
static const char *g_label;
static int g_b4;            /* a B4? message was seen earlier in this input */

/* Ends the input. If an earlier B4? message was skipped (its real printf is
 * never run), the label is "B4?+<later event>": the truth is B4 if that printf
 * would have crashed, else the later event. */
static void event(const char *label)
{
    static char comb[32];
    if (g_b4) {
        snprintf(comb, sizeof comb, "B4?+%s", label);
        label = comb;
    }
    g_label = label;
    longjmp(g_jb, 1);
}

/* Same grammar as oracle.c b4_trigger. Extension: glibc also accepts the
 * wide conversions C and S (S dereferences a stack slot like %s), which the
 * oracle does not list; they are treated as B4? so we never run them. */
static int b4_trigger(const char *s)
{
    for (size_t i = 0; s[i]; i++) {
        if (s[i] != '%') continue;
        if (s[i + 1] == '%') { i++; continue; }
        size_t j = i + 1, k = j;
        while (s[k] >= '0' && s[k] <= '9') k++;
        if (k > j && s[k] == '$') j = k + 1;
        while (s[j] && strchr("-+ #0'I", s[j])) j++;
        if (s[j] == '*') {
            j++;
            k = j;
            while (s[k] >= '0' && s[k] <= '9') k++;
            if (k > j && s[k] == '$') j = k + 1;
        } else {
            while (s[j] >= '0' && s[j] <= '9') j++;
        }
        if (s[j] == '.') {
            j++;
            if (s[j] == '*') {
                j++;
                k = j;
                while (s[k] >= '0' && s[k] <= '9') k++;
                if (k > j && s[k] == '$') j = k + 1;
            } else {
                while (s[j] >= '0' && s[j] <= '9') j++;
            }
        }
        while (s[j] && strchr("hlLqjzZt", s[j])) j++;
        if (s[j] && strchr("diouxXcspnaAeEfFgGCS", s[j])) return 1;
    }
    return 0;
}

void __wrap_cmd_auth(const char *arg)
{
    if (strlen(arg) >= 64) event("B1");
    __real_cmd_auth(arg);
}

void __wrap_cmd_cfg(const char *key)
{
    if (strlen(key) == 32) event("B3");
    __real_cmd_cfg(key);
}

void __wrap_cmd_log(const char *msg)
{
    if (b4_trigger(msg)) {       /* tentative; never call the real printf */
        g_b4 = 1;
        return;
    }
    __real_cmd_log(msg);
}

/* Simulate hexdecode(hexdata, region, declen) over a region of eff bytes.
 * Iteration n computes hi (the shift is on hi only; lo is never shifted, and
 * the (uint8_t) cast is explicit, so there is no other UB), then stores
 * out[n]. A negative hi is a UBSAN abort before the store. The store at
 * n == eff is the first out-of-bounds byte (ASAN heap-buffer-overflow). */
void __wrap_cmd_write(const char *count_str, const char *hexdata)
{
    uint32_t count = (uint32_t)strtoul(count_str, NULL, 0);
    uint32_t alloc = count * RECORD_SIZE;
    size_t eff = alloc ? alloc : 1;
    size_t declen = strlen(hexdata) / 2;
    for (size_t n = 0; n < declen; n++) {
        int hi = (char)hexdata[2 * n];          /* plain char: signed on x86 */
        hi = (hi <= '9') ? hi - '0' : (hi | 0x20) - 'a' + 10;
        if (hi < 0) event("OTHER");
        if (n == eff) event("B2");
    }
    __real_cmd_write(count_str, hexdata);
}

static int classify_file(const char *path, const char **label)
{
    FILE *f = fopen(path, "rb");
    if (!f) { *label = "ERR"; return 0; }
    static uint8_t *buf; static size_t cap;
    size_t len = 0, r;
    for (;;) {
        if (len + 65536 > cap) {
            cap = cap ? cap * 2 : 1 << 20;
            buf = realloc(buf, cap);
            if (!buf) abort();
        }
        r = fread(buf + len, 1, cap - len, f);
        if (r == 0) break;
        len += r;
    }
    fclose(f);
    g_label = "NONE";
    g_b4 = 0;
    if (setjmp(g_jb) == 0) {
        fw_feed(buf, len);
        if (g_b4) g_label = "B4?";
    }
    fw_reset();
    *label = g_label;
    return 1;
}

int main(int argc, char **argv)
{
    int outfd = dup(1);
    FILE *out = fdopen(outfd, "w");
    if (!freopen("/dev/null", "w", stdout)) return 2;
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    setvbuf(out, NULL, _IOFBF, 1 << 16);
    const char *label;
    if (argc > 1) {
        for (int i = 1; i < argc; i++) {
            classify_file(argv[i], &label);
            fprintf(out, "%s %s\n", label, argv[i]);
        }
    } else {
        char *line = NULL; size_t lc = 0; ssize_t n;
        while ((n = getline(&line, &lc, stdin)) > 0) {
            if (line[n - 1] == '\n') line[--n] = 0;
            if (!n) continue;
            classify_file(line, &label);
            fprintf(out, "%s %s\n", label, line);
        }
    }
    fflush(out);
    return 0;
}
