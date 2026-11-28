/* oracle.c, Magma-style "triggered" canary for the four planted bugs.
 *
 * Linked with -Wl,--wrap=cmd_auth,--wrap=cmd_cfg,--wrap=cmd_write,--wrap=cmd_log.
 * Each wrapper evaluates the trigger condition (mirroring firmware/commands.c)
 * BEFORE calling the real handler, so the record exists even if the sanitizer
 * aborts the process inside the handler. The first trigger of each bug in a
 * process creates $FW_ORACLE_DIR/Bn with O_CREAT|O_EXCL, so the file's birth
 * time is the first trigger across all processes of a trial.
 *
 * Compile: clang-17 -O1 -c oracle.c  (no sanitizer, no coverage flags).
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void __real_cmd_auth(const char *arg);
void __real_cmd_write(const char *count_str, const char *hexdata);
void __real_cmd_cfg(const char *key);
void __real_cmd_log(const char *msg);

static void rec(int idx, const char *a, const char *b)
{
    static int done[4];
    if (done[idx]) return;
    done[idx] = 1;
    const char *d = getenv("FW_ORACLE_DIR");
    if (!d) return;
    char p[4096];
    size_t n = strlen(d);
    if (n > sizeof p - 8) n = sizeof p - 8;
    memcpy(p, d, n);
    p[n++] = '/'; p[n++] = 'B'; p[n++] = (char)('1' + idx); p[n] = 0;
    int fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd >= 0) {
        (void)!write(fd, a, strlen(a));
        if (b) { (void)!write(fd, " ", 1); (void)!write(fd, b, strlen(b)); }
        close(fd);
    }
}

/* B2: mirror cmd_write + hexdecode. hexdecode computes
 *   hi = (hex[0] <= '9') ? hex[0]-'0' : (hex[0]|0x20)-'a'+10
 * on a plain (signed on x86) char, then does hi << 4. A negative hi is a
 * UBSAN abort (-fno-sanitize-recover=all) before the store out[n] of the same
 * iteration, so a negative hi at any n <= eff means the heap overflow never
 * happens. Otherwise the bug triggers iff declen > eff (the store at n == eff
 * is the first out-of-bounds byte). */
static int b2_trigger(const char *count_str, const char *hexdata)
{
    uint32_t count = (uint32_t)strtoul(count_str, NULL, 0);
    uint32_t alloc = count * 8u;
    size_t eff = alloc ? alloc : 1;
    size_t declen = strlen(hexdata) / 2;
    if (declen <= eff) return 0;
    for (size_t n = 0; n <= eff; n++) {
        int hi = (char)hexdata[2 * n];
        hi = (hi <= '9') ? hi - '0' : (hi | 0x20) - 'a' + 10;
        if (hi < 0) return 0;
    }
    return 1;
}

/* B4: msg contains a '%' that starts a real conversion: not "%%", then
 * optional n$ position, flags, width (digits or *), precision, length
 * modifiers, then one of diouxXcspnaAeEfFgG. */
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
        if (s[j] && strchr("diouxXcspnaAeEfFgG", s[j])) return 1;
    }
    return 0;
}

void __wrap_cmd_auth(const char *arg)
{
    if (strlen(arg) >= 64) rec(0, arg, NULL);
    __real_cmd_auth(arg);
}

void __wrap_cmd_write(const char *count_str, const char *hexdata)
{
    if (b2_trigger(count_str, hexdata)) rec(1, count_str, hexdata);
    __real_cmd_write(count_str, hexdata);
}

void __wrap_cmd_cfg(const char *key)
{
    if (strlen(key) == 32) rec(2, key, NULL);
    __real_cmd_cfg(key);
}

void __wrap_cmd_log(const char *msg)
{
    if (b4_trigger(msg)) rec(3, msg, NULL);
    __real_cmd_log(msg);
}
