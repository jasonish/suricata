/* The local-only libunwind ABI uses architecture-specific macros and
 * opaque cursor storage. No logger locks, stdio or application callbacks
 * are safe here. A signal can interrupt the logger itself. */
#define _GNU_SOURCE
#define UNW_LOCAL_ONLY
#include <libunwind.h>
#include <signal.h>
#include <unistd.h>

struct Trace {
    char *data;
    size_t len;
    size_t cap;
};

static void Append(struct Trace *t, const char *s)
{
    while (t->len < t->cap && *s)
        t->data[t->len++] = *s++;
}

static void Offset(struct Trace *t, unw_word_t offset)
{
    char hex[2 * sizeof(offset) + 1];
    unsigned i = sizeof(hex) - 1;
    hex[i] = '\0';
    do {
        hex[--i] = "0123456789abcdef"[offset & 15];
        offset >>= 4;
    } while (offset || i > sizeof(hex) - 9);
    Append(t, "+0x");
    Append(t, hex + i);
}

/* A null context requests a snapshot of the calling thread for testing.
 * Always leave room for a newline, even when truncating a long trace. */
size_t SCFormatTrace(int sig, void *context, char *out, size_t size)
{
    if (size < 4)
        return 0;
    struct Trace t = { out, 0, size - 1 };
    Append(&t, "Error: suricata: stacktrace:sig ");
    char number[] = { (char)('0' + sig / 10), (char)('0' + sig % 10), ':', '\0' };
    Append(&t, number + (sig < 10));
    unw_cursor_t cursor;
    unw_context_t local;
    int r;
    if (context) {
        r = unw_init_local2(&cursor, context, UNW_INIT_SIGNAL_FRAME);
    } else {
        r = unw_getcontext(&local);
        if (r == 0)
            r = unw_init_local(&cursor, &local);
    }
    if (r < 0)
        Append(&t, "[unknown]");
    for (unsigned depth = 0; r >= 0 && depth < 128 && t.len < t.cap; depth++) {
        unw_word_t offset = 0;
        char name[256] = { 0 };
        r = unw_get_proc_name(&cursor, name, sizeof(name), &offset);
        if (r == 0 || r == -UNW_ENOMEM) {
            name[sizeof(name) - 1] = '\0';
            Append(&t, name);
            Offset(&t, offset);
        } else {
            Append(&t, "[unknown]");
        }
        r = unw_step(&cursor);
        if (r <= 0)
            break;
        Append(&t, ";");
    }
    if (t.len == t.cap || r > 0) {
        t.len -= 3;
        Append(&t, "...");
    }
    t.data[t.len++] = '\n';
    return t.len;
}

void SCFatalSignal(int sig, siginfo_t *info, void *context)
{
    (void)info;
    char msg[4096];
    size_t n = SCFormatTrace(sig, context, msg, sizeof(msg));
    ssize_t written = write(STDERR_FILENO, msg, n);
    (void)written;
    /* SA_RESETHAND restored the default action on entry. Re-raise on
     * this thread so supervisors retain the signal termination status. */
    raise(sig);
}
