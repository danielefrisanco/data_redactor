#include "pattern_source.h"
#include <regex.h>
#include <stdlib.h>
#include <string.h>

/* End of the bracket expression, escape or single character at `p`. */
static const char *atom_end(const char *p) {
    if (*p == '\\' && p[1]) return p + 2;
    if (*p != '[') return p + 1;
    p++;
    if (*p == '^') p++;
    if (*p == ']') p++;
    while (*p && *p != ']') {
        const char *close = NULL;
        if (*p == '[' && p[1] && strchr(":.=", p[1])) {
            const char end[] = { p[1], ']', '\0' };
            close = strstr(p + 2, end);
        }
        p = close ? close + 2 : p + 1;
    }
    return *p ? p + 1 : p;
}

/* CORE runs from `core` to `end` in `(^|[^...])CORE([^...]|$)`. */
static int find_wrapped_core(const char *source, const char **core, const char **end) {
    if (strncmp(source, "(^|[^", 5) != 0) return 0;
    const char *p = atom_end(source + 3);
    if (*p != ')') return 0;
    *core = ++p;
    for (int depth = 0; *p; p = atom_end(p)) {
        if (depth == 0 && strncmp(p, "([^", 3) == 0 && strcmp(atom_end(p + 1), "|$)") == 0) {
            *end = p;
            return 1;
        }
        if (*p == '(') depth++;
        if (*p == ')') depth--;
    }
    return 0;
}

char *dup_core(const char *source, int boundary) {
    const char *core = source, *end = source + strlen(source);
    if (!boundary && !find_wrapped_core(source, &core, &end)) return NULL;

    /* Anchors and word edges depend on what is around the core (glibc's `^` even
     * matches after a newline, but only inside a wrapper), and the number of a
     * back-reference on the groups before it. */
    for (const char *p = core; p < end; p = atom_end(p))
        if (*p == '^' || *p == '$' || (*p == '\\' && !strchr(".[]{}()*+?|^$/\\-", p[1]))) return NULL;
    return strndup(core, (size_t)(end - core));
}

static int matches_byte(const regex_t *re, unsigned char c) {
    const char s[] = { (char)c, '\0' };
    return regexec(re, s, 0, NULL, 0) == 0;
}

/* `blocks`: the bracket expression may be what checks the neighbouring byte. If it
 * accepts a placeholder's bracket, the bytes it doesn't accept block it. */
static void classify_bracket(const char *p, size_t len, int blocks, unsigned char bytes[256]) {
    regex_t re;
    char *expr = strndup(p, len);
    if (!expr || regcomp(&re, expr, REG_EXTENDED | REG_NOSUB) != 0) {
        memset(bytes, BYTE_BLOCKS | BYTE_MATCHES, 256);
        free(expr);
        return;
    }
    blocks = blocks && (matches_byte(&re, '[') || matches_byte(&re, ']'));
    for (int c = 1; c < 256; c++) {
        /* A byte above 127 is only part of a character: assume both. */
        int matches = matches_byte(&re, (unsigned char)c);
        if (matches || c > 127) bytes[c] |= BYTE_MATCHES;
        if (blocks && (!matches || c > 127)) bytes[c] |= BYTE_BLOCKS;
    }
    regfree(&re);
    free(expr);
}

void classify_bytes(const char *source, int boundary, unsigned char bytes[256]) {
    memset(bytes, 0, 256);
    memset(bytes + 128, BYTE_MATCHES, 128);
    if (boundary) {
        for (int c = 0; c < 256; c++)
            if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c > 127)
                bytes[c] |= BYTE_BLOCKS;
    }
    for (const char *p = source, *end; *p; p = end) {
        end = atom_end(p);
        if (*p == '[') {
            classify_bracket(p, (size_t)(end - p), !boundary, bytes);
        } else if (*p == '.' || (*p == '\\' && !strchr(".[]{}()*+?|^$/\\-", p[1]))) {
            for (int c = 0; c < 256; c++) bytes[c] |= *p == '.' ? BYTE_MATCHES : BYTE_BLOCKS | BYTE_MATCHES;
        } else {
            bytes[(unsigned char)end[-1]] |= BYTE_MATCHES;
        }
    }
}
