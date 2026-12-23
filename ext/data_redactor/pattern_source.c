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

/* Whether the quantifier at `p`, if any, lets what is before it match nothing. */
static int is_optional(const char *p) {
    while (*p == '+') p++;
    return *p && strchr("*?{", *p) != NULL;
}

/* The character the atom at `p` stands for if it is a literal ASCII one, or 0. */
static char literal_at(const char *p) {
    if (*p == '\\') return p[1] && strchr(".[]{}()*+?|^$/\\-", p[1]) ? p[1] : 0;
    return (unsigned char)*p > 127 || strchr(".[()*+?{|^$", *p) ? 0 : *p;
}

char *dup_prefix(const char *source) {
    const char *p = source;
    if (strncmp(p, "(^|[^", 5) == 0) {
        p = atom_end(p + 3);
        if (*p++ != ')') return NULL;
    }
    int open = 0;   /* groups the prefix is in */
    for (; *p == '('; p++) open++;

    char *prefix = (char *)malloc(strlen(p) + 1);
    if (!prefix) return NULL;
    size_t n = 0;
    for (char c; *p && (c = literal_at(p)) && !is_optional(atom_end(p)); p = atom_end(p))
        prefix[n++] = c;
    prefix[n] = '\0';

    /* An alternative to the prefix, or a group around it that may be left out. */
    int depth = open, required = n > 0;
    for (; *p; p = atom_end(p)) {
        if (*p == '|' && depth == open) required = 0;
        if (*p == '(') depth++;
        if (*p == ')') {
            if (depth == open) {
                open--;
                if (is_optional(p + 1)) required = 0;
            }
            depth--;
        }
    }
    if (required) return prefix;
    free(prefix);
    return NULL;
}

typedef unsigned char byteset_t[256];

static void add_all(byteset_t set, const byteset_t other) {
    for (int c = 0; c < 256; c++) set[c] |= other[c];
}

/* The ASCII bytes the bracket expression p[0..len) accepts; all if that can't be told. */
static void bracket_bytes(const char *p, size_t len, byteset_t set) {
    regex_t re;
    char *expr = strndup(p, len);
    if (expr && regcomp(&re, expr, REG_EXTENDED | REG_NOSUB) == 0) {
        for (int c = 1; c < 128; c++) {
            const char s[] = { (char)c, '\0' };
            set[c] = regexec(&re, s, 0, NULL, 0) == 0;
        }
        regfree(&re);
    } else {
        memset(set, 1, 256);
    }
    free(expr);
}

static int parse_alternatives(const char **p, byteset_t first, byteset_t last);

/* Set the bytes a match of the sequence at *p can start and end with, and move *p
 * past it. Returns whether it can match nothing. */
static int parse_sequence(const char **p, byteset_t first, byteset_t last) {
    int empty = 1;
    memset(first, 0, 256);
    memset(last, 0, 256);
    while (**p && **p != '|' && **p != ')') {
        byteset_t f = { 0 }, l = { 0 };
        const char *end = atom_end(*p);
        int optional = 0;
        if (**p == '(') {
            ++*p;
            optional = parse_alternatives(p, f, l);
            end = *p + (**p == ')');
        } else {
            /* A quantifier applies to a whole character, not to its last byte. */
            if (**p == '^' || **p == '$' || (unsigned char)**p > 127) optional = 1;
            if (**p == '[') bracket_bytes(*p, (size_t)(end - *p), f);
            else if (**p == '.') memset(f, 1, 256);
            else f[(unsigned char)end[-1]] = 1;
            memcpy(l, f, 256);
        }
        for (*p = end; **p && strchr("*+?{", **p); ++*p) {
            if (**p != '{') { optional |= **p != '+'; continue; }
            optional |= (*p)[1] == '0' || (*p)[1] == ',';
            while (**p && **p != '}') ++*p;
            if (!**p) break;
        }
        if (empty) add_all(first, f);
        if (!optional) memset(last, 0, 256);
        add_all(last, l);
        empty &= optional;
    }
    return empty;
}

static int parse_alternatives(const char **p, byteset_t first, byteset_t last) {
    int empty = parse_sequence(p, first, last);
    while (**p == '|') {
        byteset_t f, l;
        ++*p;
        empty |= parse_sequence(p, f, l);
        add_all(first, f);
        add_all(last, l);
    }
    return empty;
}

/* `blocks`: the bytes that stop a boundary at either end of `core` from matching. */
static void classify_core(const char *core, const byteset_t blocks, unsigned char bytes[256]) {
    byteset_t first, last;
    const char *p = core;
    int unknown = parse_alternatives(&p, first, last) || *p;
    for (int c = 0; c < 256; c++) {
        /* A byte above 127 is only part of a character: assume the worst. */
        if (blocks[c] || c > 127) bytes[c] |= BYTE_BLOCKS;
        if (first[c] || last[c] || unknown || c > 127) bytes[c] |= BYTE_MATCHES;
    }
}

/* CORE from `(^|[^...])CORE([^...]|$)`, for the caller to free, with the bytes its
 * boundaries don't accept. NULL if `source` has another form. */
static char *dup_wrapped_core(const char *source, byteset_t blocks) {
    if (strncmp(source, "(^|[^", 5) != 0) return NULL;
    const char *core = atom_end(source + 3);
    byteset_t left = { 0 }, right = { 0 };
    bracket_bytes(source + 3, (size_t)(core - source) - 3, left);
    if (*core++ != ')' || (*core && strchr("*+?{", *core))) return NULL;
    int depth = 0;
    for (const char *p = core; *p; p = atom_end(p)) {
        if (depth == 0 && strncmp(p, "([^", 3) == 0 && strcmp(atom_end(p + 1), "|$)") == 0) {
            bracket_bytes(p + 1, (size_t)(atom_end(p + 1) - p) - 1, right);
            for (int c = 0; c < 256; c++) blocks[c] = !left[c] || !right[c];
            return strndup(core, (size_t)(p - core));
        }
        if (*p == '|' && depth == 0) return NULL;
        if (*p == '(') depth++;
        if (*p == ')') depth--;
    }
    return NULL;
}

void classify_bytes(const char *source, int boundary, unsigned char bytes[256]) {
    memset(bytes, 0, 256);
    for (const char *p = source; *p; p = atom_end(p))
        if (*p == '\\' && !literal_at(p)) {   /* `\<`, a back-reference, … */
            memset(bytes, BYTE_BLOCKS | BYTE_MATCHES, 256);
            return;
        }

    byteset_t blocks = { 0 };
    if (boundary) {
        for (int c = 0; c < 128; c++)
            blocks[c] = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        classify_core(source, blocks, bytes);
        return;
    }
    char *core = dup_wrapped_core(source, blocks);
    if (core) {
        classify_core(core, blocks, bytes);
        free(core);
        return;
    }

    /* Any bracket expression may be what checks the neighbour. If it accepts a
     * placeholder's bracket, the bytes it doesn't accept block it. */
    memset(bytes, BYTE_MATCHES, 256);
    for (const char *p = source, *end; *p; p = end) {
        end = atom_end(p);
        if (*p != '[') continue;
        byteset_t set = { 0 };
        bracket_bytes(p, (size_t)(end - p), set);
        if (set['['] || set[']'])
            for (int c = 0; c < 256; c++)
                if (!set[c] || c > 127) bytes[c] |= BYTE_BLOCKS;
    }
}
