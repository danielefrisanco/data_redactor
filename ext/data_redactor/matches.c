#include "matches.h"
#include "pattern_source.h"
#include "patterns.h"
#include <stdlib.h>
#include <string.h>

int match_list_append(match_list_t *list, const mm_match_t *ev, size_t n) {
    if (n == 0) return 1;
    if (list->n + n > list->cap) {
        size_t cap = list->cap ? list->cap : 16;
        while (cap < list->n + n) cap *= 2;
        mm_match_t *grown = (mm_match_t *)realloc(list->ev, cap * sizeof(mm_match_t));
        if (!grown) return 0;
        list->ev = grown;
        list->cap = cap;
    }
    memcpy(list->ev + list->n, ev, n * sizeof(mm_match_t));
    list->n += n;
    return 1;
}

int find_builtin_matches(const char *input, size_t len, const int *bits, match_list_t *list) {
    /* A full buffer may mean a truncated scan: grow it and scan again, so no
     * match is ever silently dropped. */
    size_t cap = len / 4 + 16;
    for (;;) {
        mm_match_t *grown = (mm_match_t *)realloc(list->ev, cap * sizeof(mm_match_t));
        if (!grown) return 0;
        list->ev = grown;
        list->cap = cap;
        list->n = mm_scan(input, len, bits, (size_t)NUM_PATTERNS, list->ev, cap);
        if (list->n < cap) return 1;
        cap *= 2;
    }
}

/* First byte at or before `at` that can start a character (UTF-8). */
static const char *char_start(const char *at, const char *first) {
    while (at > first && ((unsigned char)*at & 0xC0) == 0x80) at--;
    return at;
}

/*
 * Append the matches of `q` in the NUL-terminated string at `cursor`.
 *
 * With `boundary` the pattern was compiled as:
 *   (^|[^0-9A-Za-z])(CORE)([^0-9A-Za-z]|$)
 * groups: [0]=full match  [1]=left boundary  [2]=CORE  [3]=right boundary
 * and only CORE is recorded.
 *
 * Boundary alternatives stop glibc from skipping ahead to where a match can start,
 * so `core` is looked for on its own first (about 8 times faster) and the full
 * pattern only from there.
 *
 * A match may be empty (`x*`). It is not recorded, and the search moves on by
 * one byte.
 */
static int search_string(custom_query_t *q, const char *text, const char *cursor, int eflags,
                         match_list_t *list) {
    regmatch_t m[4];
    for (;;) {
        const char *at = cursor;
        int flags = eflags;
        if (q->core) {
            if (regexec(q->core, cursor, 1, m, flags) != 0) return 1;
            q->found_core = 1;
            if (m[0].rm_so > 0) at = char_start(cursor + m[0].rm_so - 1, cursor);
            if (at > cursor) flags |= REG_NOTBOL;
        }
        if (regexec(q->re, at, q->boundary ? 4 : 1, m, flags) != 0) return 1;

        regoff_t so = m[0].rm_so, eo = m[0].rm_eo;
        if (q->boundary) {
            if (m[1].rm_so >= 0 && m[1].rm_eo > m[1].rm_so) so = m[1].rm_eo;
            if (m[3].rm_so >= 0 && m[3].rm_eo > m[3].rm_so) eo = m[3].rm_so;
        }
        if (eo > so) {
            mm_match_t ev = { q->id, (size_t)(at - text) + (size_t)so, (size_t)(eo - so) };
            if (!match_list_append(list, &ev, 1)) return 0;
        }
        cursor = at + m[0].rm_eo;
        if (m[0].rm_eo == m[0].rm_so) {
            if (!*cursor) return 1;
            cursor++;
        }
        eflags &= ~REG_NOTBOL;
    }
}

/*
 * Append the matches of `q` in text[from..to), where text[to] is a NUL. regexec
 * stops at the first NUL, and musl has no REG_STARTEND, so NULs inside the range
 * split it into strings searched one at a time. A NUL is a non-alphanumeric
 * separator either way, so a match can never usefully span one. `eflags` says
 * which ends of the range are not ends of the text.
 */
static int search_range(custom_query_t *q, const char *text, size_t from, size_t to,
                        int eflags, match_list_t *list) {
    const char *string = text + from;
    for (;;) {
        const char *end = string + strlen(string);
        int last = end >= text + to;
        if (!search_string(q, text, string, last ? eflags : eflags & ~REG_NOTEOL, list)) return 0;
        if (last) return 1;
        string = end + 1;
        eflags &= ~REG_NOTBOL;
    }
}

/*
 * Append the matches of `q` in text[from..to) as if the matches on either side
 * were already redacted: the pattern sees the brackets of a placeholder there,
 * which matter to one that checks what is next to it (a boundary, `[^0-9]`).
 */
static int search_between(custom_query_t *q, char *text, size_t from, size_t to, size_t len,
                          match_list_t *list) {
    size_t lo = from > 0 ? from - 1 : 0, hi = to < len ? to + 1 : len;
    char saved_lo = text[lo], saved_to = text[to], saved_hi = text[hi];
    if (from > 0) text[lo] = ']';
    if (to < len) text[to] = '[';
    text[hi] = '\0';
    size_t n = list->n;
    int ok = search_range(q, text, lo, hi, (from > 0 ? REG_NOTBOL : 0) | (to < len ? REG_NOTEOL : 0),
                          list);
    text[hi] = saved_hi;
    text[to] = saved_to;
    text[lo] = saved_lo;

    size_t kept = n;
    for (; n < list->n; n++) {
        mm_match_t ev = list->ev[n];
        size_t end = ev.start + ev.length;
        if (ev.start < from) ev.start = from;
        if (end > to) end = to;
        if (end <= ev.start) continue;
        ev.length = end - ev.start;
        list->ev[kept++] = ev;
    }
    list->n = kept;
    return ok;
}

/* Whether redacting text[outside] can make `q` match a token reaching text[inside]. */
static int blocked_by(const custom_query_t *q, const char *text, size_t outside, size_t inside) {
    return (q->bytes[(unsigned char)text[outside]] & BYTE_BLOCKS) &&
           (q->bytes[(unsigned char)text[inside]] & BYTE_MATCHES);
}

/*
 * Write to `found` what `q` matches in the stretches between `spans`. Its matches
 * on the whole text are list->ev[own..own_end). In a stretch they are the answer,
 * unless one of them reaches or touches one of its ends from outside (with its
 * boundary characters, it may have used up part of a match in the stretch), or the
 * character next to it blocked a match. Then the stretch is searched on its own,
 * and what that finds is appended to `list` too. Sets *crossed if a match reaches
 * into or out of a stretch.
 */
static int search_stretches(custom_query_t *q, char *text, size_t len, const match_list_t *spans,
                            match_list_t *list, size_t own, size_t own_end, match_list_t *found,
                            int *crossed) {
    size_t from = 0;
    found->n = 0;
    if (q->core && !q->found_core) return 1;
    for (size_t i = 0; i <= spans->n; i++) {
        size_t to = i < spans->n ? spans->ev[i].start : len;
        int touches = 0;
        for (; own < own_end && list->ev[own].start + list->ev[own].length <= from; own++)
            touches = list->ev[own].start + list->ev[own].length == from;
        size_t first = own;
        int cut = own < own_end && list->ev[own].start < from;
        while (own < own_end && list->ev[own].start + list->ev[own].length <= to) own++;
        cut |= own < own_end && list->ev[own].start < to;
        touches |= own < own_end && list->ev[own].start == to;
        *crossed |= cut;

        if (to > from) {
            size_t n = found->n;
            if (cut || touches || (from > 0 && blocked_by(q, text, from - 1, from)) ||
                (to < len && blocked_by(q, text, to, to - 1))) {
                if (!search_between(q, text, from, to, len, found) ||
                    !match_list_append(list, found->ev + n, found->n - n)) return 0;
            } else if (!match_list_append(found, list->ev + first, own - first)) {
                return 0;
            }
        }
        if (i < spans->n) from = to + spans->ev[i].length;
    }
    return 1;
}

/* Merge `found` into `spans`. Both are in ascending order and share no byte. */
static int merge_into(match_list_t *spans, const match_list_t *found) {
    size_t a = spans->n, b = found->n;
    if (!match_list_append(spans, found->ev, b)) return 0;
    for (size_t to = a + b; b > 0; )
        spans->ev[--to] = a > 0 && spans->ev[a - 1].start > found->ev[b - 1].start ? spans->ev[--a]
                                                                                  : found->ev[--b];
    return 1;
}

static int resolve_copy(match_list_t *spans, const match_list_t *list, size_t n) {
    spans->n = 0;
    if (!match_list_append(spans, list->ev, n)) return 0;
    spans->n = mm_resolve(spans->ev, spans->n);
    return 1;
}

int find_custom_matches(char *text, size_t len, custom_query_t *customs, int n_customs,
                        match_list_t *list) {
    size_t n_builtin = list->n;
    int found_core = 0;
    for (int i = 0; i < n_customs; i++) {
        customs[i].found_core = 0;
        if (!search_range(&customs[i], text, 0, len, 0, list)) return 0;
        found_core |= !customs[i].core || customs[i].found_core;
    }
    if (!found_core) return 1;

    /* The matches found above are grouped by pattern, in the order of `customs`. */
    match_list_t spans = { NULL, 0, 0 }, found = { NULL, 0, 0 };
    size_t next = n_builtin, end = list->n;
    int crossed = 0;
    int ok = resolve_copy(&spans, list, n_builtin);
    for (int i = 0; ok && i < n_customs; i++) {
        size_t own = next;
        while (next < end && list->ev[next].pattern_id == customs[i].id) next++;
        ok = search_stretches(&customs[i], text, len, &spans, list, own, next, &found, &crossed) &&
             merge_into(&spans, &found);
    }

    /* A match reaching out of a span makes it longer than the stretches above
     * assumed: look at what is left over next to the longer ones too. */
    if (ok && crossed) {
        ok = resolve_copy(&spans, list, list->n);
        for (int i = 0; ok && i < n_customs; i++)
            ok = search_stretches(&customs[i], text, len, &spans, list, 0, 0, &found, &crossed) &&
                 merge_into(&spans, &found);
    }
    free(found.ev);
    free(spans.ev);
    return ok;
}
