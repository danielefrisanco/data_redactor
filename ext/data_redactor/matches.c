#include "matches.h"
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

/*
 * Append the matches of `q` in one NUL-terminated stretch of `text`.
 *
 * With `boundary` the pattern was compiled as:
 *   (^|[^0-9A-Za-z])(CORE)([^0-9A-Za-z]|$)
 * groups: [0]=full match  [1]=left boundary  [2]=CORE  [3]=right boundary
 * and only CORE is recorded. Without it only [0] is asked for, which saves glibc
 * the submatch work when the pattern has groups of its own.
 *
 * A match may be empty (`x*`). It is not recorded, and the search moves on by
 * one byte.
 */
static int search_stretch(const custom_query_t *q, const char *text, const char *cursor,
                          match_list_t *list) {
    regmatch_t m[4];
    size_t nmatch = q->boundary ? 4 : 1;

    while (regexec(q->re, cursor, nmatch, m, 0) == 0) {
        regoff_t so = m[0].rm_so, eo = m[0].rm_eo;
        if (q->boundary) {
            if (m[1].rm_so >= 0 && m[1].rm_eo > m[1].rm_so) so = m[1].rm_eo;
            if (m[3].rm_so >= 0 && m[3].rm_eo > m[3].rm_so) eo = m[3].rm_so;
        }
        if (eo > so) {
            mm_match_t ev = { q->id, (size_t)(cursor - text) + (size_t)so, (size_t)(eo - so) };
            if (!match_list_append(list, &ev, 1)) return 0;
        }
        cursor += m[0].rm_eo;
        if (m[0].rm_eo == m[0].rm_so) {
            if (!*cursor) break;
            cursor++;
        }
    }
    return 1;
}

/*
 * Append the matches of `q` in text[from..to), where text[to] is a NUL. regexec
 * stops at the first NUL, and musl has no REG_STARTEND, so NULs inside the range
 * split it into stretches searched one at a time. A NUL is a non-alphanumeric
 * separator either way, so a match can never usefully span one.
 */
static int search_range(const custom_query_t *q, const char *text, size_t from, size_t to,
                        match_list_t *list) {
    const char *stretch = text + from;
    for (;;) {
        if (!search_stretch(q, text, stretch, list)) return 0;
        stretch += strlen(stretch);
        if (stretch >= text + to) return 1;
        stretch++;
    }
}

/* Same class as the boundary wrapper's [0-9A-Za-z], whatever the locale. */
static int is_word_byte(char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

/* text[len] is a NUL, so the end of the text never splits a word. */
static int splits_word(const char *text, size_t at) {
    return at > 0 && is_word_byte(text[at - 1]) && is_word_byte(text[at]);
}

static int any_edge_splits_word(const char *text, const match_list_t *list) {
    for (size_t i = 0; i < list->n; i++) {
        const mm_match_t *e = &list->ev[i];
        if (splits_word(text, e->start) || splits_word(text, e->start + e->length)) return 1;
    }
    return 0;
}

/* Search each stretch between two of the resolved `spans` on its own, if a span
 * meets it inside a word. */
static int search_joined_stretches(const custom_query_t *q, char *text, size_t len,
                                   const match_list_t *spans, match_list_t *list) {
    size_t from = 0;
    for (size_t i = 0; i <= spans->n; i++) {
        size_t to = i < spans->n ? spans->ev[i].start : len;
        if (to > from && (splits_word(text, from) || splits_word(text, to))) {
            char saved = text[to];
            text[to] = '\0';
            int ok = search_range(q, text, from, to, list);
            text[to] = saved;
            if (!ok) return 0;
        }
        if (i < spans->n) from = to + spans->ev[i].length;
    }
    return 1;
}

/*
 * A token joined to a match with no separator (AKIA…emp1234) has no word boundary
 * there, so a boundary pattern can't see it in the original text; but the match
 * is about to be replaced, which makes it one. Look again at what is left next to
 * the matches, one pattern at a time in registration order, so a pattern also
 * sees the matches of those before it.
 *
 * On entry list->ev[n_builtin..] holds the custom matches found on the whole
 * text, grouped by pattern in the order of `customs`.
 */
static int find_joined_matches(char *text, size_t len, const custom_query_t *customs, int n_customs,
                               size_t n_builtin, match_list_t *list) {
    match_list_t spans = { NULL, 0, 0 };
    int ok = match_list_append(&spans, list->ev, n_builtin);
    size_t next = n_builtin, end = list->n;
    for (int i = 0; ok && i < n_customs; i++) {
        spans.n = mm_resolve(spans.ev, spans.n);
        size_t own = next, joined = list->n;
        while (next < end && list->ev[next].pattern_id == customs[i].id) next++;
        ok = search_joined_stretches(&customs[i], text, len, &spans, list) &&
             match_list_append(&spans, list->ev + own, next - own) &&
             match_list_append(&spans, list->ev + joined, list->n - joined);
    }
    free(spans.ev);
    return ok;
}

int find_custom_matches(char *text, size_t len, const custom_query_t *customs, int n_customs,
                        match_list_t *list) {
    size_t n_builtin = list->n;
    for (int i = 0; i < n_customs; i++)
        if (!search_range(&customs[i], text, 0, len, list)) return 0;
    if (!any_edge_splits_word(text, list)) return 1;
    return find_joined_matches(text, len, customs, n_customs, n_builtin, list);
}
