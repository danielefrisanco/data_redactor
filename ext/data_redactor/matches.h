#ifndef DATA_REDACTOR_MATCHES_H
#define DATA_REDACTOR_MATCHES_H

#include <stddef.h>
#include <regex.h>
#include "matcher.h"

/*
 * Finding matches, built-in and custom alike, as mm_match_t events in the
 * ORIGINAL input's offsets, so mm_resolve can merge overlapping ones whichever
 * engine found them. Plain C: no Ruby API, so these can run with the GVL
 * released or under the custom-pattern mutex.
 *
 * Every function returning int returns 0 on allocation failure, 1 otherwise.
 */
typedef struct {
    mm_match_t *ev;
    size_t      n, cap;
} match_list_t;

int match_list_append(match_list_t *list, const mm_match_t *ev, size_t n);

/* Fill an empty `list` with the raw (unresolved) events of the built-ins
 * enabled in bits[0..NUM_PATTERNS). */
int find_builtin_matches(const char *input, size_t len, const int *bits, match_list_t *list);

/* A custom pattern to look for. `boundary` says `re` was compiled through
 * wrap_boundary. Its matches carry `id` as their pattern_id. */
typedef struct {
    const regex_t *re;
    int            boundary;
    int            id;
} custom_query_t;

/*
 * Append every match of the custom patterns to `list`, which holds the raw events
 * of find_builtin_matches. text[len] must be a NUL; the text is written to during
 * the call but restored.
 *
 * Custom patterns are matched on the original text, not on text the built-ins
 * already rewrote: a built-in match taking part of a custom token would leave the
 * rest of it unmatched, and visible.
 */
int find_custom_matches(char *text, size_t len, const custom_query_t *customs, int n_customs,
                        match_list_t *list);

#endif
