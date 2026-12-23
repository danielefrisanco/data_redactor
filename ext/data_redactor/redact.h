#ifndef DATA_REDACTOR_REDACT_H
#define DATA_REDACTOR_REDACT_H

#include <ruby.h>
#include <regex.h>
#include "matches.h"

/*
 * Build a boundary-wrapped version of a pattern:
 *   (^|[^0-9A-Za-z])(PATTERN)([^0-9A-Za-z]|$)
 * Caller must free the returned string.
 */
char *wrap_boundary(const char *core);

/* A custom pattern's tag and name as they were when it matched. The registry
 * entry itself may be gone once the custom-pattern mutex is released. */
typedef struct {
    int   tag;
    char *name;   /* NULL when the pattern had no match */
} custom_label_t;

/*
 * Every match of one input, built-in and custom, resolved into ascending
 * non-overlapping spans in the input's own offsets. A span with pattern_id >=
 * NUM_PATTERNS is named after custom pattern customs[pattern_id - NUM_PATTERNS].
 */
typedef struct {
    match_list_t    spans;
    custom_label_t *customs;
    int             n_customs;
} match_set_t;

/*
 * Find and resolve every match of the patterns enabled in `rb_enable_bits`.
 * With `may_release_gvl`, the built-in scan of a large input runs without the
 * GVL. Raises NoMemoryError; otherwise the caller must free_match_set, through
 * rb_ensure if it makes Ruby calls first.
 */
match_set_t find_matches(VALUE rb_text, VALUE rb_enable_bits, int may_release_gvl);
VALUE free_match_set(VALUE set_p);   /* a match_set_t *; always returns nil */

int         match_tag(const match_set_t *set, const mm_match_t *span);
const char *match_name(const match_set_t *set, const mm_match_t *span);

/*
 * Build the redacted copy of `rb_text`, replacing only the spans that start
 * before byte `limit`. The result stops at the commit point: `limit`, or the end
 * of the last replaced span if that is further on. Writes the input bytes it
 * covers to *used_p. Raises NoMemoryError.
 */
VALUE build_redacted(VALUE rb_text, const match_set_t *set, size_t limit,
                     int ph_mode, const char *ph_str, size_t *used_p);

/*
 * DataRedactor._redact(text, ph_mode, ph_str, enable_bits) -> String
 *
 * `enable_bits` is an Array of Integers, one per pattern index. The first
 * NUM_PATTERNS entries cover built-ins; any extra entries cover currently
 * registered custom patterns in registration order. A 0 entry skips that
 * pattern entirely; non-zero runs it. The Ruby layer compiles `only:` /
 * `except:` (mixed Symbol+String) into this array.
 */
VALUE rb_data_redactor_redact(VALUE self, VALUE rb_text,
                              VALUE rb_ph_mode, VALUE rb_ph_str,
                              VALUE rb_enable_bits);

/*
 * DataRedactor._redact_window(text, ph_mode, ph_str, enable_bits, limit)
 *   -> [String, Integer]
 *
 * Redacts one window of a chunked input. Every match is found with the whole
 * window as context, but only those starting before byte `limit` are applied.
 * Returns the redacted text up to the commit point and the number of input
 * bytes it covers (>= limit); the next window starts there.
 */
VALUE rb_data_redactor_redact_window(VALUE self, VALUE rb_text,
                                     VALUE rb_ph_mode, VALUE rb_ph_str,
                                     VALUE rb_enable_bits, VALUE rb_limit);

#endif
