#ifndef DATA_REDACTOR_REDACT_H
#define DATA_REDACTOR_REDACT_H

#include <ruby.h>
#include <regex.h>
#include "placeholder.h"

/*
 * Build a boundary-wrapped version of a pattern:
 *   (^|[^0-9A-Za-z])(PATTERN)([^0-9A-Za-z]|$)
 * Caller must free the returned string.
 */
char *wrap_boundary(const char *core);

/*
 * A window's commit point carried through one rewrite. On entry `in` is a byte
 * offset in the rewrite's input; on return `out` is the matching offset in its
 * output. A replaced span that starts before `in` and ends after it belongs to
 * the window, so `in` moves forward to the span's end.
 */
typedef struct {
    size_t in;
    size_t out;
} cut_t;

/*
 * Replace all occurrences of a compiled pattern in `input` (in_len bytes, may
 * contain NULs) with the placeholder, carrying `cut` through the rewrite.
 * Returns a newly malloc'd NUL-terminated buffer (caller must free) and writes
 * its length to *out_len_p, or returns NULL on allocation failure.
 */
char *replace_all_matches(regex_t *pattern, const char *input, size_t in_len,
                          int use_boundary, const placeholder_t *ph,
                          cut_t *cut, size_t *out_len_p);

/*
 * After a custom-pattern pass over a window: keep `result` up to `keep` bytes
 * and re-append the window's original bytes from `used` on, so the next pass
 * sees the same right context. Frees `result`; returns the new buffer, or NULL
 * on allocation failure.
 */
char *restore_window_tail(char *result, size_t keep, const char *input,
                          size_t in_len, size_t used, size_t *work_len_p);

/*
 * Copy the enable_bits Array into a C int[] before the custom-pattern mutex is
 * taken. enable_bits_count gives the entry count, max(len, NUM_PATTERNS);
 * allocate that many ints with ALLOCV_N and pass them to copy_enable_bits.
 */
long enable_bits_count(VALUE rb_enable_bits);
void copy_enable_bits(VALUE rb_enable_bits, int *bits, long n);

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
