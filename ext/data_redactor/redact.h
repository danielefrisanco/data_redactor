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
 * Replace all occurrences of a compiled pattern in `input` (in_len bytes, may
 * contain NULs) with the placeholder. Returns a newly malloc'd NUL-terminated
 * buffer (caller must free) and writes its length to *out_len_p, or returns
 * NULL on allocation failure.
 */
char *replace_all_matches(regex_t *pattern, const char *input, size_t in_len,
                          int use_boundary, const placeholder_t *ph,
                          size_t *out_len_p);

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

#endif
