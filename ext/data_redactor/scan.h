#ifndef DATA_REDACTOR_SCAN_H
#define DATA_REDACTOR_SCAN_H

#include <ruby.h>

/*
 * DataRedactor._scan(text, enable_bits) -> { redacted: String, matches: Array<Hash> }
 * enable_bits: same per-pattern 0/1 array as _redact.
 */
VALUE rb_data_redactor_scan(VALUE self, VALUE rb_text, VALUE rb_enable_bits);

/*
 * DataRedactor._scan_window(text, enable_bits, limit) -> [Hash, Integer]
 * Scans one window of a chunked input: matches are found with the whole window
 * as context, but only those starting before byte `limit` are reported and
 * redacted. Returns _scan's hash for the text up to the commit point and the
 * number of input bytes it covers (>= limit).
 */
VALUE rb_data_redactor_scan_window(VALUE self, VALUE rb_text, VALUE rb_enable_bits,
                                   VALUE rb_limit);

#endif
