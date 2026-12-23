#include "scan.h"
#include "patterns.h"
#include "placeholder.h"
#include "redact.h"
#include "tags.h"
#include <stdint.h>
#include <stdlib.h>

/* Order in which matches are reported: the built-in ones by position, then each
 * custom pattern's by position, in registration order. */
static int by_report_order(const void *a, const void *b) {
    const mm_match_t *x = a, *y = b;
    int cx = x->pattern_id < NUM_PATTERNS ? -1 : x->pattern_id;
    int cy = y->pattern_id < NUM_PATTERNS ? -1 : y->pattern_id;
    if (cx != cy) return cx < cy ? -1 : 1;
    return x->start < y->start ? -1 : x->start > y->start;
}

static VALUE match_hash(const match_set_t *set, const mm_match_t *span, const char *input) {
    VALUE h = rb_hash_new();
    rb_hash_aset(h, ID2SYM(rb_intern("tag")),
                 ID2SYM(rb_intern(tag_name_for_bit(match_tag(set, span)))));
    rb_hash_aset(h, ID2SYM(rb_intern("name")),   rb_str_new_cstr(match_name(set, span)));
    rb_hash_aset(h, ID2SYM(rb_intern("value")),  rb_str_new(input + span->start, (long)span->length));
    rb_hash_aset(h, ID2SYM(rb_intern("start")),  LONG2NUM((long)span->start));
    rb_hash_aset(h, ID2SYM(rb_intern("length")), LONG2NUM((long)span->length));
    return h;
}

/* Scan `rb_text`, reporting and applying only matches that start before
 * `limit` (in_len for the whole text). Writes the input bytes the result covers
 * to *used_p. */
static VALUE scan_up_to(VALUE rb_text, VALUE rb_enable_bits, size_t limit, size_t *used_p) {
    match_set_t set = find_matches(rb_text, rb_enable_bits, 0);
    VALUE rb_redacted = build_redacted(rb_text, &set, limit, PLACEHOLDER_MODE_PLAIN,
                                       "[REDACTED]", used_p);

    match_list_t *spans = &set.spans;
    while (spans->n > 0 && spans->ev[spans->n - 1].start >= limit) spans->n--;
    if (set.n_customs > 0) qsort(spans->ev, spans->n, sizeof(mm_match_t), by_report_order);

    VALUE matches = rb_ary_new_capa((long)spans->n);
    for (size_t i = 0; i < spans->n; i++)
        rb_ary_push(matches, match_hash(&set, &spans->ev[i], RSTRING_PTR(rb_text)));
    free_match_set(&set);

    VALUE result = rb_hash_new();
    rb_hash_aset(result, ID2SYM(rb_intern("redacted")), rb_redacted);
    rb_hash_aset(result, ID2SYM(rb_intern("matches")),  matches);
    return result;
}

VALUE rb_data_redactor_scan(VALUE self, VALUE rb_text, VALUE rb_enable_bits) {
    size_t used;
    return scan_up_to(rb_text, rb_enable_bits, SIZE_MAX, &used);
}

VALUE rb_data_redactor_scan_window(VALUE self, VALUE rb_text, VALUE rb_enable_bits,
                                   VALUE rb_limit) {
    size_t used;
    VALUE result = scan_up_to(rb_text, rb_enable_bits, NUM2SIZET(rb_limit), &used);
    return rb_assoc_new(result, SIZET2NUM(used));
}
