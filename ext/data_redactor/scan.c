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

typedef struct {
    match_set_t set;
    VALUE       rb_text;
    size_t      limit;
    size_t     *used_p;
} scan_call_t;

static VALUE report_matches(VALUE p) {
    scan_call_t *c = (scan_call_t *)p;
    VALUE rb_redacted = build_redacted(c->rb_text, &c->set, c->limit, PLACEHOLDER_MODE_PLAIN,
                                       "[REDACTED]", c->used_p);

    match_list_t *spans = &c->set.spans;
    while (spans->n > 0 && spans->ev[spans->n - 1].start >= c->limit) spans->n--;
    if (c->set.n_customs > 0) qsort(spans->ev, spans->n, sizeof(mm_match_t), by_report_order);

    VALUE matches = rb_ary_new_capa((long)spans->n);
    for (size_t i = 0; i < spans->n; i++)
        rb_ary_push(matches, match_hash(&c->set, &spans->ev[i], RSTRING_PTR(c->rb_text)));

    VALUE result = rb_hash_new();
    rb_hash_aset(result, ID2SYM(rb_intern("redacted")), rb_redacted);
    rb_hash_aset(result, ID2SYM(rb_intern("matches")),  matches);
    return result;
}

/* Scan `rb_text`, reporting and applying only matches that start before
 * `limit` (in_len for the whole text). Writes the input bytes the result covers
 * to *used_p. */
static VALUE scan_up_to(VALUE rb_text, VALUE rb_enable_bits, size_t limit, size_t *used_p) {
    scan_call_t call = { find_matches(rb_text, rb_enable_bits, 0), rb_text, limit, used_p };
    return rb_ensure(report_matches, (VALUE)&call, free_match_set, (VALUE)&call.set);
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
