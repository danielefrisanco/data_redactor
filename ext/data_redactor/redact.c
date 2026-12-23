#include "redact.h"
#include "patterns.h"
#include "placeholder.h"
#include "custom_patterns.h"
#include "tags.h"
#include <ruby/thread.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

/* Inputs at or above this byte size release the GVL around the built-in v19
 * pass so other Ruby threads can run during the scan. Below it, the
 * rb_thread_call_without_gvl bookkeeping costs more than the scan, so we keep
 * the GVL. The Ruby layer chunks inputs > CHUNK_SIZE (64 KB) before calling
 * _redact, so the practical ceiling per call is one chunk; 4 KB cleanly
 * separates per-leaf/log-line calls (keep GVL) from chunk-sized work (release). */
#define GVL_RELEASE_THRESHOLD (4 * 1024)

char *wrap_boundary(const char *core) {
    const char *prefix = "(^|[^0-9A-Za-z])(";
    const char *suffix = ")([^0-9A-Za-z]|$)";
    size_t len = strlen(prefix) + strlen(core) + strlen(suffix) + 1;
    char *buf = (char *)malloc(len);
    if (!buf) return NULL;
    snprintf(buf, len, "%s%s%s", prefix, core, suffix);
    return buf;
}

/* Copy the enable_bits Array into bits[0..n) (missing entries 0), so nothing
 * reads the Array once the custom-pattern mutex is held: NUM2INT can raise or
 * call a user's #to_int. Callers allocate `bits` with ALLOCV_N, which the GC
 * reclaims if that raise happens. */
static void copy_enable_bits(VALUE rb_enable_bits, int *bits, long n) {
    long alen = RARRAY_LEN(rb_enable_bits);
    for (long i = 0; i < n; i++) {
        VALUE v = i < alen ? rb_ary_entry(rb_enable_bits, i) : Qnil;
        bits[i] = (RTEST(v) && NUM2INT(v) != 0) ? 1 : 0;
    }
}

/* The built-in pass. Everything it touches is plain C (raw char* in, the
 * per-thread engine state); no Ruby VALUE or Ruby API call happens inside, which
 * is the contract for rb_thread_call_without_gvl. */
typedef struct {
    const char   *input;
    size_t        in_len;
    const int    *bits;
    int           resolve;   /* 0 if custom matches are still to be added */
    match_list_t *list;
    int           ok;
} builtins_pass_t;

static void *find_builtins(void *p) {
    builtins_pass_t *a = (builtins_pass_t *)p;
    a->ok = find_builtin_matches(a->input, a->in_len, a->bits, a->list);
    if (a->ok && a->resolve) a->list->n = mm_resolve(a->list->ev, a->list->n);
    return NULL;
}

typedef struct {
    const int   *bits;
    long         n_bits;
    const char  *input;
    size_t       in_len;
    match_set_t *set;
    int          ok;
} customs_pass_t;

/* Name the custom patterns that matched, while the registry can't change. */
static int label_customs(match_set_t *set, size_t first) {
    for (size_t i = first; i < set->spans.n; i++) {
        int slot = set->spans.ev[i].pattern_id - NUM_PATTERNS;
        custom_label_t *label = &set->customs[slot];
        if (label->name) continue;
        label->tag  = custom_patterns[slot].tag;
        label->name = strdup(custom_patterns[slot].name);
        if (!label->name) return 0;
    }
    return 1;
}

/* Runs under the custom-pattern mutex: plain C only. On allocation failure `ok`
 * is left 0 for the caller to raise on after unlocking. */
static VALUE find_customs_locked(VALUE p) {
    customs_pass_t *a = (customs_pass_t *)p;
    match_set_t *set = a->set;
    size_t n_builtin = set->spans.n;

    /* regexec needs a NUL-terminated string, which a Ruby String isn't always. */
    char *text = (char *)malloc(a->in_len + 1);
    custom_query_t *queries = (custom_query_t *)malloc(((size_t)custom_count + 1) * sizeof(custom_query_t));
    set->customs = (custom_label_t *)calloc((size_t)custom_count + 1, sizeof(custom_label_t));
    if (text && queries && set->customs) {
        set->n_customs = custom_count;
        memcpy(text, a->input, a->in_len);
        text[a->in_len] = '\0';

        int n = 0;
        for (int i = 0; i < custom_count && NUM_PATTERNS + i < a->n_bits; i++) {
            if (!a->bits[NUM_PATTERNS + i]) continue;
            const custom_pattern_t *c = &custom_patterns[i];
            custom_query_t q = { &c->compiled, c->boundary, c->has_core ? &c->core : NULL,
                                 c->bytes, NUM_PATTERNS + i, 0 };
            queries[n++] = q;
        }
        a->ok = find_custom_matches(text, a->in_len, queries, n, &set->spans) &&
                label_customs(set, n_builtin);
    }
    free(queries);
    free(text);
    return Qnil;
}

match_set_t find_matches(VALUE rb_text, VALUE rb_enable_bits, int may_release_gvl) {
    Check_Type(rb_text,        T_STRING);
    Check_Type(rb_enable_bits, T_ARRAY);

    VALUE bits_store;
    long n_bits = RARRAY_LEN(rb_enable_bits);
    if (n_bits < NUM_PATTERNS) n_bits = NUM_PATTERNS;
    int *bits = ALLOCV_N(int, bits_store, n_bits);
    copy_enable_bits(rb_enable_bits, bits, n_bits);

    int with_customs = 0;
    for (long i = NUM_PATTERNS; i < n_bits; i++) with_customs |= bits[i];

    const char *input = RSTRING_PTR(rb_text);
    size_t in_len = (size_t)RSTRING_LEN(rb_text);

    match_set_t set = { { NULL, 0, 0 }, NULL, 0 };
    builtins_pass_t builtins = { input, in_len, bits, !with_customs, &set.spans, 0 };
    if (may_release_gvl && in_len >= GVL_RELEASE_THRESHOLD)
        rb_thread_call_without_gvl(find_builtins, &builtins, RUBY_UBF_IO, NULL);
    else
        find_builtins(&builtins);

    int ok = builtins.ok;
    if (ok && with_customs) {
        customs_pass_t customs = { bits, n_bits, input, in_len, &set, 0 };
        custom_patterns_with_lock(find_customs_locked, (VALUE)&customs);
        ok = customs.ok;
        if (ok) set.spans.n = mm_resolve(set.spans.ev, set.spans.n);
    }
    ALLOCV_END(bits_store);
    if (!ok) {
        free_match_set((VALUE)&set);
        rb_raise(rb_eNoMemError, "match list allocation failed");
    }
    return set;
}

VALUE free_match_set(VALUE set_p) {
    match_set_t *set = (match_set_t *)set_p;
    for (int i = 0; i < set->n_customs; i++) free(set->customs[i].name);
    free(set->customs);
    free(set->spans.ev);
    return Qnil;
}

int match_tag(const match_set_t *set, const mm_match_t *span) {
    int id = span->pattern_id;
    return id < NUM_PATTERNS ? pattern_tags[id] : set->customs[id - NUM_PATTERNS].tag;
}

const char *match_name(const match_set_t *set, const mm_match_t *span) {
    int id = span->pattern_id;
    return id < NUM_PATTERNS ? pattern_names[id] : set->customs[id - NUM_PATTERNS].name;
}

VALUE build_redacted(VALUE rb_text, const match_set_t *set, size_t limit,
                     int ph_mode, const char *ph_str, size_t *used_p) {
    const char *input = RSTRING_PTR(rb_text);
    size_t in_len = (size_t)RSTRING_LEN(rb_text);
    if (limit > in_len) limit = in_len;

    placeholder_t ph;
    ph.mode = ph_mode;
    /* Size against the widest placeholder (longest tag name) so one allocation
     * covers any span's tag. */
    ph.str = (ph_mode == PLACEHOLDER_MODE_PLAIN) ? ph_str : "NATIONAL_ID";
    size_t ph_max = max_placeholder_len(&ph);

    char *output = (char *)malloc(in_len + set->spans.n * ph_max + 1);
    if (!output) rb_raise(rb_eNoMemError, "redacted text allocation failed");

    size_t out_len = 0, cur = 0;
    for (size_t i = 0; i < set->spans.n && set->spans.ev[i].start < limit; i++) {
        const mm_match_t *span = &set->spans.ev[i];
        memcpy(output + out_len, input + cur, span->start - cur);
        out_len += span->start - cur;
        if (ph_mode != PLACEHOLDER_MODE_PLAIN) ph.str = tag_name_for_bit(match_tag(set, span));
        out_len += write_placeholder(output + out_len, &ph, input + span->start, span->length);
        cur = span->start + span->length;
    }
    if (cur < limit) {
        memcpy(output + out_len, input + cur, limit - cur);
        out_len += limit - cur;
        cur = limit;
    }
    *used_p = cur;

    VALUE rb_result = rb_str_new(output, (long)out_len);
    free(output);
    /* Preserve the input's encoding. We go through Ruby's force_encoding rather
     * than the C rb_enc_* API because pulling in ruby/encoding.h drags in
     * onigmo.h, whose regex_t collides with the POSIX <regex.h> this TU uses for
     * the custom-pattern path. Placeholders are pure ASCII, valid in every
     * encoding the gem accepts. */
    rb_funcall(rb_result, rb_intern("force_encoding"), 1,
               rb_funcall(rb_text, rb_intern("encoding"), 0));
    return rb_result;
}

typedef struct {
    match_set_t set;
    VALUE       rb_text;
    size_t      limit;
    int         ph_mode;
    const char *ph_str;
    size_t     *used_p;
} redact_call_t;

static VALUE redact_matches(VALUE p) {
    redact_call_t *c = (redact_call_t *)p;
    return build_redacted(c->rb_text, &c->set, c->limit, c->ph_mode, c->ph_str, c->used_p);
}

static VALUE redact_up_to(VALUE rb_text, VALUE rb_ph_mode, VALUE rb_ph_str,
                          VALUE rb_enable_bits, size_t limit, size_t *used_p) {
    Check_Type(rb_ph_str, T_STRING);
    int ph_mode = NUM2INT(rb_ph_mode);
    const char *ph_str = StringValueCStr(rb_ph_str);

    redact_call_t call = { find_matches(rb_text, rb_enable_bits, 1),
                           rb_text, limit, ph_mode, ph_str, used_p };
    return rb_ensure(redact_matches, (VALUE)&call, free_match_set, (VALUE)&call.set);
}

VALUE rb_data_redactor_redact(VALUE self, VALUE rb_text,
                              VALUE rb_ph_mode, VALUE rb_ph_str,
                              VALUE rb_enable_bits) {
    size_t used;
    return redact_up_to(rb_text, rb_ph_mode, rb_ph_str, rb_enable_bits, SIZE_MAX, &used);
}

VALUE rb_data_redactor_redact_window(VALUE self, VALUE rb_text,
                                     VALUE rb_ph_mode, VALUE rb_ph_str,
                                     VALUE rb_enable_bits, VALUE rb_limit) {
    size_t used;
    VALUE redacted = redact_up_to(rb_text, rb_ph_mode, rb_ph_str, rb_enable_bits,
                                  NUM2SIZET(rb_limit), &used);
    return rb_assoc_new(redacted, SIZET2NUM(used));
}
