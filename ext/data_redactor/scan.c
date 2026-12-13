#include "scan.h"
#include "patterns.h"
#include "placeholder.h"
#include "custom_patterns.h"
#include "redact.h"
#include "matcher.h"
#include "tags.h"
#include <regex.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

static const placeholder_t ph_plain = { PLACEHOLDER_MODE_PLAIN, "[REDACTED]" };

/*
 * Map a working-buffer position (after built-in redaction) back to the
 * original-input position.
 *
 * After the built-in pass, the working buffer contains the original input
 * with each matched CORE span replaced by "[REDACTED]" (10 bytes). The
 * ev[] array (sorted by start, non-overlapping) records every replacement
 * in original-frame coordinates. Walking ev[] we can find which verbatim
 * segment or replacement a working position falls in and recover the
 * original position.
 *
 * For a match that lands inside a "[REDACTED]" span we return the start of
 * the corresponding original CORE (can only happen if a custom pattern
 * matches the literal "[REDACTED]" itself, which is a degenerate case).
 */
static long working_to_orig(long wpos, const mm_match_t *ev, size_t n,
                             size_t ph_len) {
    long cum_orig = 0;
    long cum_work = 0;
    for (size_t i = 0; i < n; i++) {
        long seg = (long)ev[i].start - cum_orig;
        if (wpos < cum_work + seg)
            return cum_orig + (wpos - cum_work);
        cum_orig += seg + (long)ev[i].length;
        cum_work += seg + (long)ph_len;
    }
    return cum_orig + (wpos - cum_work);
}

/* One custom-pattern match, recorded under the mutex. Strings live in the
 * pass's byte arena, because the working buffer they came from is rewritten
 * and the pattern's name may be freed once the lock is released. */
typedef struct {
    int    tag;
    size_t name_off;   /* NUL-terminated */
    size_t value_off;
    size_t value_len;
    long   start;
} custom_hit_t;

typedef struct {
    const int        *bits;
    long              n_bits;
    const mm_match_t *ev;
    size_t            n_ev;
    size_t            ph_len;
    const char       *input;
    size_t            in_len;
    char             *working;
    size_t            work_len;
    cut_t             cut;
    size_t            used;
    custom_hit_t     *hits;
    size_t            n_hits, hits_cap;
    char             *arena;
    size_t            arena_len, arena_cap;
    int               oom;
} scan_customs_t;

static int arena_append(scan_customs_t *s, const char *bytes, size_t len, size_t *off) {
    if (s->arena_len + len > s->arena_cap) {
        size_t cap = s->arena_cap ? s->arena_cap : 256;
        while (cap < s->arena_len + len) cap *= 2;
        char *grown = (char *)realloc(s->arena, cap);
        if (!grown) return 0;
        s->arena = grown;
        s->arena_cap = cap;
    }
    memcpy(s->arena + s->arena_len, bytes, len);
    *off = s->arena_len;
    s->arena_len += len;
    return 1;
}

static custom_hit_t *push_hit(scan_customs_t *s) {
    if (s->n_hits == s->hits_cap) {
        size_t cap = s->hits_cap ? s->hits_cap * 2 : 16;
        custom_hit_t *grown = (custom_hit_t *)realloc(s->hits, cap * sizeof(custom_hit_t));
        if (!grown) return NULL;
        s->hits = grown;
        s->hits_cap = cap;
    }
    return &s->hits[s->n_hits++];
}

/* Record every match of custom pattern i that starts before the cut in the
 * working buffer, one NUL-delimited segment at a time as in
 * replace_all_matches. Returns 0 on allocation failure. */
static int collect_custom_hits(scan_customs_t *s, int i) {
    const custom_pattern_t *cp = &custom_patterns[i];
    const char *seg = s->working;
    const char *work_end = s->working + s->work_len;
    size_t name_off = 0;
    int have_name = 0;
    for (;;) {
        const char *cur_ptr = seg;
        regmatch_t  m[4];
        while (regexec(&cp->compiled, cur_ptr, 4, m, 0) == 0) {
            regoff_t fso = m[0].rm_so, feo = m[0].rm_eo;
            if (fso < 0 || feo < fso) break;

            regoff_t cso = fso, ceo = feo;
            if (cp->boundary) {
                if (m[1].rm_so >= 0 && m[1].rm_eo > m[1].rm_so) cso = m[1].rm_eo;
                if (m[3].rm_so >= 0 && m[3].rm_eo > m[3].rm_so) ceo = m[3].rm_so;
            }

            size_t wpos = (size_t)(cur_ptr - s->working) + (size_t)cso;
            if (wpos >= s->cut.in) return 1;

            if (!have_name) {
                if (!arena_append(s, cp->name, strlen(cp->name) + 1, &name_off)) return 0;
                have_name = 1;
            }
            custom_hit_t *hit = push_hit(s);
            if (!hit) return 0;
            hit->tag       = cp->tag;
            hit->name_off  = name_off;
            hit->value_len = (size_t)(ceo - cso);
            hit->start     = working_to_orig((long)wpos, s->ev, s->n_ev, s->ph_len);
            if (!arena_append(s, cur_ptr + cso, hit->value_len, &hit->value_off)) return 0;

            if (feo == fso) { if (*cur_ptr) cur_ptr++; else break; }
            else cur_ptr += feo;
        }
        seg += strlen(seg);
        if (seg >= work_end) break;
        seg++;
    }
    return 1;
}

/* Runs under the custom-pattern mutex: plain C only. On allocation failure sets
 * `oom` for the caller to raise on after unlocking. */
static VALUE scan_customs_locked(VALUE p) {
    scan_customs_t *s = (scan_customs_t *)p;
    for (int i = 0; i < custom_count; i++) {
        long bit = NUM_PATTERNS + i;
        if (bit >= s->n_bits || !s->bits[bit]) continue;
        if (!collect_custom_hits(s, i)) { s->oom = 1; break; }

        size_t cut_before = s->cut.in;
        char *next = replace_all_matches(&custom_patterns[i].compiled, s->working, s->work_len,
                                         custom_patterns[i].boundary, &ph_plain, &s->cut,
                                         &s->work_len);
        free(s->working);
        s->working = NULL;
        if (!next) { s->oom = 1; break; }
        /* As in redact: past the cut the buffer is still the original bytes. */
        s->used += s->cut.in - cut_before;
        s->cut.in = s->cut.out;
        s->working = restore_window_tail(next, s->cut.out, s->input, s->in_len,
                                         s->used, &s->work_len);
        if (!s->working) { s->oom = 1; break; }
    }
    return Qnil;
}

/* Scan `rb_text`, reporting and applying only matches that start before
 * `limit` (in_len for the whole text). Writes the input bytes the result covers
 * to *used_p. */
static VALUE scan_up_to(VALUE rb_text, VALUE rb_enable_bits, size_t limit, size_t *used_p) {
    Check_Type(rb_text,        T_STRING);
    Check_Type(rb_enable_bits, T_ARRAY);

    VALUE bits_store;
    long n_bits = enable_bits_count(rb_enable_bits);
    int *bits = ALLOCV_N(int, bits_store, n_bits);
    copy_enable_bits(rb_enable_bits, bits, n_bits);

    const char *input  = RSTRING_PTR(rb_text);
    size_t      in_len = (size_t)RSTRING_LEN(rb_text);
    if (limit > in_len) limit = in_len;

    /* ------------------------------------------------------------------ */
    /* Stage 1: built-ins through v19 (original-frame coords, no rewrite  */
    /* coordinate mapping needed).                                         */
    /* ------------------------------------------------------------------ */

    /* Scan + resolve, growing buffer if needed. */
    size_t cap = in_len / 4 + 16;
    mm_match_t *ev = NULL;
    size_t n_ev;
    for (;;) {
        mm_match_t *grown = (mm_match_t *)realloc(ev, cap * sizeof(mm_match_t));
        if (!grown) { free(ev); ALLOCV_END(bits_store); rb_raise(rb_eNoMemError, "mm_scan alloc"); }
        ev = grown;
        n_ev = mm_scan(input, in_len, bits, (size_t)NUM_PATTERNS, ev, cap);
        if (n_ev < cap) break;
        cap *= 2;
    }
    n_ev = mm_resolve(ev, n_ev);
    while (n_ev > 0 && ev[n_ev - 1].start >= limit) n_ev--;

    /* Collect built-in match hashes. */
    VALUE matches_arr = rb_ary_new();
    for (size_t i = 0; i < n_ev; i++) {
        int   pid = ev[i].pattern_id;
        VALUE h   = rb_hash_new();
        rb_hash_aset(h, ID2SYM(rb_intern("tag")),
                     ID2SYM(rb_intern(tag_name_for_bit(pattern_tags[pid]))));
        rb_hash_aset(h, ID2SYM(rb_intern("name")),
                     rb_str_new_cstr(pattern_names[pid]));
        rb_hash_aset(h, ID2SYM(rb_intern("value")),
                     rb_str_new(input + ev[i].start, ev[i].length));
        rb_hash_aset(h, ID2SYM(rb_intern("start")),
                     LONG2NUM((long)ev[i].start));
        rb_hash_aset(h, ID2SYM(rb_intern("length")),
                     LONG2NUM((long)ev[i].length));
        rb_ary_push(matches_arr, h);
    }

    /* Build the redacted working buffer (same logic as redact_builtins). */
    size_t ph_len  = strlen(ph_plain.str); /* "[REDACTED]" = 10 */
    size_t out_cap = in_len + n_ev * ph_len + 1;
    char *working  = (char *)malloc(out_cap);
    if (!working) { free(ev); ALLOCV_END(bits_store); rb_raise(rb_eNoMemError, "scan working buffer alloc"); }

    size_t out_len = 0, cur = 0;
    for (size_t i = 0; i < n_ev; i++) {
        size_t s = ev[i].start, l = ev[i].length;
        if (s > cur) { memcpy(working + out_len, input + cur, s - cur); out_len += s - cur; }
        memcpy(working + out_len, ph_plain.str, ph_len);
        out_len += ph_len;
        cur = s + l;
    }
    size_t used = cur > limit ? cur : limit;
    if (used > cur) { memcpy(working + out_len, input + cur, used - cur); out_len += used - cur; }
    cut_t cut = { out_len, 0 };
    if (used < in_len) { memcpy(working + out_len, input + used, in_len - used); out_len += in_len - used; }
    working[out_len] = '\0';
    size_t work_len = out_len;

    /* ------------------------------------------------------------------ */
    /* Stage 2: custom patterns via glibc on the rewritten buffer.         */
    /* Original coords recovered via working_to_orig() using ev[].         */
    /* ------------------------------------------------------------------ */
    scan_customs_t pass = { bits, n_bits, ev, n_ev, ph_len, input, in_len, working, work_len,
                            cut, used, NULL, 0, 0, NULL, 0, 0, 0 };
    custom_patterns_with_lock(scan_customs_locked, (VALUE)&pass);
    ALLOCV_END(bits_store);
    free(ev);
    working  = pass.working;
    *used_p  = pass.used;
    if (pass.oom) {
        free(working);
        free(pass.hits);
        free(pass.arena);
        rb_raise(rb_eNoMemError, "custom-pattern pass allocation failed in scan");
    }

    for (size_t i = 0; i < pass.n_hits; i++) {
        const custom_hit_t *hit = &pass.hits[i];
        VALUE h = rb_hash_new();
        rb_hash_aset(h, ID2SYM(rb_intern("tag")),
                     ID2SYM(rb_intern(tag_name_for_bit(hit->tag))));
        rb_hash_aset(h, ID2SYM(rb_intern("name")),
                     rb_str_new_cstr(pass.arena + hit->name_off));
        rb_hash_aset(h, ID2SYM(rb_intern("value")),
                     rb_str_new(pass.arena + hit->value_off, (long)hit->value_len));
        rb_hash_aset(h, ID2SYM(rb_intern("start")),  LONG2NUM(hit->start));
        rb_hash_aset(h, ID2SYM(rb_intern("length")), LONG2NUM((long)hit->value_len));
        rb_ary_push(matches_arr, h);
    }
    free(pass.hits);
    free(pass.arena);

    VALUE result      = rb_hash_new();
    VALUE rb_redacted = rb_str_new(working, (long)pass.cut.in);
    free(working);
    rb_funcall(rb_redacted, rb_intern("force_encoding"), 1,
               rb_funcall(rb_text, rb_intern("encoding"), 0));
    rb_hash_aset(result, ID2SYM(rb_intern("redacted")), rb_redacted);
    rb_hash_aset(result, ID2SYM(rb_intern("matches")),  matches_arr);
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
