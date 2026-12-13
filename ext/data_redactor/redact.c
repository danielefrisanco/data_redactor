#include "redact.h"
#include "patterns.h"
#include "placeholder.h"
#include "custom_patterns.h"
#include "matcher.h"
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

typedef struct {
    cut_t  *cut;
    size_t  added;    /* placeholder bytes written before the cut */
    size_t  removed;  /* CORE bytes replaced before the cut */
} cut_track_t;

static void track_cut(cut_track_t *t, size_t core_so, size_t core_eo, size_t ph_len) {
    if (core_so >= t->cut->in) return;
    if (core_eo > t->cut->in) t->cut->in = core_eo;
    t->added   += ph_len;
    t->removed += core_eo - core_so;
}

/*
 * Replace every match of `pattern` in one NUL-terminated segment, appending to
 * `output` at *out_len.
 *
 * If `use_boundary` is non-zero the pattern was compiled as:
 *   (^|[^0-9A-Za-z])(CORE)([^0-9A-Za-z]|$)
 * groups: [0]=full match  [1]=left boundary  [2]=CORE  [3]=right boundary
 * We pass nmatch=4 so the engine fills all four slots, then use matches[1].rm_eo
 * and matches[3].rm_so to locate the exact CORE span. The boundary characters
 * are copied back verbatim so they are not lost.
 */
static void replace_in_segment(regex_t *pattern, const char *input, const char *segment,
                               int use_boundary, const placeholder_t *ph,
                               char *ph_buf, char *output, size_t *out_len_p,
                               cut_track_t *track) {
    size_t out_len = *out_len_p;
    const char *cursor = segment;
    regmatch_t matches[4];

    while (regexec(pattern, cursor, 4, matches, 0) == 0) {
        regoff_t full_so = matches[0].rm_so;
        regoff_t full_eo = matches[0].rm_eo;

        if (full_so < 0 || full_eo < full_so) break;

        regoff_t core_so = full_so;
        regoff_t core_eo = full_eo;

        if (use_boundary) {
            if (matches[1].rm_so >= 0 && matches[1].rm_eo > matches[1].rm_so)
                core_so = matches[1].rm_eo;
            if (matches[3].rm_so >= 0 && matches[3].rm_eo > matches[3].rm_so)
                core_eo = matches[3].rm_so;
        }

        size_t prefix_len = (size_t)core_so;
        size_t suffix_len = (size_t)(full_eo - core_eo);
        size_t match_len  = (size_t)(full_eo - full_so);
        size_t core_len   = (size_t)(core_eo - core_so);

        size_t ph_len = write_placeholder(ph_buf, ph, cursor + core_so, core_len);
        size_t abs_so = (size_t)(cursor - input) + (size_t)core_so;
        track_cut(track, abs_so, abs_so + core_len, ph_len);

        memcpy(output + out_len, cursor, prefix_len);
        out_len += prefix_len;

        memcpy(output + out_len, ph_buf, ph_len);
        out_len += ph_len;

        if (suffix_len > 0) {
            memcpy(output + out_len, cursor + core_eo, suffix_len);
            out_len += suffix_len;
        }

        cursor += full_eo;

        if (match_len == 0) {
            if (*cursor) output[out_len++] = *cursor++;
            else break;
        }
    }

    size_t tail_len = strlen(cursor);
    memcpy(output + out_len, cursor, tail_len);
    out_len += tail_len;
    *out_len_p = out_len;
}

/*
 * Replace all occurrences of a compiled pattern in `input` (in_len bytes) with
 * the placeholder.
 *
 * regexec stops at the first NUL, and musl has no REG_STARTEND, so the input
 * is matched one NUL-delimited segment at a time and each NUL is copied through
 * verbatim. A NUL is a non-alphanumeric separator either way, so a match can
 * never usefully span one.
 */
char *replace_all_matches(regex_t *pattern, const char *input, size_t in_len,
                          int use_boundary, const placeholder_t *ph,
                          cut_t *cut, size_t *out_len_p) {
    size_t ph_max   = max_placeholder_len(ph);

    /* Worst case per input byte: it is either copied verbatim (1 byte out) or
     * it is one byte of a match replaced by the longest placeholder (ph_max
     * bytes out). A single byte is never both, but bounding each byte by
     * (1 + ph_max) is safe and sized once — no per-match strlen, no realloc. */
    size_t out_cap  = in_len * (ph_max + 1) + 1;
    char *output = (char *)malloc(out_cap);
    if (!output) return NULL;

    char *ph_buf = (char *)malloc(ph_max + 1);
    if (!ph_buf) { free(output); return NULL; }

    size_t out_len = 0;
    cut_track_t track = { cut, 0, 0 };
    const char *segment = input;
    const char *end = input + in_len;
    for (;;) {
        replace_in_segment(pattern, input, segment, use_boundary, ph, ph_buf, output,
                           &out_len, &track);
        segment += strlen(segment);
        if (segment >= end) break;
        output[out_len++] = '\0';
        segment++;
    }
    free(ph_buf);

    cut->out = cut->in + track.added - track.removed;
    output[out_len] = '\0';
    *out_len_p = out_len;
    return output;
}

char *restore_window_tail(char *result, size_t keep, const char *input,
                          size_t in_len, size_t used, size_t *work_len_p) {
    size_t tail = in_len - used;
    char *grown = (char *)realloc(result, keep + tail + 1);
    if (!grown) { free(result); return NULL; }
    memcpy(grown + keep, input + used, tail);
    grown[keep + tail] = '\0';
    *work_len_p = keep + tail;
    return grown;
}

long enable_bits_count(VALUE rb_enable_bits) {
    long alen = RARRAY_LEN(rb_enable_bits);
    return alen > NUM_PATTERNS ? alen : NUM_PATTERNS;
}

/* Copy the enable_bits Array into bits[0..n) (missing entries 0), so nothing
 * reads the Array once the custom-pattern mutex is held: NUM2INT can raise or
 * call a user's #to_int. Callers allocate `bits` with ALLOCV_N, which the GC
 * reclaims if that raise happens. */
void copy_enable_bits(VALUE rb_enable_bits, int *bits, long n) {
    long alen = RARRAY_LEN(rb_enable_bits);
    for (long i = 0; i < n; i++) {
        VALUE v = i < alen ? rb_ary_entry(rb_enable_bits, i) : Qnil;
        bits[i] = (RTEST(v) && NUM2INT(v) != 0) ? 1 : 0;
    }
}

/* Redact the built-in patterns from `input` (len bytes) with the v19 engine,
 * resolved to today's sequential semantics. Returns a newly malloc'd
 * NUL-terminated C string (caller frees) and writes its length to *out_len_p.
 * `bits` gates the built-ins (length NUM_PATTERNS).
 *
 * Only matches starting before `limit` are replaced. The bytes after the last
 * of them (from *used_p, never before `limit`) are copied verbatim, so the
 * custom-pattern pass still has the window's right context; cut->in is set to
 * where they begin in the output. */
static char *redact_builtins(const char *input, size_t in_len, size_t limit,
                             const int *bits, int ph_mode, const char *ph_str_plain,
                             size_t *out_len_p, cut_t *cut, size_t *used_p) {
    /* Scan + resolve. Grow and rescan if the buffer fills exactly (possible
     * truncation), so no built-in match is ever silently dropped. */
    size_t cap = in_len / 4 + 16;
    mm_match_t *ev = NULL;
    size_t n;
    for (;;) {
        mm_match_t *grown = (mm_match_t *)realloc(ev, cap * sizeof(mm_match_t));
        if (!grown) { free(ev); return NULL; }
        ev = grown;
        n = mm_scan(input, in_len, bits, (size_t)NUM_PATTERNS, ev, cap);
        if (n < cap) break;
        cap *= 2;
    }
    n = mm_resolve(ev, n);

    placeholder_t ph;
    ph.mode = ph_mode;
    /* Size against the widest placeholder (longest tag name) so one allocation
     * covers any per-event tag. Each input byte maps to at most (ph_max+1) out
     * bytes (verbatim, or one byte of a CORE span replaced by ph_max). */
    ph.str = (ph_mode == PLACEHOLDER_MODE_PLAIN) ? ph_str_plain : "NATIONAL_ID";
    size_t ph_max = max_placeholder_len(&ph);

    size_t out_cap = in_len * (ph_max + 1) + 1;
    char *output = (char *)malloc(out_cap);
    char *ph_buf = (char *)malloc(ph_max + 1);
    if (!output || !ph_buf) { free(output); free(ph_buf); free(ev); return NULL; }

    size_t out_len = 0, cur = 0;
    for (size_t i = 0; i < n && ev[i].start < limit; i++) {
        size_t s = ev[i].start, l = ev[i].length;
        if (s > cur) { memcpy(output + out_len, input + cur, s - cur); out_len += s - cur; }
        ph.str = (ph_mode == PLACEHOLDER_MODE_PLAIN)
                     ? ph_str_plain
                     : tag_name_for_bit(pattern_tags[ev[i].pattern_id]);
        size_t pl = write_placeholder(ph_buf, &ph, input + s, l);
        memcpy(output + out_len, ph_buf, pl); out_len += pl;
        cur = s + l;
    }
    size_t used = cur > limit ? cur : limit;
    if (used > cur) { memcpy(output + out_len, input + cur, used - cur); out_len += used - cur; }
    cut->in = out_len;
    *used_p = used;
    if (used < in_len) { memcpy(output + out_len, input + used, in_len - used); out_len += in_len - used; }
    output[out_len] = '\0';

    free(ph_buf);
    free(ev);
    *out_len_p = out_len;
    return output;
}

/* Trampoline for running redact_builtins() with the GVL released. Everything it
 * touches is plain C (raw char* in/out, the per-thread engine state); no Ruby
 * VALUE or Ruby API call happens inside, which is the contract for
 * rb_thread_call_without_gvl. */
typedef struct {
    const char  *input;
    size_t       in_len;
    size_t       limit;
    const int   *bits;
    int          ph_mode;
    const char  *ph_str_plain;
    size_t       out_len;
    cut_t       *cut;
    size_t      *used;
    char        *result;
} builtins_args_t;

static void *redact_builtins_nogvl(void *p) {
    builtins_args_t *a = (builtins_args_t *)p;
    a->result = redact_builtins(a->input, a->in_len, a->limit, a->bits,
                                a->ph_mode, a->ph_str_plain, &a->out_len, a->cut, a->used);
    return NULL;
}

/* Run the built-in v19 pass, releasing the GVL for inputs large enough that the
 * scan dominates the release bookkeeping. Small inputs run inline under the GVL. */
static char *redact_builtins_maybe_nogvl(const char *input, size_t in_len, size_t limit,
                                         const int *bits, int ph_mode,
                                         const char *ph_str_plain, size_t *out_len_p,
                                         cut_t *cut, size_t *used_p) {
    if (in_len < GVL_RELEASE_THRESHOLD)
        return redact_builtins(input, in_len, limit, bits, ph_mode, ph_str_plain,
                               out_len_p, cut, used_p);

    builtins_args_t a = { input, in_len, limit, bits, ph_mode, ph_str_plain, 0, cut, used_p, NULL };
    rb_thread_call_without_gvl(redact_builtins_nogvl, &a, RUBY_UBF_IO, NULL);
    *out_len_p = a.out_len;
    return a.result;
}

typedef struct {
    const int   *bits;
    long         n_bits;
    int          ph_mode;
    const char  *ph_str_plain;
    const char  *input;
    size_t       in_len;
    char        *working;
    size_t       work_len;
    cut_t        cut;
    size_t       used;
} customs_pass_t;

/* Runs under the custom-pattern mutex: plain C only. On allocation failure
 * `working` is left NULL for the caller to raise on after unlocking. */
static VALUE redact_customs_locked(VALUE p) {
    customs_pass_t *a = (customs_pass_t *)p;
    placeholder_t ph;
    ph.mode = a->ph_mode;
    for (int i = 0; i < custom_count; i++) {
        long bit = NUM_PATTERNS + i;
        if (bit >= a->n_bits || !a->bits[bit]) continue;
        ph.str = (a->ph_mode == PLACEHOLDER_MODE_PLAIN)
                     ? a->ph_str_plain
                     : tag_name_for_bit(custom_patterns[i].tag);
        size_t cut_before = a->cut.in;
        char *result = replace_all_matches(&custom_patterns[i].compiled, a->working, a->work_len,
                                           custom_patterns[i].boundary, &ph, &a->cut, &a->work_len);
        free(a->working);
        a->working = NULL;
        if (!result) break;
        /* Everything after the cut is still the original bytes, so a match
         * straddling it moved the cut over that many input bytes. */
        a->used += a->cut.in - cut_before;
        a->cut.in = a->cut.out;
        a->working = restore_window_tail(result, a->cut.out, a->input, a->in_len,
                                         a->used, &a->work_len);
        if (!a->working) break;
    }
    return Qnil;
}

/* Redact `rb_text`, applying only matches that start before `limit` (in_len
 * for the whole text). Returns the redacted text up to the commit point and
 * writes the input bytes it covers to *used_p. */
static VALUE redact_up_to(VALUE rb_text, VALUE rb_ph_mode, VALUE rb_ph_str,
                          VALUE rb_enable_bits, size_t limit, size_t *used_p) {
    Check_Type(rb_text,         T_STRING);
    Check_Type(rb_ph_str,       T_STRING);
    Check_Type(rb_enable_bits,  T_ARRAY);

    int ph_mode = NUM2INT(rb_ph_mode);
    const char *ph_str_plain = StringValueCStr(rb_ph_str);

    VALUE bits_store;
    long n_bits = enable_bits_count(rb_enable_bits);
    int *bits = ALLOCV_N(int, bits_store, n_bits);
    copy_enable_bits(rb_enable_bits, bits, n_bits);

    const char *input = RSTRING_PTR(rb_text);
    size_t in_len = (size_t)RSTRING_LEN(rb_text);
    if (limit > in_len) limit = in_len;

    /* Stage 1: built-ins through the fast v19 engine (single pass, resolved to
     * earlier-index-wins). */
    size_t work_len = 0, used = 0;
    cut_t cut = { 0, 0 };
    char *working = redact_builtins_maybe_nogvl(input, in_len, limit, bits, ph_mode,
                                                ph_str_plain, &work_len, &cut, &used);
    if (!working) {
        ALLOCV_END(bits_store);
        rb_raise(rb_eNoMemError, "built-in redaction allocation failed");
    }

    /* Stage 2: custom patterns through the glibc regexec path, on the buffer the
     * built-ins already rewrote — preserving the sequential built-ins→customs
     * order and full UTF-8 matching for user regex (see Gap 2 hybrid split). The
     * "[REDACTED…]" placeholders introduce none of any custom pattern's literals
     * incidentally beyond what today already did. */
    customs_pass_t pass = { bits, n_bits, ph_mode, ph_str_plain, input, in_len,
                            working, work_len, cut, used };
    custom_patterns_with_lock(redact_customs_locked, (VALUE)&pass);
    ALLOCV_END(bits_store);
    working  = pass.working;
    if (!working) rb_raise(rb_eNoMemError, "replace_all_matches allocation failed (custom)");
    *used_p = pass.used;

    VALUE rb_result = rb_str_new(working, (long)pass.cut.in);
    free(working);
    /* Preserve the input's encoding. We go through Ruby's force_encoding rather
     * than the C rb_enc_* API because pulling in ruby/encoding.h drags in
     * onigmo.h, whose regex_t collides with the POSIX <regex.h> this TU uses for
     * the custom-pattern path. Placeholders are pure ASCII, valid in every
     * encoding the gem accepts. */
    rb_funcall(rb_result, rb_intern("force_encoding"), 1,
               rb_funcall(rb_text, rb_intern("encoding"), 0));
    return rb_result;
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
