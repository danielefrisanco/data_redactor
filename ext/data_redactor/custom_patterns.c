#include "custom_patterns.h"
#include "pattern_source.h"
#include "redact.h" /* wrap_boundary */
#include <string.h>
#include <stdlib.h>
#include <pthread.h>

/* Custom patterns deliberately do NOT use the v19 engine: they keep the glibc
 * regexec path (find_custom_matches), because user regex can contain multibyte
 * UTF-8 inside character classes (e.g. name_pattern's [oOòóô…]) that the
 * byte-level v19 engine cannot match the way glibc's locale-aware matcher does.
 * See TODO.md §1d Gap 2 for the hybrid-split rationale. */
custom_pattern_t *custom_patterns = NULL;
int custom_count = 0;
int custom_cap   = 0;

static pthread_mutex_t custom_mutex = PTHREAD_MUTEX_INITIALIZER;

void custom_patterns_lock(void)   { pthread_mutex_lock(&custom_mutex); }
void custom_patterns_unlock(void) { pthread_mutex_unlock(&custom_mutex); }

static VALUE unlock_after_body(VALUE unused) {
    custom_patterns_unlock();
    return Qnil;
}

VALUE custom_patterns_with_lock(VALUE (*body)(VALUE), VALUE arg) {
    custom_patterns_lock();
    return rb_ensure(body, arg, unlock_after_body, Qnil);
}

static int find_custom_by_name(const char *name) {
    for (int i = 0; i < custom_count; i++) {
        if (strcmp(custom_patterns[i].name, name) == 0) return i;
    }
    return -1;
}

static void free_custom_at(int idx) {
    free(custom_patterns[idx].name);
    free(custom_patterns[idx].source);
    regfree(&custom_patterns[idx].compiled);
    if (custom_patterns[idx].has_core) regfree(&custom_patterns[idx].core);
}

VALUE rb_add_pattern(VALUE self, VALUE rb_name, VALUE rb_source,
                     VALUE rb_tag_bit, VALUE rb_boundary) {
    Check_Type(rb_name,   T_STRING);
    Check_Type(rb_source, T_STRING);

    const char *name    = StringValueCStr(rb_name);
    const char *source  = StringValueCStr(rb_source);
    int tag_bit         = NUM2INT(rb_tag_bit);
    int boundary        = NUM2INT(rb_boundary);

    char *pat_to_compile;
    char *wrapped = NULL;
    if (boundary) {
        wrapped = wrap_boundary(source);
        if (!wrapped) rb_raise(rb_eNoMemError, "wrap_boundary allocation failed");
        pat_to_compile = wrapped;
    } else {
        pat_to_compile = (char *)source;
    }

    regex_t compiled, core;
    int ret = regcomp(&compiled, pat_to_compile, REG_EXTENDED);
    free(wrapped);

    if (ret != 0) {
        char errbuf[256];
        regerror(ret, &compiled, errbuf, sizeof(errbuf));
        regfree(&compiled);
        VALUE eClass = rb_const_get(rb_define_module("DataRedactor"),
                                    rb_intern("InvalidPatternError"));
        rb_raise(eClass, "%s", errbuf);
    }

    char *core_source = dup_core(source, boundary);
    int has_core = core_source && regcomp(&core, core_source, REG_EXTENDED) == 0;
    free(core_source);
    unsigned char bytes[256];
    classify_bytes(source, boundary, bytes);

    /* regcomp succeeded above (no array access yet); now mutate the shared array
     * under the lock. Keep the critical section rb_raise-free: on failure, record
     * it, unlock, then raise outside the lock so the mutex can't leak via longjmp. */
    custom_patterns_lock();

    const char *err = NULL;
    int stored = 0; /* 1 once the regexes are owned by a slot (don't regfree them) */
    int idx = find_custom_by_name(name);
    if (idx >= 0) {
        free_custom_at(idx);
    } else {
        if (custom_count >= custom_cap) {
            int new_cap = custom_cap == 0 ? 8 : custom_cap * 2;
            custom_pattern_t *tmp = (custom_pattern_t *)realloc(
                custom_patterns, sizeof(custom_pattern_t) * new_cap);
            if (!tmp) {
                err = "custom_patterns realloc failed";
                goto unlock;
            }
            custom_patterns = tmp;
            custom_cap = new_cap;
        }
        idx = custom_count++;
    }

    custom_patterns[idx].name     = strdup(name);
    custom_patterns[idx].source   = strdup(source);
    custom_patterns[idx].compiled = compiled;
    custom_patterns[idx].tag      = tag_bit;
    custom_patterns[idx].boundary = boundary;
    custom_patterns[idx].has_core = has_core;
    if (has_core) custom_patterns[idx].core = core;
    memcpy(custom_patterns[idx].bytes, bytes, sizeof(bytes));
    stored = 1;

    if (!custom_patterns[idx].name || !custom_patterns[idx].source) {
        err = "strdup failed";
    }

unlock:
    custom_patterns_unlock();
    if (err) {
        if (!stored) {
            regfree(&compiled);
            if (has_core) regfree(&core);
        }
        rb_raise(rb_eNoMemError, "%s", err);
    }

    return Qnil;
}

VALUE rb_remove_pattern(VALUE self, VALUE rb_name) {
    Check_Type(rb_name, T_STRING);
    const char *name = StringValueCStr(rb_name);

    custom_patterns_lock();
    int idx = find_custom_by_name(name);
    if (idx < 0) {
        custom_patterns_unlock();
        return Qfalse;
    }

    free_custom_at(idx);

    for (int i = idx; i < custom_count - 1; i++) {
        custom_patterns[i] = custom_patterns[i + 1];
    }
    custom_count--;
    custom_patterns_unlock();

    return Qtrue;
}

VALUE rb_clear_custom_patterns(VALUE self) {
    custom_patterns_lock();
    for (int i = 0; i < custom_count; i++) {
        free_custom_at(i);
    }
    custom_count = 0;
    custom_patterns_unlock();
    return Qnil;
}

typedef struct {
    char *name;
    char *source;
    int   tag;
    int   boundary;
} pattern_copy_t;

typedef struct {
    pattern_copy_t *copies;
    int             count;
    int             oom;
} patterns_snapshot_t;

/* Runs under the mutex: plain C only. The copies outlive the lock, so a
 * remove_pattern on another thread can't free a name we still have to read. */
static VALUE snapshot_custom_patterns(VALUE p) {
    patterns_snapshot_t *s = (patterns_snapshot_t *)p;
    if (custom_count == 0) return Qnil;
    s->copies = (pattern_copy_t *)calloc((size_t)custom_count, sizeof(pattern_copy_t));
    if (!s->copies) { s->oom = 1; return Qnil; }
    for (int i = 0; i < custom_count; i++) {
        pattern_copy_t *c = &s->copies[s->count++];
        c->name     = strdup(custom_patterns[i].name);
        c->source   = strdup(custom_patterns[i].source);
        c->tag      = custom_patterns[i].tag;
        c->boundary = custom_patterns[i].boundary;
        if (!c->name || !c->source) { s->oom = 1; break; }
    }
    return Qnil;
}

static void free_snapshot(patterns_snapshot_t *s) {
    for (int i = 0; i < s->count; i++) {
        free(s->copies[i].name);
        free(s->copies[i].source);
    }
    free(s->copies);
}

VALUE rb_custom_patterns(VALUE self) {
    patterns_snapshot_t s = { NULL, 0, 0 };
    custom_patterns_with_lock(snapshot_custom_patterns, (VALUE)&s);
    if (s.oom) {
        free_snapshot(&s);
        rb_raise(rb_eNoMemError, "custom_patterns snapshot allocation failed");
    }

    VALUE arr = rb_ary_new_capa(s.count);
    for (int i = 0; i < s.count; i++) {
        VALUE h = rb_hash_new();
        rb_hash_aset(h, ID2SYM(rb_intern("name")),     rb_str_new_cstr(s.copies[i].name));
        rb_hash_aset(h, ID2SYM(rb_intern("source")),   rb_str_new_cstr(s.copies[i].source));
        rb_hash_aset(h, ID2SYM(rb_intern("tag_bit")),  INT2NUM(s.copies[i].tag));
        rb_hash_aset(h, ID2SYM(rb_intern("boundary")), s.copies[i].boundary ? Qtrue : Qfalse);
        rb_ary_push(arr, h);
    }
    free_snapshot(&s);
    return arr;
}
