/* ci_scan_diff.c — correctness gate for next_match_remembering (CI and local runs).
 *
 * When an attempt reads a long way, scan_one hands it to next_match_remembering,
 * which skips work an earlier attempt already did, until the run is over. Together
 * with next_match it must find exactly what next_match alone finds. This checks that:
 * every input is scanned by the engine and by a reference, and the raw events are
 * compared.
 * The reference is the same source with the switch turned off, or another version
 * of matcher.c (see run_scan_diff.sh).
 *
 * Random text is a weak test, because a wrong skip only shows when a match starts
 * inside text a failed attempt already read. So most inputs are built that way: a
 * long run of a pattern's own opening, then a match cut short, then a whole one.
 * Matches are generated from the regexes themselves, so a new built-in is covered
 * without adding a sample here. Fixed seed: a failure is reproducible.
 *
 * Build and run: benchmark/run_scan_diff.sh, which also breaks the engine on
 * purpose in several ways and checks that this notices.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

#include MATCHER_SRC

/* The reference engine: matcher.c compiled again with its names prefixed. */
void   ref_mm_init(void);
int    ref_mm_add(const char *regex, int boundary);
size_t ref_mm_scan(const char *input, size_t len, const int *enable_bits, size_t n_bits,
                   mm_match_t *out, size_t max);

#define MAX_EVENTS (1 << 20)
#define INPUT_CAP  8192

/* Shapes no built-in has. The last two make the scan switch at the very byte where
 * the next match starts: one matches a byte but may read far past it, the other
 * fails after a long read one byte before a match. */
static const struct { const char *regex; int boundary; } EXTRA[] = {
    { "[a-z]+_[0-9]+$",      0 },
    { "foo(bar)*baz",        0 },
    { "[A-Za-z0-9]+@corp",   0 },
    { "[0-9]{3}",            1 },
    { "(^|x)[a-z]{3,}(y|$)", 0 },
    { "a([ax]*b)?",          0 },
    { "xa{40}b|a{40}c",      0 },
};
#define N_EXTRA   (int)(sizeof(EXTRA) / sizeof(EXTRA[0]))
#define N_REGEXES (NUM_PATTERNS + N_EXTRA)

static mm_match_t *got, *want;

static uint64_t rng = 0x9E3779B97F4A7C15ULL;
static size_t rnd(size_t n) {
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    return (size_t)(rng >> 11) % n;
}

typedef struct { char b[INPUT_CAP]; size_t n; } text_t;

static void put(text_t *t, const char *s, size_t n) {
    if (n > sizeof(t->b) - t->n) n = sizeof(t->b) - t->n;
    memcpy(t->b + t->n, s, n);
    t->n += n;
}

/* Append a random string the regex matches (its anchors aside). */
static void put_match(text_t *t, const ast_node_t *n) {
    if (!n) return;
    switch (n->type) {
    case AST_LITERAL: put(t, (const char *)&n->ch, 1); break;
    case AST_DOT:     put(t, "~", 1); break;
    case AST_CCLASS: {
        /* Printable if the class allows it: more patterns can then overlap. */
        unsigned from = ' ' + (unsigned)rnd(95), c = from;
        while (!cc_test(&n->cc, c) && (c = (c + 1) % 256) != from) {}
        char ch = (char)c;
        put(t, &ch, 1);
        break;
    }
    case AST_CONCAT: put_match(t, n->left); put_match(t, n->right); break;
    case AST_ALT:    put_match(t, rnd(2) ? n->left : n->right); break;
    case AST_REPEAT: {
        size_t more = rnd(8) ? rnd(12) : rnd(300);
        if (n->hi != -1 && more > (size_t)(n->hi - n->lo)) more = (size_t)(n->hi - n->lo);
        for (size_t i = (size_t)n->lo + more; i > 0; i--) put_match(t, n->left);
        break;
    }
    case AST_ANCHOR_BOL: case AST_ANCHOR_EOL: break;
    }
}

static ast_node_t *regexes[N_REGEXES];

static void put_sample(text_t *t, int cut) {
    static text_t s;
    s.n = 0;
    put_match(&s, regexes[rnd(4) ? rnd(NUM_PATTERNS) : NUM_PATTERNS + rnd(N_EXTRA)]);
    put(t, s.b, cut ? rnd(s.n + 1) : s.n);
}

static void put_run(text_t *t, size_t len) {
    static const char *units[] = { "x", "a", "7", "x.", "token", "a://", "https://b.s3.amazonaws.com/" };
    static text_t unit;
    unit.n = 0;
    if (rnd(2)) {
        const char *u = units[rnd(sizeof(units) / sizeof(units[0]))];
        put(&unit, u, strlen(u));
    } else {
        put_sample(&unit, 1);      /* the opening of some match, repeated */
        if (unit.n > 48) unit.n = 48;
    }
    for (size_t i = 0; unit.n && i < len; i += unit.n) put(t, unit.b, unit.n);
}

static void put_separator(text_t *t) {
    static const char *seps[] = { " ", "\n", ",", "=", ":", "\"", "/", "@", "://", ".", "-", "_",
                                  "+", "\r\n", "password=", "@corp", "b", "x", "" };
    const char *s = seps[rnd(sizeof(seps) / sizeof(seps[0]))];
    put(t, s, strlen(s));
}

static void make_input(text_t *t) {
    t->n = 0;
    if (rnd(4)) {
        for (size_t rounds = 1 + rnd(2); rounds > 0; rounds--) {
            put_run(t, 40 + rnd(300));
            for (int i = 0; i < 2; i++) { put_separator(t); put_sample(t, 1); }
            put_separator(t);
            put_sample(t, 0);
        }
    } else {
        for (size_t parts = rnd(12); parts > 0; parts--)
            switch (rnd(4)) {
            case 0:  put_run(t, rnd(600)); break;
            case 1:  put_separator(t); break;
            default: put_sample(t, rnd(4) == 0); break;
            }
    }
}

/* Heap-copied to its exact length, so ASan sees a read past the end. */
static int differs(const char *input, size_t len, const char *label, long at) {
    char *in = malloc(len ? len : 1);
    memcpy(in, input, len);
    size_t n = mm_scan(in, len, NULL, 0, got, MAX_EVENTS);
    size_t m = ref_mm_scan(in, len, NULL, 0, want, MAX_EVENTS);
    free(in);
    size_t i = 0;
    while (i < n && i < m && got[i].pattern_id == want[i].pattern_id &&
           got[i].start == want[i].start && got[i].length == want[i].length) i++;
    if (i == n && i == m) return 0;
    fprintf(stderr, "  mismatch on %s %ld (%zu bytes), event %zu:", label, at, len, i);
    if (i < n) fprintf(stderr, " got p%d %zu+%zu", got[i].pattern_id, got[i].start, got[i].length);
    if (i < m) fprintf(stderr, " want p%d %zu+%zu", want[i].pattern_id, want[i].start, want[i].length);
    fprintf(stderr, "\n");
    return 1;
}

static int compare(long inputs) {
    static text_t t;
    int bad = 0;
    long i = 0;
    for (; i < inputs && bad < 3; i++) {
        make_input(&t);
        bad += differs(t.b, t.n, "input", i);
    }
    fprintf(stderr, "%s: %ld inputs, %s\n", bad ? "FAIL" : "PASS", i,
            bad ? "the engines differ" : "same events as the reference");
    return bad != 0;
}

static char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END);
    *len = (size_t)ftell(f);
    rewind(f);
    char *b = malloc(*len + 1);
    if (fread(b, 1, *len, f) != *len) { perror(path); exit(2); }
    fclose(f);
    return b;
}

/* A file of recorded inputs, each a native uint32 length and then its bytes. */
static int compare_recorded(const char *path) {
    size_t n, off = 0;
    char *b = read_file(path, &n);
    int bad = 0;
    long i = 0;
    while (off + 4 <= n && bad < 3) {
        uint32_t len;
        memcpy(&len, b + off, 4);
        bad += differs(b + off + 4, len, "recorded input", i++);
        off += 4 + (size_t)len;
    }
    free(b);
    fprintf(stderr, "%s: %ld recorded inputs\n", bad ? "FAIL" : "PASS", i);
    return bad != 0;
}

#ifdef WITH_CONTROL
/* Speed against the reference, on whole files. The control is a second copy of
 * the reference: how far it is from 0% is how far the other number can be off. */
size_t ctl_mm_scan(const char *input, size_t len, const int *enable_bits, size_t n_bits,
                   mm_match_t *out, size_t max);

typedef size_t (*scan_fn)(const char *, size_t, const int *, size_t, mm_match_t *, size_t);

static double seconds(scan_fn scan, const char *in, size_t len) {
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    scan(in, len, NULL, 0, got, MAX_EVENTS);
    clock_gettime(CLOCK_MONOTONIC, &b);
    return (double)(b.tv_sec - a.tv_sec) + (double)(b.tv_nsec - a.tv_nsec) * 1e-9;
}

static int by_value(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

static void time_file(const char *path) {
    static const scan_fn scans[3] = { ref_mm_scan, mm_scan, ctl_mm_scan };
    enum { COMPARISONS = 3, RUNS = 15 };
    double engine[COMPARISONS], control[COMPARISONS];
    size_t len;
    char *in = read_file(path, &len);
    for (int i = 0; i < 3; i++) seconds(scans[i], in, len);   /* warm the DFA caches */
    for (int c = 0; c < COMPARISONS; c++) {
        double best[3] = { 1e9, 1e9, 1e9 };
        for (int r = 0; r < RUNS; r++)
            for (int i = 0; i < 3; i++) {
                int who = (i + r) % 3;                        /* rotate who runs first */
                double t = seconds(scans[who], in, len);
                if (t < best[who]) best[who] = t;
            }
        engine[c]  = (best[1] / best[0] - 1) * 100;
        control[c] = (best[2] / best[0] - 1) * 100;
        printf("  reference %7.2f ms  engine %7.2f ms (%+5.1f%%)  control %+5.1f%%\n",
               best[0] * 1e3, best[1] * 1e3, engine[c], control[c]);
    }
    qsort(engine,  COMPARISONS, sizeof(double), by_value);
    qsort(control, COMPARISONS, sizeof(double), by_value);
    printf("  median: engine %+.1f%%, control %+.1f%%   %s\n",
           engine[COMPARISONS / 2], control[COMPARISONS / 2], path);
    free(in);
}
#endif

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s fuzz N [seed] | recorded FILE | time FILE...\n", argv[0]);
        return 2;
    }
    got  = malloc(MAX_EVENTS * sizeof(mm_match_t));
    want = malloc(MAX_EVENTS * sizeof(mm_match_t));
#ifdef WITH_CONTROL
    if (!strcmp(argv[1], "time")) {
        for (int i = 2; i < argc; i++) time_file(argv[i]);
        return 0;
    }
#endif
    mm_init();
    ref_mm_init();
    int failed;
    if (!strcmp(argv[1], "recorded")) {
        failed = compare_recorded(argv[2]);
    } else {
        for (int i = 0; i < N_EXTRA; i++) {
            mm_add(EXTRA[i].regex, EXTRA[i].boundary);
            ref_mm_add(EXTRA[i].regex, EXTRA[i].boundary);
        }
        for (int i = 0; i < N_REGEXES; i++)
            regexes[i] = parse_regex(i < NUM_PATTERNS ? pattern_strings[i] : EXTRA[i - NUM_PATTERNS].regex);
        if (argc > 3) rng *= 2 * strtoull(argv[3], NULL, 10) + 1;
        failed = compare(atol(argv[2]));
        for (int i = 0; i < N_REGEXES; i++) ast_free(regexes[i]);
    }
    free(got);
    free(want);
    return failed;
}
