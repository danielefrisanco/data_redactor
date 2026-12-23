/* spike_fwd_rev.c — TASK-005 spike: can a reverse pass make the per-pattern
 * scan linear without changing its output? Prototype only; nothing here is
 * wired into the gem. Findings: docs/spikes/TASK-005-*.md.
 *
 * Idea. scan_one tries a match at every start byte and, on a long run that
 * keeps the DFA alive without matching, costs O(run²). A reverse pass over
 * the input, using the pattern's reversed program as an UNANCHORED lazy DFA
 * (a fresh thread injected at every position), marks every position where a
 * match can start: starts[k] = 1 iff some input[k..j) matches. That is one
 * table lookup per byte. The forward scan is scan_one unchanged, except it
 * skips positions with starts[k] == 0. Every attempt it skips would have
 * failed today, so the output is the same; which positions it resumes from,
 * how CORE/keyname spans are trimmed, and the DFA/NFA choice per attempt are
 * all today's code.
 *
 * Anchors. The reverse DFA treats ^ and $ as always satisfied, so starts[] is
 * a superset of the true start positions (anchors can only remove matches).
 * A superset is safe: an extra mark costs one failed attempt, never a wrong
 * result. Today's attempts use the DFA (anchors never satisfied) or the NFA
 * (exact anchors) — both accept a subset of the over-approximation.
 *
 * Modes compared: 0 = today's scan_one; 1 = reverse pass first, always;
 * 2 = lazy reverse: today's loop until one failed attempt runs longer than
 * LAZY_THRESHOLD bytes, then the reverse pass for the rest of the input;
 * 3 = failed-state memo (TASK-006, option 1): the same hand-over, but the slow
 * function remembers the DFA state per position and stops a later attempt that
 * reaches a remembered state; 4 = an unpatched copy of today's code, the control
 * for the timings.
 *
 * Build and run: benchmark/run_spike_fwd_rev.sh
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

#ifndef LAZY_THRESHOLD
#define LAZY_THRESHOLD 32
#endif
#define MAX_EVENTS     (1 << 20)

#ifdef COUNT_STEPS
static uint64_t g_steps;
#define STEP() (g_steps++)
#else
#define STEP() ((void)0)
#endif

/* ---- reversed program + unanchored reverse lazy DFA, one per engine ---- */

typedef struct {
    prog_t   prog;
    dfa_t    dfa;
    int     *seen, *estk, gen;
    tlist_t  nl;
} rev_t;

static rev_t   *g_rev;
static int      g_rev_n;
static uint8_t *g_starts;
static size_t   g_starts_cap;
static double   g_rev_seconds;   /* time spent in reverse passes, mode 1/2 */

static void ast_reverse(ast_node_t *n) {
    if (!n) return;
    if (n->type == AST_CONCAT) { ast_node_t *t = n->left; n->left = n->right; n->right = t; }
    ast_reverse(n->left);
    ast_reverse(n->right);
}

/* addthread with ^ and $ treated as satisfied: an over-approximation. */
static void addthread_rev(prog_t *pr, tlist_t *tl, int *seen, int gen, int *stk, int pc0) {
    int top = 0;
    stk[top++] = pc0;
    while (top > 0) {
        int pc = stk[--top];
        if (seen[pc] == gen) continue;
        seen[pc] = gen;
        inst_t *in = &pr->code[pc];
        switch (in->op) {
        case OP_JMP:   stk[top++] = in->x; break;
        case OP_SPLIT: stk[top++] = in->y; stk[top++] = in->x; break;
        case OP_BOL: case OP_EOL: stk[top++] = pc + 1; break;
        case OP_MATCH: tl->matched = 1; break;
        default:       tl->list[tl->n++] = pc; break;
        }
    }
}

static int rev_intern_current(rev_t *r) {
    qsort(r->nl.list, (size_t)r->nl.n, sizeof(int), int_cmp);
    return dfa_intern(&r->dfa, r->nl.list, r->nl.n, r->nl.matched);
}

static void rev_build(rev_t *r, const char *core, int boundary) {
    memset(r, 0, sizeof(*r));
    char *wrapped = NULL;
    const char *src = core;
    if (boundary) {
        size_t n = strlen(WRAP_PFX) + strlen(core) + strlen(WRAP_SFX) + 1;
        wrapped = malloc(n);
        snprintf(wrapped, n, "%s%s%s", WRAP_PFX, core, WRAP_SFX);
        src = wrapped;
    }
    ast_node_t *ast = parse_regex(src);
    ast_reverse(ast);
    emit_node(&r->prog, ast);
    prog_emit(&r->prog, OP_MATCH);
    ast_free(ast);
    free(wrapped);

    int n = r->prog.n;
    r->seen    = calloc((size_t)n, sizeof(int));
    r->estk    = malloc((size_t)(2 * n + 1) * sizeof(int));
    r->nl.list = malloc((size_t)n * sizeof(int));

    r->gen++; r->nl.n = 0; r->nl.matched = 0;
    addthread_rev(&r->prog, &r->nl, r->seen, r->gen, r->estk, 0);
    rev_intern_current(r);                       /* state 0 = start closure */
}

/* One reverse step: consume c, then inject a fresh thread (a match may end
 * at the current position). Never dead: the injected start keeps it alive. */
static int rev_trans(rev_t *r, int sid, unsigned char c) {
    prog_t *pr = &r->prog;
    dfa_t  *d  = &r->dfa;
    r->gen++; r->nl.n = 0; r->nl.matched = 0;
    const int *set = &d->set_pool[d->set_off[sid]];
    int sn = d->set_len[sid];
    for (int i = 0; i < sn; i++) {
        inst_t *in = &pr->code[set[i]];
        int m = 0;
        switch (in->op) {
        case OP_CHAR:  m = (in->ch == c); break;
        case OP_CLASS: m = cc_test(&in->cc, c); break;
        case OP_ANY:   m = (c != '\n'); break;
        default: break;
        }
        if (m) addthread_rev(pr, &r->nl, r->seen, r->gen, r->estk, set[i] + 1);
    }
    addthread_rev(pr, &r->nl, r->seen, r->gen, r->estk, 0);
    int next = rev_intern_current(r);
    d->trans[sid * 256 + c] = next;
    return next;
}

static double now(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
}

/* starts[k] for k in [0, len]: 1 iff a match of engine p may start at k. */
static const uint8_t *rev_starts(int p, const char *input, size_t len) {
    double t0 = now();
    if (g_starts_cap < len + 1) {
        g_starts = realloc(g_starts, len + 1);
        g_starts_cap = len + 1;
    }
    rev_t *r = &g_rev[p];
    dfa_t *d = &r->dfa;
    int st = 0;
    g_starts[len] = (uint8_t)d->matched[0];
    for (size_t k = len; k-- > 0;) {
        unsigned char c = (unsigned char)input[k];
        int nx = d->trans[st * 256 + c];
        STEP();
        if (nx == TRANS_UNFILLED) nx = rev_trans(r, st, c);
        st = nx;
        g_starts[k] = (uint8_t)d->matched[st];
    }
    g_rev_seconds += now() - t0;
    return g_starts;
}

/* ---- scan_one copies: starts[] gate, failed-state memo (SPLICE: run script) ---- */

/* spike_broken overrides this to ignore the state: the differential must fail. */
#ifndef MEMO_HIT
#define MEMO_HIT(remembered, st) ((remembered) == (st))
#endif

static int   *g_memo;
static size_t g_memo_cap;

static void memo_reserve(size_t len) {
    if (g_memo_cap >= len + 1) return;
    g_memo = realloc(g_memo, (len + 1) * sizeof(int));
    g_memo_cap = len + 1;
}

/*@@SCAN_ONE_FR@@*/

/*@@SCAN_ONE_MEMO@@*/

static size_t scan_rest(int mode, int p, scan_state_t *state, const char *input, size_t len,
                        mm_match_t *out, size_t max, size_t count, size_t from) {
    if (mode == 3) return scan_one_memo(p, state, input, len, out, max, count, from);
    return scan_one_fr(p, state, input, len, out, max, count, from, rev_starts(p, input, len));
}

/*@@SCAN_ONE_LAZY@@*/

/* Control for the corpus timings: today's code, copied like the others. */
/*@@SCAN_ONE_COPY@@*/

static size_t scan_mode(int mode, int p, scan_state_t *cache, const char *input, size_t len,
                        mm_match_t *out, size_t max, size_t count) {
    if (mode == 0 || mode == 4) return scan_one_copy(p, cache, input, len, out, max, count);
    if (mode == 1) return scan_rest(1, p, cache, input, len, out, max, count, 0);
    return scan_one_lazy(p, cache, input, len, out, max, count, mode);
}

static size_t mm_scan_fr(const char *input, size_t len, int mode,
                         mm_match_t *out, size_t max) {
    if (mode == 0) return mm_scan(input, len, NULL, 0, out, max);
    scan_state_t *cache = thread_state();
    size_t count = 0;
    for (int p = 0; p < g_eng_n && count < max; p++) {
        if (g_eng[p].digit_member || g_eng[p].iban_member) continue;
        count = scan_mode(mode, p, cache, input, len, out, max, count);
    }
    if ((g_have_iban_group || g_have_digit_group) && count < max) {
        int    digit_cursors[g_eng_n];
        size_t iban_cursors[g_eng_n];
        scan_ctx_t ctx = { cache, digit_cursors, iban_cursors };
        if (g_have_iban_group && count < max)
            count = scan_iban_group(&ctx, input, len, NULL, 0, out, max, count);
        if (g_have_digit_group && count < max)
            count = scan_digit_group(&ctx, input, len, NULL, 0, out, max, count);
    }
    return count;
}

/* ---- engines: built-ins + a few anchored customs through mm_add ---- */

static const struct { const char *re; int boundary; } CUSTOMS[] = {
    { "^ID-[0-9]{4}",          0 },
    { "[a-z]+_[0-9]+$",        0 },
    { "foo(bar)*baz",          0 },
    { "[A-Za-z0-9]+@corp",     0 },
    { "[0-9]{3}",              1 },
    { "(^|x)[a-z]{3,}(y|$)",   0 },
    { "a([ax]*b)?",            0 },
};
#define N_CUSTOMS (int)(sizeof(CUSTOMS) / sizeof(CUSTOMS[0]))

static void build_rev_all(void) {
    for (int p = 0; p < g_rev_n; p++) free(g_rev[p].prog.code);
    free(g_rev);
    g_rev_n = g_eng_n;
    g_rev = calloc((size_t)g_rev_n, sizeof(rev_t));
    for (int p = 0; p < NUM_PATTERNS; p++)
        rev_build(&g_rev[p], pattern_strings[p], boundary_wrapped[p]);
    for (int c = 0; NUM_PATTERNS + c < g_eng_n; c++)
        rev_build(&g_rev[NUM_PATTERNS + c], CUSTOMS[c].re, CUSTOMS[c].boundary);
}

/* ---- inputs ---- */

static char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = malloc((size_t)n + 1);
    if (fread(b, 1, (size_t)n, f) != (size_t)n) { perror("fread"); exit(1); }
    fclose(f);
    *len = (size_t)n;
    return b;
}

static char  **g_samples;
static size_t *g_sample_len;
static int     g_n_samples;

static void load_samples(const char *path) {
    size_t n; char *b = read_file(path, &n);
    size_t off = 0;
    while (off + 4 <= n) {
        uint32_t l = (uint32_t)(unsigned char)b[off] | (uint32_t)(unsigned char)b[off+1] << 8 |
                     (uint32_t)(unsigned char)b[off+2] << 16 | (uint32_t)(unsigned char)b[off+3] << 24;
        off += 4;
        g_samples    = realloc(g_samples,    (size_t)(g_n_samples + 1) * sizeof(char *));
        g_sample_len = realloc(g_sample_len, (size_t)(g_n_samples + 1) * sizeof(size_t));
        g_samples[g_n_samples] = b + off;
        g_sample_len[g_n_samples] = l;
        g_n_samples++;
        off += l;
    }
}

static uint64_t g_rng = 0x9E3779B97F4A7C15ULL;
static uint32_t rnd(void) {
    g_rng ^= g_rng << 13; g_rng ^= g_rng >> 7; g_rng ^= g_rng << 17;
    return (uint32_t)(g_rng >> 11);
}

static const char *B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char *SEPS[] = { " ", "\n", ",", ";", "=", ":", "\"", "'", "\t", "/", "@",
                              "://", ".", "-", "_", "\r\n", "password=", "ID-", "@corp" };

static size_t gen_fuzz(char *buf, size_t cap) {
    size_t target = rnd() % 20000, n = 0;
    while (n < target) {
        uint32_t k = rnd() % 10;
        char piece[4096]; size_t pl = 0;
        if (k < 4 && g_n_samples) {
            int s = (int)(rnd() % (uint32_t)g_n_samples);
            pl = g_sample_len[s] < sizeof(piece) ? g_sample_len[s] : sizeof(piece);
            if (rnd() % 8 == 0) pl = rnd() % (pl + 1);          /* truncated sample */
            memcpy(piece, g_samples[s], pl);
        } else if (k < 7) {
            const char *s = SEPS[rnd() % (sizeof(SEPS) / sizeof(SEPS[0]))];
            pl = strlen(s); memcpy(piece, s, pl);
        } else if (k == 7) {
            static const char *units[] = { "x", "a", "7", "eyJ", "token", "password", "https://",
                                           "https://b.s3.amazonaws.com/", "x@x", "a://", "x.", "x-" };
            const char *u = units[rnd() % 12]; size_t ul = strlen(u);
            pl = 1 + rnd() % 3000;
            for (size_t i = 0; i < pl; i++) piece[i] = u[i % ul];
        } else if (k == 8) {
            pl = 1 + rnd() % 3000;
            for (size_t i = 0; i < pl; i++) piece[i] = B64[rnd() % 64];
        } else {
            pl = 1 + rnd() % 40;
            for (size_t i = 0; i < pl; i++) piece[i] = (char)('0' + rnd() % 10);
        }
        if (n + pl > cap) break;
        memcpy(buf + n, piece, pl); n += pl;
    }
    return n;
}

/* ---- checks ---- */

static mm_match_t *ev0, *ev1;

static int g_quiet;

/* Modes 1-3 against mode 0 on one input; returns the number that differ. */
static int check_input(const char *in, size_t len, const char *label) {
    size_t n0 = mm_scan_fr(in, len, 0, ev0, MAX_EVENTS);
    int bad = 0;
    for (int mode = 1; mode <= 3; mode++) {
        size_t n1 = mm_scan_fr(in, len, mode, ev1, MAX_EVENTS);
        if (n0 == n1 && !memcmp(ev0, ev1, n0 * sizeof(mm_match_t))) continue;
        bad++;
        if (g_quiet) continue;
        fprintf(stderr, "MISMATCH mode %d on %s (len %zu): %zu vs %zu events\n",
                mode, label, len, n0, n1);
        for (size_t i = 0; i < (n0 > n1 ? n0 : n1) && i < 10; i++)
            fprintf(stderr, "  [%zu] %s %zu+%zu | %s %zu+%zu\n", i,
                    i < n0 ? mm_pattern_name(ev0[i].pattern_id) : "-", i < n0 ? ev0[i].start : 0,
                    i < n0 ? ev0[i].length : 0,
                    i < n1 ? mm_pattern_name(ev1[i].pattern_id) : "-", i < n1 ? ev1[i].start : 0,
                    i < n1 ? ev1[i].length : 0);
    }
    return bad;
}

/* A long failed attempt, then a match that starts inside the text it read, where
 * its state differs from the remembered one: run + join + cut sample + sample. */
static int chained(void) {
    static const char *units[] = { "x", "a", "7", "eyJ", "token", "password", "https://b.s3.amazonaws.com/", "x." };
    static const char *joins[] = { "", "@", "://", "=", "_", "." };
    char buf[8192];
    int bad = 0, inputs = 0;
    for (int s = 0; s < g_n_samples; s++) {
        if (g_sample_len[s] > 1024) continue;
        for (int u = 0; u < 8; u++)
            for (int j = 0; j < 6; j++) {
                size_t ul = strlen(units[u]), run = 40 + rnd() % 300, n = 0;
                for (; n < run; n++) buf[n] = units[u][n % ul];
                for (int again = 0; again < 2; again++) {
                    size_t jl = strlen(joins[j]), cut = rnd() % (g_sample_len[s] + 1);
                    memcpy(buf + n, joins[j], jl); n += jl;
                    memcpy(buf + n, g_samples[s], cut); n += cut;
                }
                memcpy(buf + n, g_samples[s], g_sample_len[s]); n += g_sample_len[s];
                bad += check_input(buf, n, "chained");
                inputs++;
            }
    }
    printf("  chained: %d inputs x modes 1-3, %d mismatches\n", inputs, bad);
    return bad;
}

static int differential(const char *corpus_log, size_t log_len,
                        const char *corpus_json, size_t json_len, int n_fuzz, uint64_t seed) {
    char *buf = malloc(1 << 16);
    int bad = check_input(corpus_log, log_len, "corpus_log") +
              check_input(corpus_json, json_len, "corpus_json");
    g_rng = 0x9E3779B97F4A7C15ULL * (2 * seed + 1);
    for (int i = 0; i < n_fuzz; i++) {
        size_t n = gen_fuzz(buf, 1 << 16);
        char label[32]; snprintf(label, sizeof(label), "fuzz#%d", i);
        bad += check_input(buf, n, label);
    }
    for (int s = 0; s < g_n_samples; s++)
        bad += check_input(g_samples[s], g_sample_len[s], "sample");
    free(buf);
    bad += chained();
    printf("  differential, seed %llu: %d inputs x modes 1-3, %d mismatches\n",
           (unsigned long long)seed, 2 + n_fuzz + g_n_samples, bad);
    return bad;
}

/* ---- timing ---- */

static double time_scan(const char *in, size_t len, int mode, int reps) {
    double best = 1e9;
    mm_scan_fr(in, len, mode, ev0, MAX_EVENTS);           /* warm DFA caches */
    for (int r = 0; r < reps; r++) {
        double t = now();
        mm_scan_fr(in, len, mode, ev0, MAX_EVENTS);
        t = now() - t;
        if (t < best) best = t;
    }
    return best;
}

static void make_shape(char *buf, size_t n, int shape) {
    for (size_t i = 0; i < n; i++)
        buf[i] = shape == 3 ? B64[rnd() % 64] : (shape == 2 ? 'a' : 'x');
    if (shape == 1) memcpy(buf + n - 2, "@x", 2);
    if (shape == 2) memcpy(buf + n - 4, "://b", 4);
}

static void shapes_table(void) {
    static const char *names[] = { "x…x", "x…x@x", "a…a://b", "base64" };
    char *a = malloc(16384), *b = malloc(32768);
    printf("\n  %-8s %-5s %12s %12s %7s\n", "shape", "mode", "16 KB (ms)", "32 KB (ms)", "ratio");
    for (int s = 0; s < 4; s++) {
        g_rng = 42; make_shape(a, 16384, s);
        g_rng = 42; make_shape(b, 32768, s);
        for (int mode = 0; mode <= 3; mode++) {
            int reps = mode || s == 3 ? 5 : 1;
            double ta = time_scan(a, 16384, mode, reps), tb = time_scan(b, 32768, mode, reps);
            printf("  %-8s %-5d %12.3f %12.3f %7.2f\n", names[s], mode, ta * 1e3, tb * 1e3, tb / ta);
        }
    }
    free(a); free(b);
}

/* Modes interleaved, so drift on the machine hits all of them alike. */
static void corpus_table(const char *name, const char *in, size_t len) {
    static const char *what[] = { "today", "reverse always", "reverse lazy", "memo", "copy of today" };
    static const int order[] = { 0, 4, 2, 3, 1 };
    double best[5] = {1e9, 1e9, 1e9, 1e9, 1e9};
    for (int r = 0; r < 15; r++)
        for (int i = 0; i < 5; i++) {
            int mode = order[(i + r) % 5];          /* rotate who runs first */
            if (mode == 1 && r > 3) continue;
            double t = time_scan(in, len, mode, 1);
            if (t < best[mode]) best[mode] = t;
        }
    for (int i = 0; i < 5; i++) {
        int m = order[i];
        printf("  %-12s mode %d %-15s %8.2f ms (%5.1f MB/s) %+6.1f%% vs today %+6.1f%% vs copy\n",
               name, m, what[m], best[m] * 1e3, (double)len / best[m] / 1048576.0,
               (best[m] / best[0] - 1) * 100, (best[m] / best[4] - 1) * 100);
    }
}

/* Which patterns cost the most, one at a time, in modes 2 and 3. */
static void cost_table(void) {
    static const char *units[] = { "eyJ", "password", "x", NULL };
    enum { N = 65536 };
    char *b = malloc(N);
    for (int s = 0; s < 4; s++) {
        g_rng = 42;
        for (size_t i = 0; i < N; i++) b[i] = units[s] ? units[s][i % strlen(units[s])] : B64[rnd() % 64];
        for (int mode = 2; mode <= 3; mode++) {
            double t[1024], sum = 0;
            for (int p = 0; p < g_eng_n; p++) {
                t[p] = 0;
                if (g_eng[p].digit_member || g_eng[p].iban_member) continue;
                double best = 1e9;
                for (int r = 0; r < 4; r++) {
                    double a = now();
                    scan_mode(mode, p, thread_state(), b, N, ev0, MAX_EVENTS, 0);
                    a = now() - a; if (a < best) best = a;
                }
                t[p] = best; sum += best;
            }
            printf("  %-9s mode %d, 64 KB, %6.2f ms:", units[s] ? units[s] : "base64", mode, sum * 1e3);
            for (int k = 0; k < 4; k++) {
                int top = 0;
                for (int p = 1; p < g_eng_n; p++) if (t[p] > t[top]) top = p;
                printf("  %s %.2f", mm_pattern_name(top), t[top] * 1e3);
                t[top] = 0;
            }
            printf("\n");
        }
    }
    free(b);
}

#ifdef COUNT_STEPS
static uint64_t steps_of(int mode, int p, const char *in, size_t len) {
    g_steps = 0;
    scan_mode(mode, p, thread_state(), in, len, ev0, MAX_EVENTS, 0);
    return g_steps;
}

/* Every sample cut from the start of any word, at every length up to 48, and
 * repeated to fill the input, one pattern at a time: finds patterns that restart at a repeated literal, which runs of one
 * letter cannot. Counts DFA steps, so it is exact and can run in shards.
 * email and uri_with_password are skipped in mode 0: known to be quadratic. */
static void prefixes_table(int shards, int shard) {
    enum { N = 2048 };
    char *a = malloc(N), *b = malloc(2 * N);
    static double worst[5][1024], ratio[5][1024];
    static char   where[5][1024][64];
    long inputs = 0;
    for (int s = shard; s < g_n_samples; s += shards)
      for (size_t from = 0; from < g_sample_len[s]; from++) {
        const char *w = g_samples[s] + from;
        if (from && isalnum((unsigned char)w[-1])) continue;
        for (size_t k = 1; k <= g_sample_len[s] - from && k <= 48; k++) {
            for (size_t i = 0; i < 2 * N; i++) b[i] = w[i % k];
            memcpy(a, b, N);
            inputs++;
            for (int mode = 0; mode <= 3; mode++) {
                if (mode == 1) continue;
                for (int p = 0; p < g_eng_n; p++) {
                    if (g_eng[p].digit_member || g_eng[p].iban_member) continue;
                    if (mode == 0 && (p == 5 || p == 50)) continue;
                    double sb = (double)steps_of(mode, p, b, 2 * N) / (2 * N);
                    if (sb <= worst[mode][p]) continue;
                    worst[mode][p] = sb;
                    ratio[mode][p] = 2 * sb / ((double)steps_of(mode, p, a, N) / N);
                    snprintf(where[mode][p], sizeof where[mode][p], "%.*s", (int)k, w);
                }
            }
        }
      }
    printf("  shard %d/%d: %ld inputs. mode, pattern, worst steps per byte at 4 KB, ratio 4 KB/2 KB, repeated text\n",
           shard, shards, inputs);
    for (int mode = 0; mode <= 3; mode++)
        for (int p = 0; p < g_eng_n; p++)
            if (worst[mode][p] > 20)
                printf("  %d  %-28s %8.1f %6.2f  %s\n", mode, mm_pattern_name(p),
                       worst[mode][p], ratio[mode][p], where[mode][p]);
    free(a); free(b);
}
#endif

/* Runs of one length separated by spaces: what today's loop still pays below
 * the threshold. */
static void runs_table(void) {
    static const int lens[] = { 20, 30, 60, 120, 250, 1000 };
    enum { N = 1 << 18 };
    char *b = malloc(N);
    printf("  256 KB of equal runs of x, threshold %d (ms)\n  run length  today  reverse lazy   memo\n", LAZY_THRESHOLD);
    for (int l = 0; l < 6; l++) {
        for (int i = 0; i < N; i++) b[i] = (i % (lens[l] + 1)) == lens[l] ? ' ' : 'x';
        printf("  %10d %6.1f %13.1f %6.1f\n", lens[l], time_scan(b, N, 0, 3) * 1e3,
               time_scan(b, N, 2, 3) * 1e3, time_scan(b, N, 3, 3) * 1e3);
    }
    free(b);
}

/* Question 2: what the reversed programs cost to build, and what they hold. */
static void build_report(double t_init, double t_rev) {
    size_t fwd = 0, rev = 0;
    for (int p = 0; p < g_eng_n; p++) {
        fwd += (size_t)g_eng[p].prog.n * sizeof(inst_t);
        rev += (size_t)g_rev[p].prog.n * sizeof(inst_t);
    }
    printf("  mm_init %.2f ms, reversed programs %.2f ms; program size %zu KB forward, %zu KB reversed\n",
           t_init * 1e3, t_rev * 1e3, fwd >> 10, rev >> 10);
    int always_nfa = 0;
    for (int p = 0; p < g_eng_n; p++)
        always_nfa += !g_eng[p].use_dfa || (g_eng[p].has_eol && g_eng[p].max_len == LEN_UNBOUNDED);
    printf("  patterns always on the NFA, where the memo cannot help: %d of %d\n", always_nfa, g_eng_n);
}

/* Two shapes no built-in has, on their own: an unbounded pattern ending in $
 * (always on the NFA) and a short match that reads far past its end. */
static void limits_table(void) {
    static const struct { int custom; char unit; } cases[] = { { 1, 'x' }, { 6, 'a' } };
    enum { N = 1 << 14 };
    char *b = malloc(N);
    printf("  8 KB -> 16 KB (ms)\n");
    for (int c = 0; c < 2; c++) {
        memset(b, cases[c].unit, N);
        for (int mode = 0; mode <= 3; mode++) {
            double t[2] = { 1e9, 1e9 };
            for (int r = 0; r < 6; r++)
                for (int k = 0; k < 2; k++) {
                    double t0 = now();
                    scan_mode(mode, NUM_PATTERNS + cases[c].custom, thread_state(), b, (size_t)N >> (1 - k),
                              ev0, MAX_EVENTS, 0);
                    t0 = now() - t0;
                    if (r && t0 < t[k]) t[k] = t0;
                }
            printf("  %-14s on %c..  mode %d %9.3f %9.3f  ratio %5.2f\n", CUSTOMS[cases[c].custom].re,
                   cases[c].unit, mode, t[0] * 1e3, t[1] * 1e3, t[1] / t[0]);
        }
    }
    free(b);
}

/* One call on the whole input, no windows (question 5). */
static void whole_table(const char *log, size_t log_len) {
    static const char *names[] = { "x…x", "x…x@x", "a…a://b", "base64", "eyJeyJ…", "password…", "log" };
    size_t sizes[] = { 1u << 16, 1u << 18, 1u << 20 };
    char *b = malloc(1u << 20);
    printf("\n  one call, no windows (ms) %8s %10s %10s\n", "64 KB", "256 KB", "1 MB");
    for (int s = 0; s < 7; s++)
        for (int mode = 2; mode <= 3; mode++) {
            printf("  %-10s mode %d      ", names[s], mode);
            for (int z = 0; z < 3; z++) {
                size_t n = sizes[z];
                if (s < 4) { g_rng = 42; make_shape(b, n, s); }
                else if (s < 6) { const char *u = s == 4 ? "eyJ" : "password"; size_t l = strlen(u);
                                  for (size_t i = 0; i < n; i++) b[i] = u[i % l]; }
                else memcpy(b, log, n < log_len ? n : log_len);
                printf(" %10.2f", time_scan(b, n, mode, 2) * 1e3);
            }
            printf("\n");
        }
    free(b);
}

static void dfa_state_report(void) {
    int max_s = 0, max_p = -1, total = 0;
    for (int p = 0; p < g_rev_n; p++) {
        total += g_rev[p].dfa.n_states;
        if (g_rev[p].dfa.n_states > max_s) { max_s = g_rev[p].dfa.n_states; max_p = p; }
    }
    printf("  reverse DFA states: total %d, max %d (%s), 1 KB transition row each\n",
           total, max_s, max_p >= 0 ? mm_pattern_name(max_p) : "-");
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s corpus_log.bin corpus_json.bin samples.bin [part] [n_fuzz] [seed]\n", argv[0]);
        return 2;
    }
    size_t log_len, json_len;
    char *log  = read_file(argv[1], &log_len);
    char *json = read_file(argv[2], &json_len);
    load_samples(argv[3]);
    const char *part = argc > 4 ? argv[4] : "all";
    int n_fuzz = argc > 5 ? atoi(argv[5]) : 2000;
    uint64_t seed = argc > 6 ? strtoull(argv[6], NULL, 10) : 1;
    int all = !strcmp(part, "all"), bad = 0;
    g_quiet = getenv("SPIKE_QUIET") != NULL;
#define PART(name) (all || !strcmp(part, name))
    ev0 = malloc(MAX_EVENTS * sizeof(mm_match_t));
    ev1 = malloc(MAX_EVENTS * sizeof(mm_match_t));

    double t0 = now(); mm_init();
    double t1 = now(); build_rev_all();
    double t2 = now();
    printf("== %s: built-in patterns (%d engines), %d samples ==\n", part, g_eng_n, g_n_samples);
    if (PART("shapes"))   shapes_table();
#ifdef COUNT_STEPS
    if (!strcmp(part, "prefixes")) prefixes_table(n_fuzz, (int)seed);
#endif
    if (PART("whole"))    whole_table(log, log_len);
    if (PART("corpus")) {
        corpus_table("corpus_log", log, log_len);
        corpus_table("corpus_json", json, json_len);
    }
    if (PART("cost")) { build_report(t1 - t0, t2 - t1); cost_table(); }
    if (PART("runs")) runs_table();
    if (PART("diff")) {
        bad += differential(log, log_len, json, json_len, n_fuzz, seed);
        dfa_state_report();
        for (int c = 0; c < N_CUSTOMS; c++) mm_add(CUSTOMS[c].re, CUSTOMS[c].boundary);
        build_rev_all();
        printf("== + %d anchored customs via mm_add (%d engines) ==\n", N_CUSTOMS, g_eng_n);
        bad += differential(log, log_len, json, json_len, n_fuzz, seed);
    }
    if (PART("limits")) {
        if (g_eng_n == NUM_PATTERNS) {
            for (int c = 0; c < N_CUSTOMS; c++) mm_add(CUSTOMS[c].re, CUSTOMS[c].boundary);
            build_rev_all();
        }
        limits_table();
    }
    return bad ? 1 : 0;
}
