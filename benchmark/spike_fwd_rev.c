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
 * 2 = lazy: today's scan until one failed attempt runs longer than
 * LAZY_THRESHOLD bytes, then the reverse pass for the rest of that scan.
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

#define LAZY_THRESHOLD 256
#define MAX_EVENTS     (1 << 20)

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
        if (nx == TRANS_UNFILLED) nx = rev_trans(r, st, c);
        st = nx;
        g_starts[k] = (uint8_t)d->matched[st];
    }
    g_rev_seconds += now() - t0;
    return g_starts;
}

/* ---- scan_one copy with the starts[] gate (SPLICE: see run script) ---- */

/*@@SCAN_ONE_FR@@*/

static size_t mm_scan_fr(const char *input, size_t len, int mode,
                         mm_match_t *out, size_t max) {
    if (mode == 0) return mm_scan(input, len, NULL, 0, out, max);
    scan_state_t *cache = thread_state();
    size_t count = 0;
    for (int p = 0; p < g_eng_n && count < max; p++) {
        if (g_eng[p].digit_member || g_eng[p].iban_member) continue;
        const uint8_t *starts = (mode == 1) ? rev_starts(p, input, len) : NULL;
        count = scan_one_fr(p, cache, input, len, out, max, count, starts, mode);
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
            pl = 1 + rnd() % 3000; memset(piece, "xa7"[rnd() % 3], pl);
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

static int same_output(const char *in, size_t len, int mode, const char *label) {
    size_t n0 = mm_scan_fr(in, len, 0, ev0, MAX_EVENTS);
    size_t n1 = mm_scan_fr(in, len, mode, ev1, MAX_EVENTS);
    if (n0 == n1 && !memcmp(ev0, ev1, n0 * sizeof(mm_match_t))) return 1;
    fprintf(stderr, "MISMATCH mode %d on %s (len %zu): %zu vs %zu events\n",
            mode, label, len, n0, n1);
    for (size_t i = 0; i < (n0 > n1 ? n0 : n1) && i < 10; i++)
        fprintf(stderr, "  [%zu] %s %zu+%zu | %s %zu+%zu\n", i,
                i < n0 ? mm_pattern_name(ev0[i].pattern_id) : "-", i < n0 ? ev0[i].start : 0,
                i < n0 ? ev0[i].length : 0,
                i < n1 ? mm_pattern_name(ev1[i].pattern_id) : "-", i < n1 ? ev1[i].start : 0,
                i < n1 ? ev1[i].length : 0);
    return 0;
}

static int differential(const char *corpus_log, size_t log_len,
                        const char *corpus_json, size_t json_len, int n_fuzz) {
    char *buf = malloc(1 << 16);
    int bad = 0, checked = 0;
    for (int mode = 1; mode <= 2; mode++) {
        bad += !same_output(corpus_log, log_len, mode, "corpus_log");
        bad += !same_output(corpus_json, json_len, mode, "corpus_json");
        checked += 2;
        g_rng = 0x9E3779B97F4A7C15ULL;
        for (int i = 0; i < n_fuzz; i++) {
            size_t n = gen_fuzz(buf, 1 << 16);
            char label[32]; snprintf(label, sizeof(label), "fuzz#%d", i);
            bad += !same_output(buf, n, mode, label);
            checked++;
        }
        for (int s = 0; s < g_n_samples; s++) {
            bad += !same_output(g_samples[s], g_sample_len[s], mode, "sample");
            checked++;
        }
    }
    free(buf);
    printf("  differential: %d inputs checked, %d mismatches\n", checked, bad);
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
        for (int mode = 0; mode <= 2; mode++) {
            double ta = time_scan(a, 16384, mode, 3), tb = time_scan(b, 32768, mode, 3);
            printf("  %-8s %-5d %12.3f %12.3f %7.2f\n", names[s], mode, ta * 1e3, tb * 1e3, tb / ta);
        }
    }
    free(a); free(b);
}

static void corpus_table(const char *name, const char *in, size_t len) {
    for (int mode = 0; mode <= 2; mode++) {
        g_rev_seconds = 0;
        double t = time_scan(in, len, mode, 5);
        double rev = g_rev_seconds / 6.0;   /* warm-up + 5 reps */
        printf("  %-12s mode %d: %8.3f ms  (%6.1f MB/s)  reverse pass ≈ %.3f ms/scan\n",
               name, mode, t * 1e3, (double)len / t / 1048576.0, rev * 1e3);
    }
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
        fprintf(stderr, "usage: %s corpus_log.bin corpus_json.bin samples.bin [n_fuzz]\n", argv[0]);
        return 2;
    }
    size_t log_len, json_len;
    char *log  = read_file(argv[1], &log_len);
    char *json = read_file(argv[2], &json_len);
    load_samples(argv[3]);
    int n_fuzz = argc > 4 ? atoi(argv[4]) : 2000;
    ev0 = malloc(MAX_EVENTS * sizeof(mm_match_t));
    ev1 = malloc(MAX_EVENTS * sizeof(mm_match_t));

    mm_init();
    build_rev_all();
    printf("== built-in patterns (%d engines), %d samples ==\n", g_eng_n, g_n_samples);
    int bad = differential(log, log_len, json, json_len, n_fuzz);
    shapes_table();
    printf("\n");
    corpus_table("corpus_log", log, log_len);
    corpus_table("corpus_json", json, json_len);
    dfa_state_report();

    for (int c = 0; c < N_CUSTOMS; c++) mm_add(CUSTOMS[c].re, CUSTOMS[c].boundary);
    build_rev_all();
    printf("\n== + %d anchored customs via mm_add (%d engines) ==\n", N_CUSTOMS, g_eng_n);
    bad += differential(log, log_len, json, json_len, n_fuzz);
    return bad ? 1 : 0;
}
