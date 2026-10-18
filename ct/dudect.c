/* SPDX-License-Identifier: AGPL-3.0-only */
/* The timing loop of a dudect-style test (Reparaz, Balasch, Verbauwhede,
 * "Dude, is my code constant time?", 2017): run a kernel n times, each with
 * the secret inputs of class 0 (one fixed value) or class 1 (a fresh random
 * value), the classes in a random order, and time each call alone with
 * rdtscp. The statistics are Python's.
 *
 * As dudect does, the inputs are prepared ahead, a batch of BATCH calls at
 * a time: one pass writes every input of the batch, the fixed value for
 * class 0 and a random one (xorshift, below bound[s]) for class 1, and the
 * calls then only point the kernel at their own input. Nothing done just
 * before a call depends on its class; only the values differ. (Copying each
 * input in just before its call, from a different place per class, shifted
 * calls of 350 cycles by a cycle — enough, over a million, for |t| ≈ 100
 * with both classes given the same value.)
 *
 * With `same` set, class 1 gets the fixed value too: an A/A run, whose t is
 * what this machine and this loop produce when nothing differs. */
#include <stdint.h>
#include <string.h>
#include <x86intrin.h>

#define BATCH 64

typedef void (*exec_fn)(void **);

static uint64_t rng_state = 0x9E3779B97F4A7C15ull;
static uint64_t next(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

/* batch[s] holds BATCH inputs of cells[s] doubles for secret input s. */
void measure(exec_fn exec, void **table, long nsecrets, const long *secrets, double *const *batch,
             double *const *fixed, const long *cells, const long *bound, long n,
             const unsigned char *classes, uint64_t seed, int same, uint64_t *cycles) {
    unsigned aux;
    rng_state = seed | 1;
    for (long start = 0; start < n; start += BATCH) {
        long end = start + BATCH < n ? start + BATCH : n;
        for (long i = start; i < end; i++)
            for (long s = 0; s < nsecrets; s++) {
                double *in = batch[s] + (i - start) * cells[s];
                for (long c = 0; c < cells[s]; c++) {
                    double r = (double)(next() % (uint64_t)bound[s]);
                    in[c] = (classes[i] == 0 || same) ? fixed[s][c] : r;
                }
            }
        for (long i = start; i < end; i++) {
            for (long s = 0; s < nsecrets; s++) table[secrets[s]] = batch[s] + (i - start) * cells[s];
            _mm_lfence();
            uint64_t t0 = __rdtscp(&aux);
            exec(table);
            uint64_t t1 = __rdtscp(&aux);
            _mm_lfence();
            cycles[i] = t1 - t0;
        }
    }
}
