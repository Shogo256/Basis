/* SPDX-License-Identifier: AGPL-3.0-only */
/* The timing loop of a dudect-style test (Reparaz, Balasch, Verbauwhede,
 * "Dude, is my code constant time?", 2017): run a kernel n times, each with
 * the secret inputs of class 0 (one fixed value) or class 1 (a fresh random
 * value), the classes in a random order, and time each call alone with
 * rdtscp. Everything else — inputs, classes, the statistics — is Python's.
 *
 * secrets[s] is the slot of the s-th secret input in the kernel's table;
 * fixed[s] its class-0 value; pool[s] holds `pooled` class-1 values of
 * `cells[s]` doubles each, used in turn. Before each call, outside the
 * timed span, the value is copied into work[s], the one buffer the kernel
 * reads: both classes then read the same, equally warm, addresses, and
 * only the values differ. */
#include <stdint.h>
#include <string.h>
#include <x86intrin.h>

typedef void (*exec_fn)(void **);

void measure(exec_fn exec, void **table, long nsecrets, const long *secrets, double *const *work,
             double *const *fixed, double *const *pool, const long *cells, long pooled, long n,
             const unsigned char *classes, uint64_t *cycles) {
    unsigned aux;
    for (long s = 0; s < nsecrets; s++) table[secrets[s]] = work[s];
    for (long i = 0; i < n; i++) {
        for (long s = 0; s < nsecrets; s++)
            memcpy(work[s], classes[i] ? pool[s] + (i % pooled) * cells[s] : fixed[s], cells[s] * sizeof(double));
        _mm_lfence();
        uint64_t t0 = __rdtscp(&aux);
        exec(table);
        uint64_t t1 = __rdtscp(&aux);
        _mm_lfence();
        cycles[i] = t1 - t0;
    }
}
