// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Estimate of the number of distinct client addresses of a top list key (HyperLogLog, Flajolet et al. 2007) in
// HLL_REGISTERS bytes. Two sketches are merged by the maximum of each register, so the sketches of the minutes add up
// to the sketch of the hour and of any range. With 32 registers the standard error is about 18 %; small counts (up to
// about 80) use linear counting and are much closer. Enough to tell an address that requests a path again and again
// from a path that many addresses request.
//
// The SQLite functions work on the blobs in the column ips of the top lists:
//   hll_union(a, b)  scalar: the merged sketch (NULL if both are NULL)
//   hll_merge(x)     aggregate: the merged sketch of all rows
//   hll_count(x)     scalar: the estimate (0 for NULL)

#define HLL_BITS                    5
#define HLL_REGISTERS               (1 << HLL_BITS)

// 64-bit hash of a string: FNV-1a with the finalizer of MurmurHash3 (FNV alone mixes the high bits poorly)
static uint64_t hllHash(const char *s) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (const unsigned char *p = (const unsigned char *) s; *p != '\0'; ++p) {
        h ^= *p;
        h *= 0x100000001b3ULL;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ULL;
    h ^= h >> 33;
    return h;
}

static void hllAdd(unsigned char *regs, const char *value) {
    const uint64_t h = hllHash(value);
    const unsigned int idx = (unsigned int) (h >> (64 - HLL_BITS));
    const uint64_t rest = h << HLL_BITS;
    const unsigned char rank = rest == 0 ? (unsigned char) (64 - HLL_BITS + 1)
                                         : (unsigned char) (__builtin_clzll(rest) + 1);
    if (rank > regs[idx]) {
        regs[idx] = rank;
    }
}

static void hllMerge(unsigned char *into, const unsigned char *from) {
    for (int i = 0; i < HLL_REGISTERS; ++i) {
        if (from[i] > into[i]) {
            into[i] = from[i];
        }
    }
}

static int hllEmpty(const unsigned char *regs) {
    for (int i = 0; i < HLL_REGISTERS; ++i) {
        if (regs[i] != 0) {
            return 0;
        }
    }
    return 1;
}

static double hllCount(const unsigned char *regs) {
    double sum = 0.0;
    int zeros = 0;
    for (int i = 0; i < HLL_REGISTERS; ++i) {
        sum += ldexp(1.0, -regs[i]);
        zeros += regs[i] == 0;
    }
    const double m = HLL_REGISTERS;
    const double estimate = 0.697 * m * m / sum; // alpha for 32 registers
    if (estimate <= 2.5 * m && zeros > 0) {
        return m * log(m / zeros); // linear counting
    }
    return estimate;
}

// The registers of a blob value, or NULL if it isn't a sketch
static const unsigned char *hllValue(sqlite3_value *v) {
    if (sqlite3_value_type(v) != SQLITE_BLOB || sqlite3_value_bytes(v) != HLL_REGISTERS) {
        return NULL;
    }
    return sqlite3_value_blob(v);
}

static void hllUnionFunc(sqlite3_context *ctx, __attribute__((unused)) int argc, sqlite3_value **argv) {
    const unsigned char *a = hllValue(argv[0]);
    const unsigned char *b = hllValue(argv[1]);
    if (a == NULL && b == NULL) {
        sqlite3_result_null(ctx);
        return;
    }
    unsigned char regs[HLL_REGISTERS] = {0};
    if (a != NULL) {
        hllMerge(regs, a);
    }
    if (b != NULL) {
        hllMerge(regs, b);
    }
    sqlite3_result_blob(ctx, regs, HLL_REGISTERS, SQLITE_TRANSIENT);
}

// Aggregate state: a flag (any sketch seen) and the registers
typedef struct {
    int any;
    unsigned char regs[HLL_REGISTERS];
} hll_agg_t;

static void hllMergeStep(sqlite3_context *ctx, __attribute__((unused)) int argc, sqlite3_value **argv) {
    const unsigned char *v = hllValue(argv[0]);
    if (v == NULL) {
        return;
    }
    hll_agg_t *agg = sqlite3_aggregate_context(ctx, sizeof(hll_agg_t));
    if (agg == NULL) {
        sqlite3_result_error_nomem(ctx);
        return;
    }
    agg->any = 1;
    hllMerge(agg->regs, v);
}

static void hllMergeFinal(sqlite3_context *ctx) {
    const hll_agg_t *agg = sqlite3_aggregate_context(ctx, 0);
    if (agg == NULL || !agg->any) {
        sqlite3_result_null(ctx);
        return;
    }
    sqlite3_result_blob(ctx, agg->regs, HLL_REGISTERS, SQLITE_TRANSIENT);
}

static void hllCountFunc(sqlite3_context *ctx, __attribute__((unused)) int argc, sqlite3_value **argv) {
    const unsigned char *v = hllValue(argv[0]);
    sqlite3_result_int64(ctx, v != NULL ? (sqlite3_int64) llround(hllCount(v)) : 0);
}

// Registers the functions on a connection. Returns 0 or -1.
static int hllRegister(sqlite3 *db) {
    const int flags = SQLITE_UTF8 | SQLITE_DETERMINISTIC;
    if (sqlite3_create_function(db, "hll_union", 2, flags, NULL, hllUnionFunc, NULL, NULL) != SQLITE_OK
        || sqlite3_create_function(db, "hll_merge", 1, flags, NULL, NULL, hllMergeStep, hllMergeFinal) != SQLITE_OK
        || sqlite3_create_function(db, "hll_count", 1, flags, NULL, hllCountFunc, NULL, NULL) != SQLITE_OK) {
        return -1;
    }
    return 0;
}
