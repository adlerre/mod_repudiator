// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Top list with bounded memory (Space-Saving, Metwally et al. 2005): at most capacity counters. A new key that finds
// all counters taken replaces the smallest one and inherits its count as error, so a count is at most error too high.
// Every key whose real count exceeds total / capacity is in the list.

#define TOPK_KEY_SIZE               256

typedef struct {
    double count;
    double error;  // the count may be this much too high
    double acted;  // part of count that the module acted on (not exact for replaced counters)
    double ok;     // part of count passed on and answered with 2xx or 304 (likewise)
    double fail;   // part of count passed on and answered with 4xx (likewise)
    int heapPos;
    int spread;    // ips holds the distinct client addresses
    unsigned char ips[HLL_REGISTERS];
    char key[TOPK_KEY_SIZE];
} topk_counter_t;

typedef struct {
    apr_hash_t *index;      // key -> counter
    topk_counter_t *counters;
    topk_counter_t **heap;  // min-heap by count
    int size;
    int capacity;
} topk_t;

static void topkInit(topk_t *t, apr_pool_t *p, const int capacity) {
    t->index = apr_hash_make(p);
    t->counters = apr_palloc(p, sizeof(topk_counter_t) * (size_t) capacity);
    t->heap = apr_palloc(p, sizeof(topk_counter_t *) * (size_t) capacity);
    t->size = 0;
    t->capacity = capacity;
}

static void topkSwap(topk_t *t, const int a, const int b) {
    topk_counter_t *c = t->heap[a];
    t->heap[a] = t->heap[b];
    t->heap[b] = c;
    t->heap[a]->heapPos = a;
    t->heap[b]->heapPos = b;
}

static void topkSiftUp(topk_t *t, int i) {
    while (i > 0) {
        const int parent = (i - 1) / 2;
        if (t->heap[parent]->count <= t->heap[i]->count) {
            break;
        }
        topkSwap(t, i, parent);
        i = parent;
    }
}

static void topkSiftDown(topk_t *t, int i) {
    for (;;) {
        const int l = 2 * i + 1;
        const int r = l + 1;
        int min = i;
        if (l < t->size && t->heap[l]->count < t->heap[min]->count) {
            min = l;
        }
        if (r < t->size && t->heap[r]->count < t->heap[min]->count) {
            min = r;
        }
        if (min == i) {
            break;
        }
        topkSwap(t, i, min);
        i = min;
    }
}

// What an event adds to a counter besides its weight
typedef struct {
    int acted;      // the module acted on the event
    int ok;         // passed on, answered with 2xx or 304
    int fail;       // passed on, answered with 4xx
    const char *ip; // client address for the spread, or NULL
} topk_event_t;

static void topkCount(topk_counter_t *c, const double weight, const topk_event_t *ev) {
    c->acted += ev->acted ? weight : 0.0;
    c->ok += ev->ok ? weight : 0.0;
    c->fail += ev->fail ? weight : 0.0;
    if (ev->ip != NULL) {
        hllAdd(c->ips, ev->ip);
        c->spread = 1;
    }
}

// Counts key with weight
static void topkAdd(topk_t *t, const char *key, const double weight, const topk_event_t *ev) {
    size_t len = strlen(key);
    if (len >= TOPK_KEY_SIZE) {
        len = TOPK_KEY_SIZE - 1;
    }

    topk_counter_t *c = apr_hash_get(t->index, key, (apr_ssize_t) len);
    if (c != NULL) {
        c->count += weight;
        topkCount(c, weight, ev);
        topkSiftDown(t, c->heapPos);
        return;
    }

    const int replace = t->size == t->capacity;
    if (!replace) {
        c = &t->counters[t->size];
        c->count = weight;
        c->error = 0.0;
        c->heapPos = t->size;
        t->heap[t->size++] = c;
    } else {
        // Replace the smallest counter
        c = t->heap[0];
        apr_hash_set(t->index, c->key, (apr_ssize_t) strlen(c->key), NULL);
        c->error = c->count;
        c->count += weight;
    }
    c->acted = c->ok = c->fail = 0.0;
    c->spread = 0;
    memset(c->ips, 0, sizeof(c->ips));
    topkCount(c, weight, ev);
    memcpy(c->key, key, len);
    c->key[len] = '\0';
    apr_hash_set(t->index, c->key, (apr_ssize_t) len, c);
    if (replace) {
        topkSiftDown(t, 0);
    } else {
        topkSiftUp(t, c->heapPos);
    }
}

static int topkCompare(const void *a, const void *b) {
    const double ca = (*(topk_counter_t *const *) a)->count;
    const double cb = (*(topk_counter_t *const *) b)->count;
    return ca < cb ? 1 : ca > cb ? -1 : 0;
}

static int topkCompareFail(const void *a, const void *b) {
    const double ca = (*(topk_counter_t *const *) a)->fail;
    const double cb = (*(topk_counter_t *const *) b)->fail;
    return ca < cb ? 1 : ca > cb ? -1 : 0;
}

static int topkCompareActed(const void *a, const void *b) {
    const double ca = (*(topk_counter_t *const *) a)->acted;
    const double cb = (*(topk_counter_t *const *) b)->acted;
    return ca < cb ? 1 : ca > cb ? -1 : 0;
}

// Sorts the counters by count, largest first, into out (capacity entries). Returns the number of counters.
static int topkSorted(const topk_t *t, topk_counter_t **out) {
    memcpy(out, t->heap, sizeof(topk_counter_t *) * (size_t) t->size);
    qsort(out, (size_t) t->size, sizeof(topk_counter_t *), topkCompare);
    return t->size;
}
