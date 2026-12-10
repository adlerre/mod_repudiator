/*
* This program is free software; you can use it, redistribute it
 * and / or modify it under the terms of the GNU General Public License
 * (GPL) as published by the Free Software Foundation; either version 3
 * of the License or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program, in a file called gpl.txt or license.txt.
 * If not, write to the Free Software Foundation Inc.,
 * 59 Temple Place - Suite 330, Boston, MA  02111-1307 USA
 */

// Hash table with a fixed capacity in one contiguous memory block, meant to live in shared memory. It contains no
// pointers, so every process can use it at its own mapping address.
//
// - open addressing with linear probing, but only within a window of SHM_TABLE_PROBE_WINDOW slots
// - an entry whose expiry time has passed counts as free: no cleanup run and no tombstones are needed
// - if the window is full, the entry seen least recently is overwritten (eviction), so the memory stays bounded even
//   when flooded with new keys
// - slots are never reset to "never used" (expires == 0), so a lookup may stop at the first such slot: an entry for
//   the key cannot have been placed behind it
//
// Every entry type starts with a shm_entry_t. The caller holds the table mutex while calling shmTableFind() or
// shmTableUpsert() and while it accesses the returned entry.

#include "apr_global_mutex.h"

#define SHM_TABLE_PROBE_WINDOW  16
#define SHM_TABLE_MIN_CAPACITY  16
#define SHM_TABLE_ALIGN         64

typedef struct {
    uint64_t hash;
    time_t lastSeen;
    time_t expires; // 0 = slot never used; < now = expired, i.e. free
} shm_entry_t;

typedef struct {
    size_t capacity; // power of two
    size_t entrySize;
    size_t evictions;
} shm_table_hdr_t;

// Process local handle of a table
typedef struct {
    shm_table_hdr_t *hdr;
    char *slots;
    apr_global_mutex_t *mutex;
} shm_table_t;

typedef int (*shm_match_fn)(const void *entry, const void *key);

#define SHM_TABLE_HDR_SIZE APR_ALIGN(sizeof(shm_table_hdr_t), SHM_TABLE_ALIGN)

// Smallest power of two >= entries (at least SHM_TABLE_MIN_CAPACITY), 0 on overflow.
static size_t shmTableCapacity(const size_t entries) {
    size_t capacity = SHM_TABLE_MIN_CAPACITY;
    while (capacity < entries) {
        if (capacity > SIZE_MAX / 2) {
            return 0;
        }
        capacity *= 2;
    }
    return capacity;
}

// Bytes needed for a table, 0 on overflow.
static apr_size_t shmTableBytes(const size_t capacity, const size_t entrySize) {
    if (capacity == 0 || entrySize > (SIZE_MAX - SHM_TABLE_HDR_SIZE - SHM_TABLE_ALIGN) / capacity) {
        return 0;
    }
    return APR_ALIGN(SHM_TABLE_HDR_SIZE + capacity * entrySize, SHM_TABLE_ALIGN);
}

// Initializes an empty table at base (shmTableBytes(capacity, entrySize) bytes, aligned to SHM_TABLE_ALIGN).
static void shmTableInit(shm_table_t *t, void *base, const size_t capacity, const size_t entrySize) {
    memset(base, 0, shmTableBytes(capacity, entrySize));

    t->hdr = base;
    t->hdr->capacity = capacity;
    t->hdr->entrySize = entrySize;
    t->slots = (char *) base + SHM_TABLE_HDR_SIZE;
}

static apr_status_t shmTableLock(const shm_table_t *t) {
    return t->mutex != NULL ? apr_global_mutex_lock(t->mutex) : APR_EINIT;
}

static void shmTableUnlock(const shm_table_t *t) {
    apr_global_mutex_unlock(t->mutex);
}

static shm_entry_t *shmTableSlot(const shm_table_t *t, const size_t i) {
    return (shm_entry_t *) (t->slots + (i & (t->hdr->capacity - 1)) * t->hdr->entrySize);
}

static size_t shmTableWindow(const shm_table_t *t) {
    return t->hdr->capacity < SHM_TABLE_PROBE_WINDOW ? t->hdr->capacity : SHM_TABLE_PROBE_WINDOW;
}

// Returns the live entry for key or NULL.
static void *shmTableFind(const shm_table_t *t, const uint64_t hash, const void *key, const shm_match_fn match,
                          const time_t now) {
    const size_t window = shmTableWindow(t);

    for (size_t i = 0; i < window; ++i) {
        shm_entry_t *e = shmTableSlot(t, (size_t) hash + i);
        if (e->expires == 0) {
            break;
        }
        if (e->expires >= now && e->hash == hash && match(e, key)) {
            return e;
        }
    }

    return NULL;
}

// Returns the live entry for key. If there is none, a slot is claimed and returned zeroed except for its hash, and
// *created is set: the caller must then initialize the entry including lastSeen and expires.
static void *shmTableUpsert(const shm_table_t *t, const uint64_t hash, const void *key, const shm_match_fn match,
                            const time_t now, int *created) {
    const size_t window = shmTableWindow(t);
    shm_entry_t *freeSlot = NULL;
    shm_entry_t *oldest = NULL;

    *created = 0;

    for (size_t i = 0; i < window; ++i) {
        shm_entry_t *e = shmTableSlot(t, (size_t) hash + i);

        if (e->expires == 0 || e->expires < now) {
            if (freeSlot == NULL) {
                freeSlot = e;
            }
            if (e->expires == 0) {
                break;
            }
            continue;
        }

        if (e->hash == hash && match(e, key)) {
            return e;
        }

        if (oldest == NULL || e->lastSeen < oldest->lastSeen) {
            oldest = e;
        }
    }

    shm_entry_t *target = freeSlot;
    if (target == NULL) {
        target = oldest;
        t->hdr->evictions++;
    }

    memset(target, 0, t->hdr->entrySize);
    target->hash = hash;
    *created = 1;

    return target;
}
