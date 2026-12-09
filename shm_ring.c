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

// Bounded queue with a fixed number of fixed-size slots in one contiguous memory block, meant to live in shared
// memory: many producers (the child processes and their threads), one consumer (the daemon). Lock-free after Dmitry
// Vyukov's bounded MPMC queue; it contains no pointers, so every process can use it at its own mapping address.
//
// - a producer claims a position with a compare-and-swap on the tail, copies its data into the slot and publishes it
//   by storing the slot's sequence number; it never waits: if the ring is full, the data is dropped and counted
// - the single consumer reads the slot at the head once its sequence number shows it published, then releases the
//   slot for the next round of the ring
// - positions are 64-bit counters and never wrap in practice
//
// A producer that dies between claiming and publishing a slot leaves it claimed forever and blocks the consumer at
// that position; the consumer can skip such a slot after a timeout with shmRingSkip().

#define SHM_RING_MIN_CAPACITY   16
#define SHM_RING_ALIGN          64

typedef struct {
    uint64_t capacity; // power of two
    uint64_t slotSize; // payload bytes per slot
    char pad0[SHM_RING_ALIGN - 2 * sizeof(uint64_t)];
    uint64_t tail; // next position to claim, written by the producers
    uint64_t dropped; // data dropped because the ring was full
    char pad1[SHM_RING_ALIGN - 2 * sizeof(uint64_t)];
    uint64_t head; // next position to read, written by the consumer only
    char pad2[SHM_RING_ALIGN - sizeof(uint64_t)];
} shm_ring_hdr_t;

// Every slot starts with its sequence number, followed by the payload
typedef struct {
    uint64_t seq;
} shm_ring_slot_t;

// Process local handle of a ring
typedef struct {
    shm_ring_hdr_t *hdr;
    char *slots;
    size_t stride; // bytes per slot including the sequence number
} shm_ring_t;

#define SHM_RING_HDR_SIZE APR_ALIGN(sizeof(shm_ring_hdr_t), SHM_RING_ALIGN)

static size_t shmRingStride(const size_t slotSize) {
    return APR_ALIGN(sizeof(shm_ring_slot_t) + slotSize, 8);
}

// Smallest power of two >= slots (at least SHM_RING_MIN_CAPACITY), 0 on overflow.
static size_t shmRingCapacity(const size_t slots) {
    size_t capacity = SHM_RING_MIN_CAPACITY;
    while (capacity < slots) {
        if (capacity > SIZE_MAX / 2) {
            return 0;
        }
        capacity *= 2;
    }
    return capacity;
}

// Bytes needed for a ring, 0 on overflow.
static apr_size_t shmRingBytes(const size_t capacity, const size_t slotSize) {
    const size_t stride = shmRingStride(slotSize);
    if (capacity == 0 || stride > (SIZE_MAX - SHM_RING_HDR_SIZE - SHM_RING_ALIGN) / capacity) {
        return 0;
    }
    return APR_ALIGN(SHM_RING_HDR_SIZE + capacity * stride, SHM_RING_ALIGN);
}

static shm_ring_slot_t *shmRingSlot(const shm_ring_t *r, const uint64_t pos) {
    return (shm_ring_slot_t *) (r->slots + (size_t) (pos & (r->hdr->capacity - 1)) * r->stride);
}

// Initializes an empty ring at base (shmRingBytes(capacity, slotSize) bytes, aligned to SHM_RING_ALIGN).
static void shmRingInit(shm_ring_t *r, void *base, const size_t capacity, const size_t slotSize) {
    memset(base, 0, shmRingBytes(capacity, slotSize));

    r->hdr = base;
    r->hdr->capacity = capacity;
    r->hdr->slotSize = slotSize;
    r->slots = (char *) base + SHM_RING_HDR_SIZE;
    r->stride = shmRingStride(slotSize);

    // Slot i is free for the producer that claims position i
    for (uint64_t i = 0; i < capacity; ++i) {
        shmRingSlot(r, i)->seq = i;
    }
}

// Appends len bytes (at most the slot size; the rest of the slot is zeroed). Returns 0, or -1 if the ring is full (the
// data is dropped and counted).
static int shmRingPush(const shm_ring_t *r, const void *data, const size_t len) {
    if (len > r->hdr->slotSize) {
        return -1;
    }

    uint64_t pos = __atomic_load_n(&r->hdr->tail, __ATOMIC_RELAXED);
    for (;;) {
        shm_ring_slot_t *slot = shmRingSlot(r, pos);
        const uint64_t seq = __atomic_load_n(&slot->seq, __ATOMIC_ACQUIRE);
        const int64_t diff = (int64_t) (seq - pos);

        if (diff == 0) {
            // Free for this position: claim it (on failure pos holds the current tail)
            if (__atomic_compare_exchange_n(&r->hdr->tail, &pos, pos + 1, 1, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                char *payload = (char *) (slot + 1);
                memcpy(payload, data, len);
                memset(payload + len, 0, r->hdr->slotSize - len);
                __atomic_store_n(&slot->seq, pos + 1, __ATOMIC_RELEASE);
                return 0;
            }
        } else if (diff < 0) {
            // The consumer has not released this slot yet: the ring is full
            __atomic_fetch_add(&r->hdr->dropped, 1, __ATOMIC_RELAXED);
            return -1;
        } else {
            // Another producer claimed this position in the meantime
            pos = __atomic_load_n(&r->hdr->tail, __ATOMIC_RELAXED);
        }
    }
}

// Takes the oldest published entry and copies its slot into out (slot size bytes). Consumer only. Returns 1 if an
// entry was taken, 0 if the ring is empty, -1 if the next slot is claimed but not yet published.
static int shmRingPop(const shm_ring_t *r, void *out) {
    const uint64_t pos = r->hdr->head;
    shm_ring_slot_t *slot = shmRingSlot(r, pos);
    const uint64_t seq = __atomic_load_n(&slot->seq, __ATOMIC_ACQUIRE);

    if (seq != pos + 1) {
        return __atomic_load_n(&r->hdr->tail, __ATOMIC_RELAXED) == pos ? 0 : -1;
    }

    memcpy(out, slot + 1, r->hdr->slotSize);
    __atomic_store_n(&slot->seq, pos + r->hdr->capacity, __ATOMIC_RELEASE);
    __atomic_store_n(&r->hdr->head, pos + 1, __ATOMIC_RELAXED);

    return 1;
}

// Skips the slot at the head that was claimed but never published (its producer died). Consumer only, and only after
// shmRingPop() returned -1 for the same position for a while: a producer that is merely slow would otherwise publish
// into a slot that is already in use for the next round.
static void shmRingSkip(const shm_ring_t *r) {
    const uint64_t pos = r->hdr->head;
    __atomic_store_n(&shmRingSlot(r, pos)->seq, pos + r->hdr->capacity, __ATOMIC_RELEASE);
    __atomic_store_n(&r->hdr->head, pos + 1, __ATOMIC_RELAXED);
}

// Position of the head, to detect that the consumer is stuck at the same slot.
static uint64_t shmRingHead(const shm_ring_t *r) {
    return r->hdr->head;
}

static uint64_t shmRingDropped(const shm_ring_t *r) {
    return __atomic_load_n(&r->hdr->dropped, __ATOMIC_RELAXED);
}
