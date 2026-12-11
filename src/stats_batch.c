// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Signed batch of the statistics export, shared by the module (repudiatord) and repudiator-statd. Needs hmac.c.
//
// A batch is a header, the node name, the payload and an HMAC:
//
//   offset  size  field
//        0     4  magic "RPSB"
//        4     1  version (1)
//        5     1  flags (0)
//        6     2  length of the node name (1 to 255)
//        8     8  epoch: start of the sending daemon in microseconds since 1970
//       16     8  sequence number within the epoch, starting at 1
//       24     4  number of events in the payload
//       28     4  length of the payload (at most STATS_BATCH_MAX_PAYLOAD)
//       32     n  node name
//     32+n     m  payload: the events as JSON lines, each ending with '\n'
//   32+n+m    32  HMAC-SHA256(secret of the node, bytes 0 to 32+n+m)
//
// Numbers are big-endian. The receiver takes the secret by the node name and accepts a batch only if (epoch, seq) is
// greater than the last one of the node, so a recorded batch can't be sent again.

#include <stdint.h>
#include <string.h>

#define STATS_BATCH_MAGIC           "RPSB"
#define STATS_BATCH_VERSION         1
#define STATS_BATCH_HEADER          32
#define STATS_BATCH_MAC             32
#define STATS_BATCH_MAX_NODE        255
#define STATS_BATCH_MAX_PAYLOAD     (1024 * 1024)
#define STATS_BATCH_MAX             (STATS_BATCH_HEADER + STATS_BATCH_MAX_NODE + STATS_BATCH_MAX_PAYLOAD + STATS_BATCH_MAC)

typedef struct {
    uint64_t epoch;
    uint64_t seq;
    uint32_t count;
    uint32_t payloadLen;
    uint16_t nodeLen;
} stats_batch_t;

static void batchPut16(unsigned char *p, const uint16_t v) {
    p[0] = (unsigned char) (v >> 8);
    p[1] = (unsigned char) v;
}

static void batchPut32(unsigned char *p, const uint32_t v) {
    for (int i = 0; i < 4; ++i) {
        p[i] = (unsigned char) (v >> (24 - 8 * i));
    }
}

static void batchPut64(unsigned char *p, const uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = (unsigned char) (v >> (56 - 8 * i));
    }
}

static uint16_t batchGet16(const unsigned char *p) {
    return (uint16_t) ((p[0] << 8) | p[1]);
}

static uint32_t batchGet32(const unsigned char *p) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

static uint64_t batchGet64(const unsigned char *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

// Bytes of the whole batch
static size_t batchLength(const stats_batch_t *b) {
    return STATS_BATCH_HEADER + b->nodeLen + b->payloadLen + STATS_BATCH_MAC;
}

static void batchWriteHeader(unsigned char *p, const stats_batch_t *b) {
    memcpy(p, STATS_BATCH_MAGIC, 4);
    p[4] = STATS_BATCH_VERSION;
    p[5] = 0;
    batchPut16(p + 6, b->nodeLen);
    batchPut64(p + 8, b->epoch);
    batchPut64(p + 16, b->seq);
    batchPut32(p + 24, b->count);
    batchPut32(p + 28, b->payloadLen);
}

// Reads the header of STATS_BATCH_HEADER bytes. Returns 0 if it is valid, -1 if not (wrong magic or version, lengths
// out of range).
static int batchReadHeader(const unsigned char *p, stats_batch_t *b) {
    if (memcmp(p, STATS_BATCH_MAGIC, 4) != 0 || p[4] != STATS_BATCH_VERSION) {
        return -1;
    }
    b->nodeLen = batchGet16(p + 6);
    b->epoch = batchGet64(p + 8);
    b->seq = batchGet64(p + 16);
    b->count = batchGet32(p + 24);
    b->payloadLen = batchGet32(p + 28);

    return b->nodeLen >= 1 && b->nodeLen <= STATS_BATCH_MAX_NODE && b->payloadLen <= STATS_BATCH_MAX_PAYLOAD ? 0 : -1;
}

// Writes the HMAC behind a batch whose header, node and payload are in p
static void batchSign(unsigned char *p, const stats_batch_t *b, const char *secret) {
    const size_t signedLen = STATS_BATCH_HEADER + b->nodeLen + b->payloadLen;
    hmacSha256((const unsigned char *) secret, strlen(secret), p, signedLen, p + signedLen);
}

// Checks the HMAC of a complete batch
__attribute__((unused)) static int batchVerify(const unsigned char *p, const stats_batch_t *b, const char *secret) {
    const size_t signedLen = STATS_BATCH_HEADER + b->nodeLen + b->payloadLen;
    unsigned char mac[STATS_BATCH_MAC];
    hmacSha256((const unsigned char *) secret, strlen(secret), p, signedLen, mac);
    return constTimeEquals((const char *) mac, (const char *) p + signedLen, STATS_BATCH_MAC);
}
