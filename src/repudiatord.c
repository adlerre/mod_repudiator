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

// Reputation exchange between proxy servers (peers) and the daemon process repudiatord that carries it out.
//
// The request path never does network I/O: the children put the addresses of clients worth sharing into a lock-free
// ring in shared memory (the outbox) and read what the peers reported from the peer table. One daemon process per host,
// forked by the httpd parent, drains the outbox, reads the current values of those clients, sends them to the peers in
// HMAC signed UDP packets and stores the packets of the peers in the peer table.
//
// Verdict mode: every node sends its own reputation of a client (never data it received, so there is no echo). The
// receiving node uses the worse of its own reputation and the weighted worst reputation reported by the peers.
//
// Counters mode: every node sends the counters of each client with at least RepudiatorPeerMinCount requests in its scan
// window, whatever its state: requests, average content reputation, status, abuse and backend time; and the request
// counts of the networks and ASNs of its clients that reach RepudiatorPeerMinCount. The receiving node adds the
// weighted counters of the peers to its own, as if it had seen their requests itself; so a client (or a network or ASN)
// spreading its requests over the nodes is judged by all of them. Again only own values are sent, never received ones.
// With tokens, each node also sends the requests it admitted per token since its last send and its requests in
// progress; the receiving nodes take them from their bucket and add them to the concurrency, so the limits of a token
// apply to the cluster (roughly: lost packets let more requests through, never fewer).
//
// Emergency mode (RepudiatorEmergencyRate, independent of the mode): the children count the requests they check and
// the connections they reject early, the daemon turns that into a rate once per second and sends it to the peers in a
// status packet. Each node adds the rates of the peers to its own and decides itself: it enters the emergency mode when
// the average of the last EMERGENCY_WINDOW seconds reaches the threshold, and leaves it when the rate stayed below
// EMERGENCY_EXIT_RATIO of the threshold for EMERGENCY_HOLD seconds. The flag in the status packet is information only.
//
// Included by mod_repudiator.c after the state store; uses its types and functions.

#include <signal.h>
#include <sys/wait.h>

#include "apr_hash.h"
#include "apr_poll.h"
#include "apr_signal.h"
#include "ap_mpm.h"
#include "mpm_common.h"

// PEER_MAX (peers per node, also the slots per peer table entry) is defined in mod_repudiator.c
#define PEER_PACKET_MAX             1200   // bytes, stays below common path MTUs
#define PEER_HEADER_SIZE            32
#define PEER_ENTRY_SIZE             40
#define PEER_MAC_SIZE               32
#define PEER_ENTRIES_PER_PACKET     ((PEER_PACKET_MAX - PEER_HEADER_SIZE - PEER_MAC_SIZE) / PEER_ENTRY_SIZE)
#define PEER_VERSION                1
#define PEER_TYPE_VERDICT           1
#define PEER_TYPE_COUNTERS          2
#define PEER_TYPE_STATUS            3      // request rate of the node (emergency mode), accepted in both modes
#define PEER_KIND_IP                1
#define PEER_KIND_NET               2
#define PEER_KIND_ASN               3
#define PEER_KIND_TOKEN             4
#define PEER_KIND_STATUS            5
#define PEER_FLAG_POW_PASSED        0x04   // bits 0-1: verdict (REP_OK, REP_WARN, REP_BLOCK)
#define PEER_FLAG_EMERGENCY         0x08   // status entry: the sender is in the emergency mode
#define PEER_MAX_CLOCK_SKEW         30     // seconds a packet may be older or newer than the local clock
#define PEER_CLOCK_LOG_INTERVAL     3600   // seconds between two log messages about the clock of the same peer
#define PEER_SCALE                  1000.0 // reputation values are sent as integers of a thousandth
#define PEER_MIN_SECRET             32
#define PEER_RECV_PER_LOOP          256    // packets received per loop iteration before the next flush check

#define DEFAULT_PEER_INTERVAL       500    // milliseconds
#define DEFAULT_PEER_WEIGHT         1.0
#define DEFAULT_PEER_MIN_COUNT      5
#define DEFAULT_PEER_MAX_PACKETS    64

#define EMERGENCY_WINDOW            5      // seconds averaged to enter the emergency mode
#define EMERGENCY_HOLD              60     // seconds the rate must stay low to leave it
#define EMERGENCY_EXIT_RATIO        0.8    // of the threshold
#define EMERGENCY_RATE_TTL          3      // seconds the rate of a peer counts without a new status packet

// The children stop filling the outbox when the daemon has not updated its heartbeat for this many seconds
#define DAEMON_HEARTBEAT_TIMEOUT    5
// Seconds the daemon waits for a producer that claimed an outbox slot without publishing it before skipping the slot
#define OUTBOX_STUCK_TIMEOUT        2
// Seconds the parent waits for the daemon to exit on SIGTERM before it is killed
#define DAEMON_STOP_TIMEOUT         3

// --------------------------------------------------------------------------------------------------------------------
// Configuration (global only, reset in pre_config)
// --------------------------------------------------------------------------------------------------------------------

typedef struct {
    apr_sockaddr_t *listen;
    apr_sockaddr_t *peers[PEER_MAX];
    int numPeers;
    const char *secret;
    long interval; // milliseconds
    double weight;
    long minCount;
    long maxPackets;
    int counters; // RepudiatorPeerMode counters
    long emergencyRate; // RepudiatorEmergencyRate, requests per second of all nodes, 0 = off
} peer_config_t;

static peer_config_t repudiator_peer;

static void resetPeerConfig(void) {
    memset(&repudiator_peer, 0, sizeof(repudiator_peer));
    repudiator_peer.interval = DEFAULT_PEER_INTERVAL;
    repudiator_peer.weight = DEFAULT_PEER_WEIGHT;
    repudiator_peer.minCount = DEFAULT_PEER_MIN_COUNT;
    repudiator_peer.maxPackets = DEFAULT_PEER_MAX_PACKETS;
}

static int peersEnabled(void) {
    return repudiator_peer.numPeers > 0;
}

static int peerCountersMode(void) {
    return peersEnabled() && repudiator_peer.counters;
}

static int emergencyEnabled(void) {
    return repudiator_peer.emergencyRate > 0;
}

// The daemon runs for the peer exchange, the statistics export, the emergency mode, the revocation list of
// repudiator-tokend or any of them together
static int daemonEnabled(void) {
    return peersEnabled() || exportEnabled() || emergencyEnabled() || tokenRevokeUrlEnabled();
}

// --------------------------------------------------------------------------------------------------------------------
// Shared state: daemon header, outbox and peer table (peers only), counters and event ring (statistics export only)
// --------------------------------------------------------------------------------------------------------------------

// Written by the daemon, read by the children and the statistics handler (declared in mod_repudiator.c)
typedef struct daemon_hdr_s {
    time_t heartbeat; // last loop iteration of the daemon, 0 = not running
    uint64_t packetsSent;
    uint64_t packetsReceived;
    uint64_t packetsRejected;
    uint64_t sendErrors;
    uint64_t entriesSent;
    uint64_t entriesReceived;
    // Packets of the other mode (RepudiatorPeerMode differs between the nodes), also counted as rejected
    uint64_t packetsWrongMode;
    // Emergency mode: requests counted by the children, rates and state set by the daemon
    uint64_t emergencyRequests;
    uint32_t localRate; // requests per second of this node
    uint32_t totalRate; // requests per second of this node and its peers
    int emergency; // the emergency mode is active
    time_t emergencySince; // start of the current or last emergency mode, 0 = never
    uint64_t emergencies; // times the emergency mode started
} daemon_hdr_t;

// Report of one peer about a client. Verdict mode fills reputation, abuse and flags; counters mode all but reputation.
typedef struct {
    time_t expires; // 0 = empty
    int32_t reputation; // the peer's own reputation of the client, in thousandths
    int32_t abuse; // the peer's abuse reputation of the client, in thousandths
    uint32_t count; // requests within the peer's scan window
    int32_t content; // the peer's average content reputation (ip, asn, ua, uri, country), in thousandths
    int32_t status; // the peer's status reputation, in thousandths
    uint16_t backendSeconds; // seconds the peer's backends took for the client
    uint8_t flags; // verdict and PEER_FLAG_POW_PASSED
} peer_slot_t;

// Weighted sums of the counters the peers reported about a client (counters mode)
typedef struct {
    double nwCount; // requests of the client's network
    double asnCount; // requests of the client's ASN
    double count;
    double content; // sum of the content reputation (average x count)
    double status;
    double abuse;
    double backendSeconds;
} peer_counters_t;

// Reports of all peers about one client, network (counters mode) or ASN (counters mode)
typedef struct {
    shm_entry_t e;
    uint8_t kind; // PEER_KIND_*
    ip_node_t addr; // client address, or network address and mask
    uint32_t asn;
    peer_slot_t slots[PEER_MAX];
} peer_node_t;

// Lookup key of the peer table
typedef struct {
    uint8_t kind;
    const ip_node_t *addr; // client (IP) or any address of the network with its mask (NET)
    uint32_t asn;
} peer_key_t;

static apr_size_t daemonHdrBytes(void) {
    return APR_ALIGN(sizeof(daemon_hdr_t), SHM_TABLE_ALIGN);
}

static size_t outboxCapacity(void) {
    return shmRingCapacity(repudiator_max_entries / OUTBOX_ENTRIES_DIVISOR);
}

static size_t peerTableCapacity(void) {
    return shmTableCapacity(repudiator_max_entries / PEER_ENTRIES_DIVISOR);
}

// Bytes of the shared memory needed for the peer exchange, 0 if it is disabled or on overflow
static apr_size_t peerStateBytes(void) {
    if (!peersEnabled()) {
        return 0;
    }

    const apr_size_t outbox = shmRingBytes(outboxCapacity(), sizeof(ip_node_t));
    const apr_size_t table = shmTableBytes(peerTableCapacity(), sizeof(peer_node_t));
    if (outbox == 0 || table == 0) {
        return 0;
    }
    return outbox + table;
}

// Bytes of the shared memory needed for the daemon, 0 if it is disabled or on overflow
static apr_size_t daemonStateBytes(void) {
    if (!daemonEnabled()) {
        return 0;
    }

    const apr_size_t peers = peerStateBytes();
    const apr_size_t stats = statsStateBytes();
    if ((peersEnabled() && peers == 0) || (exportEnabled() && stats == 0)) {
        return 0;
    }
    return daemonHdrBytes() + peers + stats;
}

// Lays out the daemon header, the outbox and the peer table, the counters and the event ring at base
// (daemonStateBytes() bytes)
static void daemonStateInit(char *base) {
    repudiator_state.daemon = (daemon_hdr_t *) base;
    memset(repudiator_state.daemon, 0, sizeof(daemon_hdr_t));
    base += daemonHdrBytes();

    if (peersEnabled()) {
        shmRingInit(&repudiator_state.outbox, base, outboxCapacity(), sizeof(ip_node_t));
        base += shmRingBytes(outboxCapacity(), sizeof(ip_node_t));

        shmTableInit(&repudiator_state.peers, base, peerTableCapacity(), sizeof(peer_node_t));
        base += shmTableBytes(peerTableCapacity(), sizeof(peer_node_t));
    }

    if (exportEnabled()) {
        statsStateInit(base);
    }
}

static int daemonAlive(const time_t now) {
    const daemon_hdr_t *d = repudiator_state.daemon;
    return d != NULL && now - __atomic_load_n(&d->heartbeat, __ATOMIC_RELAXED) <= DAEMON_HEARTBEAT_TIMEOUT;
}

// Process local: has this child already logged that the daemon is not running?
static int repudiator_daemon_down_logged = 0;

// Is the emergency mode active? Not while the daemon is down: without its rates nobody could end it.
static int emergencyActive(void) {
    const daemon_hdr_t *d = repudiator_state.daemon;
    return emergencyEnabled() && d != NULL && __atomic_load_n(&d->emergency, __ATOMIC_RELAXED)
           && daemonAlive(stateNow());
}

// Counts a request (or an early rejected connection) for the rate of the emergency mode. Lock-free.
static void countEmergencyRequest(void) {
    daemon_hdr_t *d = repudiator_state.daemon;
    if (emergencyEnabled() && d != NULL) {
        __atomic_fetch_add(&d->emergencyRequests, 1, __ATOMIC_RELAXED);
    }
}

// Queues ip for the next flush of the daemon. Lock-free; drops (and counts) when the outbox is full or the daemon is not
// running, so the request path never waits.
static void markDirty(const ip_node_t *ip) {
    if (!peersEnabled() || repudiator_state.daemon == NULL) {
        return;
    }

    if (!daemonAlive(stateNow())) {
        // Still starting up: drop silently
        if (__atomic_load_n(&repudiator_state.daemon->heartbeat, __ATOMIC_RELAXED) == 0) {
            return;
        }
        if (!repudiator_daemon_down_logged) {
            repudiator_daemon_down_logged = 1;
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                         "repudiatord not running, reputation is not shared with the peers");
        }
        return;
    }
    repudiator_daemon_down_logged = 0;

    shmRingPush(&repudiator_state.outbox, ip, sizeof(*ip));
}

// Is the reputation worth sharing (or, if it was shared before, worth clearing at the peers)?
static int shareworthy(const repudiator_config_t *cfg, const req_node_t *req) {
    // Counters mode: every client from MinCount on (distributed clients look harmless on each node), and abuse
    // penalties of clients that never finish a request (Slowloris)
    if (repudiator_peer.counters) {
        return req->count >= (size_t) repudiator_peer.minCount || req->abuseReputation != 0.0;
    }
    return req->count >= (size_t) repudiator_peer.minCount
           && (reputationState(cfg, req->ownReputation) != REP_OK || inPOWRange(cfg, req->ownReputation)
               || req->abuseReputation != 0.0);
}

// Is a worse than b in the direction of the thresholds of cfg?
static int worseReputation(const repudiator_config_t *cfg, const double a, const double b) {
    return cfg->blockReputation < cfg->warnReputation ? a < b : a > b;
}

static uint64_t hashPeerKey(const peer_key_t *k) {
    switch (k->kind) {
        case PEER_KIND_NET:
            return hashNetworkKey(k->addr) ^ 0x9e3779b97f4a7c15ULL;
        case PEER_KIND_ASN:
            return hashASNKey(k->asn) ^ 0xc2b2ae3d27d4eb4fULL;
        default:
            return hashRequestKey(k->addr);
    }
}

static int sameMask(const ip_node_t *a, const ip_node_t *b) {
    return a->family == AF_INET
               ? a->mask.v4.s_addr == b->mask.v4.s_addr
               : memcmp(&a->mask.v6, &b->mask.v6, sizeof(a->mask.v6)) == 0;
}

static int matchPeer(const void *elem, const void *key) {
    const peer_node_t *node = elem;
    const peer_key_t *k = key;
    if (node->kind != k->kind) {
        return 0;
    }
    switch (k->kind) {
        case PEER_KIND_NET:
            return node->addr.family == k->addr->family && sameMask(&node->addr, k->addr)
                   && isInRange(&node->addr, k->addr);
        case PEER_KIND_ASN:
            return node->asn == k->asn;
        default:
            return sameIP(&node->addr, k->addr);
    }
}

static peer_key_t ipKey(const ip_node_t *ip) {
    const peer_key_t k = {PEER_KIND_IP, ip, 0};
    return k;
}

// Combines the own reputation of ip with the reports of the peers: the worse of the own value and the weighted worst
// value of the peers. If the client passed the POW challenge on this node, only the abuse reputation of the peers
// counts (like the local content based parts, the POW resets their content based reputation).
static double peerReputation(const repudiator_config_t *cfg, const ip_node_t *ip, const double own,
                             const int powPassed) {
    if (!peersEnabled() || repudiator_state.daemon == NULL) {
        return own;
    }

    const shm_table_t *t = &repudiator_state.peers;
    if (shmTableLock(t) != APR_SUCCESS) {
        return own;
    }

    const time_t now = stateNow();
    int found = 0;
    double worst = 0.0;

    const peer_key_t key = ipKey(ip);
    const peer_node_t *node = shmTableFind(t, hashPeerKey(&key), &key, matchPeer, now);
    if (node != NULL) {
        for (int i = 0; i < PEER_MAX; ++i) {
            const peer_slot_t *slot = &node->slots[i];
            if (slot->expires < now) {
                continue;
            }
            const double value = (double) (powPassed ? slot->abuse : slot->reputation) / PEER_SCALE;
            if (!found || worseReputation(cfg, value, worst)) {
                worst = value;
                found = 1;
            }
        }
    }

    shmTableUnlock(t);

    if (!found) {
        return own;
    }

    const double weighted = repudiator_peer.weight * worst;
    return worseReputation(cfg, weighted, own) ? weighted : own;
}

// Is the mask of addr the full address length (a network of a single address)?
static int isHostMask(const ip_node_t *addr) {
    static const unsigned char full[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                           0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    return addr->family == AF_INET ? addr->mask.v4.s_addr == 0xffffffffU
                                   : memcmp(&addr->mask.v6, full, sizeof(full)) == 0;
}

// Sum of the request counts the peers reported for a network or an ASN; t must be locked
static double peerKindCount(const shm_table_t *t, const peer_key_t *key, const time_t now, int *found) {
    double count = 0.0;
    const peer_node_t *node = shmTableFind(t, hashPeerKey(key), key, matchPeer, now);
    if (node != NULL) {
        for (int i = 0; i < PEER_MAX; ++i) {
            if (node->slots[i].expires >= now) {
                count += (double) node->slots[i].count;
                *found = 1;
            }
        }
    }
    return count;
}

// Sums up the counters the peers reported about the client req (address ip), its network and its ASN, weighted with
// RepudiatorPeerWeight (counters mode). Returns 0 if there are none.
static int peerCounters(const ip_node_t *ip, const req_node_t *req, peer_counters_t *out) {
    memset(out, 0, sizeof(*out));
    if (!peerCountersMode() || repudiator_state.daemon == NULL) {
        return 0;
    }

    const shm_table_t *t = &repudiator_state.peers;
    if (shmTableLock(t) != APR_SUCCESS) {
        return 0;
    }

    const time_t now = stateNow();
    int found = 0;
    const peer_key_t key = ipKey(ip);
    const peer_node_t *node = shmTableFind(t, hashPeerKey(&key), &key, matchPeer, now);
    if (node != NULL) {
        for (int i = 0; i < PEER_MAX; ++i) {
            const peer_slot_t *slot = &node->slots[i];
            if (slot->expires < now) {
                continue;
            }
            out->count += (double) slot->count;
            out->content += (double) slot->content / PEER_SCALE * (double) slot->count;
            out->status += (double) slot->status / PEER_SCALE;
            out->abuse += (double) slot->abuse / PEER_SCALE;
            out->backendSeconds += (double) slot->backendSeconds;
            found = 1;
        }
    }

    // The network as the MaxMind lookup gave it (req->addr carries the mask), and the ASN. A network of a single
    // address (not in the database) is not sent: its count is the one of the client.
    if (isHostMask(&req->addr)) {
        out->nwCount = out->count;
    } else {
        const peer_key_t nwKey = {PEER_KIND_NET, &req->addr, 0};
        out->nwCount = peerKindCount(t, &nwKey, now, &found);
    }
    if (req->asn != 0) {
        const peer_key_t asnKey = {PEER_KIND_ASN, NULL, req->asn};
        out->asnCount = peerKindCount(t, &asnKey, now, &found);
    }

    shmTableUnlock(t);

    const double w = repudiator_peer.weight;
    out->nwCount *= w;
    out->asnCount *= w;
    out->count *= w;
    out->content *= w;
    out->status *= w;
    out->abuse *= w;
    out->backendSeconds *= w;
    return found;
}

// The reputation of a client with the counters of the peers added to its own (counters mode): as calcReputation and
// the formula of accessChecker, with requests, content, status and abuse reputation, backend time and the requests of
// the client's network and ASN of all nodes. If
// the client passed the POW challenge on this node, the content and status reputation of the peers is left out (the
// POW resets the local ones as well). *peers is set if any peer reported the client.
static double peerCountersReputation(const repudiator_config_t *cfg, const ip_node_t *ip, const req_node_t *req,
                                     const double damp, const double statusDamp, const int powPassed, int *peers) {
    peer_counters_t pc;
    *peers = peerCounters(ip, req, &pc);

    const double count = (double) req->count + pc.count;
    const double content = req->ipReputation + req->uaReputation + req->uriReputation + req->asnReputation +
                           req->countryReputation + (powPassed ? 0.0 : pc.content);
    const double basic = count > 0.0 ? content / count : 0.0;
    const double perIP = cfg->perIPReputation * count;
    const double perNet = cfg->perNetworkReputation * ((double) getNetworkCount(&req->addr) + pc.nwCount);
    const double perASN = req->asn != 0 ? cfg->perASNReputation * ((double) getASNCount(req->asn) + pc.asnCount)
                                        : 0.0;
    const double perBackend = cfg->perBackendSecondReputation * (req->backendSeconds + pc.backendSeconds);
    const double status = req->statusReputation + (powPassed ? 0.0 : pc.status);
    const double abuse = req->abuseReputation + pc.abuse;

    return damp * (basic + perIP + perNet + perASN + perBackend) + statusDamp * status + abuse;
}

// Stores the report of peer about one client, network or ASN (report.expires is set here)
static void storePeerReport(const int peer, const peer_key_t *key, const peer_slot_t *report, const time_t now,
                            const time_t ttl) {
    const shm_table_t *t = &repudiator_state.peers;
    if (shmTableLock(t) != APR_SUCCESS) {
        return;
    }

    int created;
    peer_node_t *node = shmTableUpsert(t, hashPeerKey(key), key, matchPeer, now, &created);
    if (created) {
        node->kind = key->kind;
        if (key->addr != NULL) {
            node->addr = *key->addr;
        }
        node->asn = key->asn;
    }

    peer_slot_t *slot = &node->slots[peer];
    *slot = *report;
    slot->expires = now + ttl;

    // The entry lives as long as its longest report
    time_t expires = 0;
    for (int i = 0; i < PEER_MAX; ++i) {
        if (node->slots[i].expires > expires) {
            expires = node->slots[i].expires;
        }
    }
    node->e.lastSeen = now;
    node->e.expires = expires;

    shmTableUnlock(t);
}

// --------------------------------------------------------------------------------------------------------------------
// Packet format v1 (network byte order, at most PEER_PACKET_MAX bytes)
//
// header (32): magic "REPU" | version u8 | type u8 | count u16 | nodeId u64 | seq u64 | sentAt u64
// entry (40):  kind u8 | family u8 | prefix u8 | flags u8 | key[16] | count u32 | reputation i32 | status i32
//              | abuse i32 | ttl u16 | backend u16
//              type verdict: reputation = the node's own reputation, status and backend 0
//              type counters: reputation = average content reputation, backend = backend seconds; ttl = the rest of the
//              node's scan window, so the counters end with it
// trailer (32): HMAC-SHA256(RepudiatorPeerSecret, header + entries)
// --------------------------------------------------------------------------------------------------------------------

static void putU16(unsigned char *p, const uint16_t v) {
    p[0] = (unsigned char) (v >> 8);
    p[1] = (unsigned char) v;
}

static void putU32(unsigned char *p, const uint32_t v) {
    p[0] = (unsigned char) (v >> 24);
    p[1] = (unsigned char) (v >> 16);
    p[2] = (unsigned char) (v >> 8);
    p[3] = (unsigned char) v;
}

static void putU64(unsigned char *p, const uint64_t v) {
    putU32(p, (uint32_t) (v >> 32));
    putU32(p + 4, (uint32_t) v);
}

static uint16_t getU16(const unsigned char *p) {
    return (uint16_t) (p[0] << 8 | p[1]);
}

static uint32_t getU32(const unsigned char *p) {
    return (uint32_t) p[0] << 24 | (uint32_t) p[1] << 16 | (uint32_t) p[2] << 8 | (uint32_t) p[3];
}

static uint64_t getU64(const unsigned char *p) {
    return (uint64_t) getU32(p) << 32 | getU32(p + 4);
}

// Reputation in thousandths, clamped to the range of an int32
static int32_t scaleReputation(const double value) {
    const double scaled = value * PEER_SCALE;
    if (scaled >= (double) INT32_MAX) {
        return INT32_MAX;
    }
    if (scaled <= (double) INT32_MIN) {
        return INT32_MIN;
    }
    return (int32_t) scaled;
}

// Number of leading one bits of a network mask
static int maskPrefix(const ip_node_t *addr) {
    const unsigned char *m = addr->family == AF_INET ? (const unsigned char *) &addr->mask.v4
                                                     : (const unsigned char *) &addr->mask.v6;
    const int bytes = addr->family == AF_INET ? 4 : 16;
    int prefix = 0;
    for (int i = 0; i < bytes; ++i) {
        for (int b = 7; b >= 0 && (m[i] >> b & 1); --b) {
            prefix++;
        }
        if (m[i] != 0xff) {
            break;
        }
    }
    return prefix;
}

// Writes the family, prefix and key of an IP (prefix = full length) or a network (address masked) entry
static void writeAddress(unsigned char *p, const ip_node_t *addr, const int network) {
    if (addr->family == AF_INET) {
        p[1] = 4;
        p[2] = (unsigned char) (network ? maskPrefix(addr) : 32);
        const uint32_t v4 = network ? addr->ip.v4.s_addr & addr->mask.v4.s_addr : addr->ip.v4.s_addr;
        memcpy(p + 4, &v4, 4);
    } else {
        p[1] = 6;
        p[2] = (unsigned char) (network ? maskPrefix(addr) : 128);
        for (int i = 0; i < 16; ++i) {
            p[4 + i] = network ? addr->ip.v6.s6_addr[i] & addr->mask.v6.s6_addr[i] : addr->ip.v6.s6_addr[i];
        }
    }
}

static uint16_t clampU16(const double v) {
    return v >= UINT16_MAX ? UINT16_MAX : v > 0.0 ? (uint16_t) (v + 0.5) : 0;
}

static void writeEntry(unsigned char *p, const ip_node_t *ip, const uint8_t flags, const size_t count,
                       const double reputation, const double status, const double abuse, const uint16_t ttl,
                       const double backendSeconds) {
    memset(p, 0, PEER_ENTRY_SIZE);
    p[0] = PEER_KIND_IP;
    writeAddress(p, ip, 0);
    p[3] = flags;
    putU32(p + 20, count > UINT32_MAX ? UINT32_MAX : (uint32_t) count);
    putU32(p + 24, (uint32_t) scaleReputation(reputation));
    putU32(p + 28, (uint32_t) scaleReputation(status));
    putU32(p + 32, (uint32_t) scaleReputation(abuse));
    putU16(p + 36, ttl);
    putU16(p + 38, clampU16(backendSeconds));
}

// Writes the request count of a network (addr with its mask) or, if addr is NULL, of an ASN (counters mode)
static void writeCountEntry(unsigned char *p, const ip_node_t *addr, const uint32_t asn, const size_t count,
                            const uint16_t ttl) {
    memset(p, 0, PEER_ENTRY_SIZE);
    if (addr != NULL) {
        p[0] = PEER_KIND_NET;
        writeAddress(p, addr, 1);
    } else {
        p[0] = PEER_KIND_ASN;
        putU32(p + 4, asn);
    }
    putU32(p + 20, count > UINT32_MAX ? UINT32_MAX : (uint32_t) count);
    putU16(p + 36, ttl);
}

// Writes the requests a token was admitted for since the last send, its requests in progress and its rate limit
// (counters mode): rate and burst in thousandths, so a node that has not seen the token yet can set up its bucket
static void writeTokenEntry(unsigned char *p, const token_node_t *node, const uint32_t requests, const uint16_t ttl) {
    memset(p, 0, PEER_ENTRY_SIZE);
    p[0] = PEER_KIND_TOKEN;
    memcpy(p + 4, node->idHash, TOKEN_HASH_SIZE);
    putU32(p + 20, requests);
    putU32(p + 24, node->active);
    putU32(p + 28, node->limited && node->rate > 0.0 ? (uint32_t) (node->rate * PEER_SCALE + 0.5) : 0);
    putU32(p + 32, node->limited && node->rate > 0.0 ? (uint32_t) (node->burst * PEER_SCALE + 0.5) : 0);
    putU16(p + 36, ttl);
}

// Parses the key of an entry into *ip (client, or network address and mask) and *asn. Returns the kind, or -1 if the
// entry is invalid.
static int readEntry(const unsigned char *p, ip_node_t *ip, uint32_t *asn) {
    memset(ip, 0, sizeof(*ip));
    *asn = 0;

    if (p[0] == PEER_KIND_ASN) {
        *asn = getU32(p + 4);
        return *asn != 0 ? PEER_KIND_ASN : -1;
    }
    if (p[0] != PEER_KIND_IP && p[0] != PEER_KIND_NET) {
        return -1;
    }

    const int prefix = p[2];
    if (p[1] == 4 && (p[0] == PEER_KIND_NET ? prefix <= 32 : prefix == 32)) {
        ip->family = AF_INET;
        memcpy(&ip->ip.v4, p + 4, 4);
        ip->mask.v4.s_addr = prefix2mask(prefix);
        ip->ip.v4.s_addr &= ip->mask.v4.s_addr;
    } else if (p[1] == 6 && (p[0] == PEER_KIND_NET ? prefix <= 128 : prefix == 128)) {
        ip->family = AF_INET6;
        memcpy(&ip->ip.v6, p + 4, 16);
        ipv6PrefixToMask((unsigned) prefix, &ip->mask.v6);
        ipv6ApplyMask(&ip->ip.v6, &ip->mask.v6);
    } else {
        return -1;
    }

    return p[0];
}

// --------------------------------------------------------------------------------------------------------------------
// Daemon
// --------------------------------------------------------------------------------------------------------------------

// Socket bound to RepudiatorPeerListen, created in the parent (before the privileges are dropped) and inherited by the
// daemon; closed in the children.
static apr_socket_t *repudiator_peer_socket = NULL;

// Daemon process state (only used in the daemon)
typedef struct {
    apr_pool_t *pool;
    server_rec *server;
    const repudiator_config_t *cfg;
    uint64_t nodeId;
    uint64_t seq;
    // Replay protection per peer
    uint64_t lastNodeId[PEER_MAX];
    uint64_t lastSeq[PEER_MAX];
    // The mismatch of RepudiatorPeerMode was logged for the peer
    int wrongModeLogged[PEER_MAX];
    // Last log message about a differing clock of the peer, 0 = none
    time_t clockLoggedAt[PEER_MAX];
    // Outbox slot claimed but not published
    uint64_t stuckPos;
    time_t stuckSince;
    // Emergency mode
    apr_time_t rateAt; // last rate measurement
    uint64_t rateRequests; // emergencyRequests at rateAt
    double rates[EMERGENCY_WINDOW]; // total rates of the last seconds
    int rateCount; // valid entries in rates (up to EMERGENCY_WINDOW)
    int rateNext;
    apr_time_t lowSince; // since when the rate is below the exit level while active, 0 = not
    uint32_t peerRate[PEER_MAX];
    time_t peerRateExpires[PEER_MAX];
} daemon_ctx_t;

typedef struct {
    ip_node_t addr;
    req_node_t req;
} share_item_t;

// Worst first, in the direction of the thresholds
static const repudiator_config_t *repudiator_sort_cfg = NULL;

static int compareShareItems(const void *a, const void *b) {
    const double ra = ((const share_item_t *) a)->req.ownReputation;
    const double rb = ((const share_item_t *) b)->req.ownReputation;
    if (worseReputation(repudiator_sort_cfg, ra, rb)) {
        return -1;
    }
    return worseReputation(repudiator_sort_cfg, rb, ra) ? 1 : 0;
}

// A network or an ASN to send (counters mode)
typedef struct {
    ip_node_t addr; // an address of the network with its mask; unused for an ASN
    uint32_t asn; // 0 for a network
    size_t count;
    time_t windowStart;
} count_item_t;

// Local request count and window start of the network of addr (with its mask), or of asn if addr is NULL. Returns 0 if
// there is an entry.
static int getCountWindow(const ip_node_t *addr, const uint32_t asn, size_t *count, time_t *windowStart) {
    const shm_table_t *t = addr != NULL ? &repudiator_state.networks : &repudiator_state.asns;
    if (shmTableLock(t) != APR_SUCCESS) {
        return -1;
    }

    int rc = -1;
    if (addr != NULL) {
        const nw_count_t *node = shmTableFind(t, hashNetworkKey(addr), addr, matchNetwork, stateNow());
        if (node != NULL) {
            *count = node->count;
            *windowStart = node->windowStart;
            rc = 0;
        }
    } else {
        const asn_count_t *node = shmTableFind(t, hashASNKey(asn), &asn, matchASN, stateNow());
        if (node != NULL) {
            *count = node->count;
            *windowStart = node->windowStart;
            rc = 0;
        }
    }

    shmTableUnlock(t);
    return rc;
}

// Seconds until the end of a scan window that started at windowStart, at least 1 (as ttl of an entry)
static uint16_t windowTtl(const time_t windowStart, const time_t scanTime, const time_t now) {
    const time_t ttl = windowStart + scanTime - now;
    return ttl < 1 ? 1 : ttl > UINT16_MAX ? UINT16_MAX : (uint16_t) ttl;
}

// Clears or sets the flag that the reputation of ip was shared with the peers
static void setPeerShared(const ip_node_t *ip, const int shared) {
    const shm_table_t *t = &repudiator_state.requests;
    if (shmTableLock(t) != APR_SUCCESS) {
        return;
    }

    req_node_t *node = findRequest(ip, stateNow());
    if (node != NULL) {
        node->peerShared = shared;
    }

    shmTableUnlock(t);
}

static void sendTypedPacket(daemon_ctx_t *ctx, unsigned char *buf, const int count, const uint8_t type) {
    memcpy(buf, "REPU", 4);
    buf[4] = PEER_VERSION;
    buf[5] = type;
    putU16(buf + 6, (uint16_t) count);
    putU64(buf + 8, ctx->nodeId);
    putU64(buf + 16, ++ctx->seq);
    putU64(buf + 24, (uint64_t) stateNow());

    const size_t len = PEER_HEADER_SIZE + (size_t) count * PEER_ENTRY_SIZE;
    hmacSha256((const unsigned char *) repudiator_peer.secret, strlen(repudiator_peer.secret), buf, len, buf + len);

    daemon_hdr_t *d = repudiator_state.daemon;
    for (int i = 0; i < repudiator_peer.numPeers; ++i) {
        apr_size_t sent = len + PEER_MAC_SIZE;
        if (apr_socket_sendto(repudiator_peer_socket, repudiator_peer.peers[i], 0, (const char *) buf, &sent) !=
            APR_SUCCESS || sent != len + PEER_MAC_SIZE) {
            d->sendErrors++;
        } else {
            d->packetsSent++;
            d->entriesSent += (uint64_t) count;
        }
    }
}

// Sends a packet of the configured mode
static void sendPacket(daemon_ctx_t *ctx, unsigned char *buf, const int count) {
    sendTypedPacket(ctx, buf, count, repudiator_peer.counters ? PEER_TYPE_COUNTERS : PEER_TYPE_VERDICT);
}

// Drains the outbox and sends the reputation of the queued clients to the peers
static void flushOutbox(daemon_ctx_t *ctx, const time_t now) {
    apr_pool_t *p;
    if (apr_pool_create(&p, ctx->pool) != APR_SUCCESS) {
        return;
    }

    // Collect the distinct addresses
    apr_hash_t *seen = apr_hash_make(p);
    ip_node_t addr;
    int rc;
    while ((rc = shmRingPop(&repudiator_state.outbox, &addr)) == 1) {
        ip_node_t key;
        memset(&key, 0, sizeof(key));
        key.family = addr.family;
        key.ip = addr.ip;
        if (apr_hash_get(seen, &key, sizeof(key)) == NULL) {
            ip_node_t *copy = apr_pmemdup(p, &addr, sizeof(addr));
            apr_hash_set(seen, apr_pmemdup(p, &key, sizeof(key)), sizeof(key), copy);
        }
    }

    // A producer that claimed a slot and never published it (it died) blocks the ring: skip the slot after a while
    if (rc == -1) {
        const uint64_t head = shmRingHead(&repudiator_state.outbox);
        if (ctx->stuckSince == 0 || ctx->stuckPos != head) {
            ctx->stuckPos = head;
            ctx->stuckSince = now;
        } else if (now - ctx->stuckSince >= OUTBOX_STUCK_TIMEOUT) {
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ctx->server, "repudiatord: skipping an unpublished outbox slot");
            shmRingSkip(&repudiator_state.outbox);
            ctx->stuckSince = 0;
        }
    } else {
        ctx->stuckSince = 0;
    }

    const unsigned int n = apr_hash_count(seen);
    if (n == 0) {
        apr_pool_destroy(p);
        return;
    }

    // Current values of the clients worth sharing, plus those shared before that are no longer (to clear them). In
    // counters mode also the networks and ASNs of all queued clients.
    share_item_t *items = apr_palloc(p, n * sizeof(share_item_t));
    unsigned int count = 0;
    apr_hash_t *nets = apr_hash_make(p);
    apr_hash_t *asns = apr_hash_make(p);
    for (apr_hash_index_t *hi = apr_hash_first(p, seen); hi != NULL; hi = apr_hash_next(hi)) {
        const ip_node_t *a = apr_hash_this_val(hi);
        share_item_t *item = &items[count];
        if (getRequest(a, &item->req) != 0) {
            continue;
        }
        if (repudiator_peer.counters && !isHostMask(&item->req.addr)) {
            // Key of the network: masked address and mask, as in hashNetworkKey
            ip_node_t nk;
            memset(&nk, 0, sizeof(nk));
            nk.family = item->req.addr.family;
            nk.mask = item->req.addr.mask;
            if (nk.family == AF_INET) {
                nk.ip.v4.s_addr = item->req.addr.ip.v4.s_addr & item->req.addr.mask.v4.s_addr;
            } else {
                nk.ip.v6 = item->req.addr.ip.v6;
                ipv6ApplyMask(&nk.ip.v6, &nk.mask.v6);
            }
            if (apr_hash_get(nets, &nk, sizeof(nk)) == NULL) {
                apr_hash_set(nets, apr_pmemdup(p, &nk, sizeof(nk)), sizeof(nk),
                             apr_pmemdup(p, &item->req.addr, sizeof(ip_node_t)));
            }
        }
        if (repudiator_peer.counters) {
            if (item->req.asn != 0 && apr_hash_get(asns, &item->req.asn, sizeof(uint32_t)) == NULL) {
                uint32_t *asn = apr_pmemdup(p, &item->req.asn, sizeof(uint32_t));
                apr_hash_set(asns, asn, sizeof(uint32_t), asn);
            }
        }
        const int worthy = shareworthy(ctx->cfg, &item->req);
        if (worthy != item->req.peerShared) {
            setPeerShared(a, worthy);
        }
        if (worthy || item->req.peerShared) {
            item->addr = *a;
            count++;
        }
    }

    // Networks and ASNs that reach MinCount on this node
    const unsigned int maxCounts = apr_hash_count(nets) + apr_hash_count(asns);
    count_item_t *counts = apr_palloc(p, (maxCounts > 0 ? maxCounts : 1) * sizeof(count_item_t));
    unsigned int numCounts = 0;
    for (apr_hash_index_t *hi = apr_hash_first(p, nets); hi != NULL; hi = apr_hash_next(hi)) {
        count_item_t *c = &counts[numCounts];
        memset(c, 0, sizeof(*c));
        c->addr = *(const ip_node_t *) apr_hash_this_val(hi);
        if (getCountWindow(&c->addr, 0, &c->count, &c->windowStart) == 0
            && c->count >= (size_t) repudiator_peer.minCount) {
            numCounts++;
        }
    }
    for (apr_hash_index_t *hi = apr_hash_first(p, asns); hi != NULL; hi = apr_hash_next(hi)) {
        count_item_t *c = &counts[numCounts];
        memset(c, 0, sizeof(*c));
        c->asn = *(const uint32_t *) apr_hash_this_val(hi);
        if (getCountWindow(NULL, c->asn, &c->count, &c->windowStart) == 0
            && c->count >= (size_t) repudiator_peer.minCount) {
            numCounts++;
        }
    }

    // Worst first, so they are sent when the limit of packets is reached; networks and ASNs (few, and what reveals a
    // distributed client) before them
    repudiator_sort_cfg = ctx->cfg;
    qsort(items, count, sizeof(share_item_t), compareShareItems);

    const unsigned int limit = (unsigned int) repudiator_peer.maxPackets * PEER_ENTRIES_PER_PACKET;
    if (numCounts > limit) {
        numCounts = limit;
    }
    if (count > limit - numCounts) {
        count = limit - numCounts;
    }

    const time_t verdictTtl = ctx->cfg->scanTime * 2;

    unsigned char buf[PEER_PACKET_MAX];
    int inPacket = 0;
    for (unsigned int i = 0; i < numCounts; ++i) {
        const count_item_t *c = &counts[i];
        writeCountEntry(buf + PEER_HEADER_SIZE + inPacket * PEER_ENTRY_SIZE, c->asn == 0 ? &c->addr : NULL, c->asn,
                        c->count, windowTtl(c->windowStart, ctx->cfg->scanTime, now));
        if (++inPacket == PEER_ENTRIES_PER_PACKET) {
            sendPacket(ctx, buf, inPacket);
            inPacket = 0;
        }
    }
    for (unsigned int i = 0; i < count; ++i) {
        const req_node_t *req = &items[i].req;
        const uint8_t flags = (uint8_t) reputationState(ctx->cfg, req->ownReputation);
        unsigned char *entry = buf + PEER_HEADER_SIZE + inPacket * PEER_ENTRY_SIZE;
        if (repudiator_peer.counters) {
            // The counters end with the scan window of this node
            const double content = req->count > 0
                                       ? (req->ipReputation + req->uaReputation + req->uriReputation +
                                          req->asnReputation + req->countryReputation) / (double) req->count
                                       : 0.0;
            writeEntry(entry, &items[i].addr, flags, req->count, content, req->statusReputation,
                       req->abuseReputation, windowTtl(req->windowStart, ctx->cfg->scanTime, now),
                       req->backendSeconds);
        } else {
            writeEntry(entry, &items[i].addr, flags, req->count, req->ownReputation, 0.0, req->abuseReputation,
                       verdictTtl > UINT16_MAX ? UINT16_MAX : (uint16_t) verdictTtl, 0.0);
        }
        if (++inPacket == PEER_ENTRIES_PER_PACKET) {
            sendPacket(ctx, buf, inPacket);
            inPacket = 0;
        }
    }
    if (inPacket > 0) {
        sendPacket(ctx, buf, inPacket);
    }

    apr_pool_destroy(p);
}

// Index of the configured peer that sent from addr, -1 if it is none of them
static int peerIndex(const apr_sockaddr_t *from) {
    for (int i = 0; i < repudiator_peer.numPeers; ++i) {
        if (apr_sockaddr_equal(from, repudiator_peer.peers[i])) {
            return i;
        }
    }
    return -1;
}

// Takes over what peer reported about a token: its admitted requests are taken from the bucket (set up with the
// peer's rate and burst if the token has not been used here yet), its requests in progress count for the concurrency
// until ttl
static void storePeerToken(const int peer, const unsigned char *idHash, const uint32_t requests, const uint32_t active,
                           const double rate, const double burst, const time_t now, const time_t ttl) {
    const shm_table_t *t = &repudiator_state.tokens;
    if (!tokensEnabled() || t->hdr == NULL || shmTableLock(t) != APR_SUCCESS) {
        return;
    }

    int created;
    token_node_t *node = shmTableUpsert(t, hashTokenKey(idHash), idHash, matchToken, now, &created);
    if (created) {
        memcpy(node->idHash, idHash, TOKEN_HASH_SIZE);
        node->e.lastSeen = now;
        node->e.expires = now + TOKEN_TABLE_TTL;
    }

    const apr_time_t nowUsec = apr_time_now();
    if (!node->limited && rate > 0.0) {
        node->limited = 1;
        node->rate = rate;
        node->burst = burst;
        node->tokens = burst;
        node->refilled = nowUsec;
    }
    node->peerDebt += (double) requests;
    if (node->limited) {
        if (node->rate > 0.0) {
            refillToken(node, nowUsec);
        } else {
            node->peerDebt = 0.0; // no rate limit
        }
    }
    node->peerActive[peer] = active;
    node->peerActiveExpires[peer] = now + ttl;

    shmTableUnlock(t);
}

// Sends the requests admitted per token since the last send and the requests in progress (counters mode). Tokens with
// requests in progress are sent on each flush, so the peers keep counting them; once more when they reached 0.
static void sendTokenCounts(daemon_ctx_t *ctx, const time_t now) {
    const shm_table_t *t = &repudiator_state.tokens;
    if (!tokensEnabled() || t->hdr == NULL) {
        return;
    }

    // Requests in progress stay valid at the peers for a few sends
    const long ttlMs = repudiator_peer.interval * 3;
    const uint16_t ttl = ttlMs < 2000 ? 2 : ttlMs / 1000 > UINT16_MAX ? UINT16_MAX : (uint16_t) ((ttlMs + 999) / 1000);

    unsigned char buf[PEER_PACKET_MAX];
    int inPacket = 0;
    long packets = 0;

    if (shmTableLock(t) != APR_SUCCESS) {
        return;
    }
    for (size_t i = 0; i < t->hdr->capacity && packets < repudiator_peer.maxPackets; ++i) {
        token_node_t *node = (token_node_t *) shmTableSlot(t, i);
        if (node->e.expires == 0 || node->e.expires < now || node->id[0] == '\0') {
            continue;
        }
        const uint32_t requests = node->requests - node->sentRequests;
        if (requests == 0 && node->active == 0 && node->sentActive == 0) {
            continue;
        }
        writeTokenEntry(buf + PEER_HEADER_SIZE + inPacket * PEER_ENTRY_SIZE, node, requests, ttl);
        node->sentRequests = node->requests;
        node->sentActive = node->active;
        if (++inPacket == PEER_ENTRIES_PER_PACKET) {
            // Not under the lock of the table
            shmTableUnlock(t);
            sendPacket(ctx, buf, inPacket);
            packets++;
            inPacket = 0;
            if (shmTableLock(t) != APR_SUCCESS) {
                return;
            }
        }
    }
    shmTableUnlock(t);

    if (inPacket > 0) {
        sendPacket(ctx, buf, inPacket);
    }
}

// Logs that the clock of a peer differs too much. At most once per PEER_CLOCK_LOG_INTERVAL and peer: the difference
// concerns every packet, and old packets of the peer can be replayed by others.
static void logClockSkew(daemon_ctx_t *ctx, const int peer, const apr_sockaddr_t *from, const int64_t skew,
                         const time_t now) {
    const time_t last = ctx->clockLoggedAt[peer];
    // now < last: the own clock was set back
    if (last != 0 && now >= last && now - last < PEER_CLOCK_LOG_INTERVAL) {
        return;
    }
    ctx->clockLoggedAt[peer] = now;
    char *addr;
    apr_sockaddr_ip_get(&addr, (apr_sockaddr_t *) from);
    ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ctx->server,
                 "repudiatord: the clock of peer %s is %ld seconds %s the clock of this node (at most %d allowed): "
                 "its packets are ignored, check the time synchronization (NTP) of both nodes",
                 addr, (long) (skew < 0 ? -skew : skew), skew < 0 ? "behind" : "ahead of", PEER_MAX_CLOCK_SKEW);
}

// Validates a packet and stores its entries in the peer table. Returns 0 if it was accepted, -2 if it is a valid packet
// of the other mode, otherwise -1.
static int receivePacket(daemon_ctx_t *ctx, const apr_sockaddr_t *from, const unsigned char *buf, const size_t len,
                         const time_t now) {
    // 1. A configured peer
    const int peer = peerIndex(from);
    if (peer < 0) {
        return -1;
    }

    // 2. Length, magic, version and type
    if (len < PEER_HEADER_SIZE + PEER_MAC_SIZE || memcmp(buf, "REPU", 4) != 0 || buf[4] != PEER_VERSION
        || (buf[5] != PEER_TYPE_VERDICT && buf[5] != PEER_TYPE_COUNTERS && buf[5] != PEER_TYPE_STATUS)) {
        return -1;
    }
    const uint16_t count = getU16(buf + 6);
    const size_t signedLen = PEER_HEADER_SIZE + (size_t) count * PEER_ENTRY_SIZE;
    if (count > PEER_ENTRIES_PER_PACKET || len != signedLen + PEER_MAC_SIZE) {
        return -1;
    }

    // 3. HMAC
    unsigned char mac[PEER_MAC_SIZE];
    hmacSha256((const unsigned char *) repudiator_peer.secret, strlen(repudiator_peer.secret), buf, signedLen, mac);
    if (!constTimeEquals((const char *) mac, (const char *) buf + signedLen, PEER_MAC_SIZE)) {
        return -1;
    }

    // 4. Clock
    const uint64_t nodeId = getU64(buf + 8);
    const uint64_t seq = getU64(buf + 16);
    const int64_t sentAt = (int64_t) getU64(buf + 24);
    const int64_t skew = sentAt - (int64_t) now;
    if (skew > PEER_MAX_CLOCK_SKEW || skew < -PEER_MAX_CLOCK_SKEW) {
        logClockSkew(ctx, peer, from, skew, now);
        return -1;
    }

    // Own packets (the own address is in the list of peers): no error, but nothing to take over
    if (nodeId == ctx->nodeId) {
        return 0;
    }

    // 5. Replay: the sequence restarts with a new node id (restart of the peer's daemon)
    if (nodeId == ctx->lastNodeId[peer] && seq <= ctx->lastSeq[peer]) {
        return -1;
    }
    ctx->lastNodeId[peer] = nodeId;
    ctx->lastSeq[peer] = seq;

    // The request rate of the peer, whatever its mode
    if (buf[5] == PEER_TYPE_STATUS) {
        for (uint16_t i = 0; i < count; ++i) {
            const unsigned char *e = buf + PEER_HEADER_SIZE + (size_t) i * PEER_ENTRY_SIZE;
            if (e[0] == PEER_KIND_STATUS) {
                ctx->peerRate[peer] = getU32(e + 20);
                ctx->peerRateExpires[peer] = now + getU16(e + 36);
            }
        }
        return 0;
    }

    // 6. The mode: the values of the other mode mean something else. Logged once per peer.
    const int counters = buf[5] == PEER_TYPE_COUNTERS;
    if (counters != repudiator_peer.counters) {
        if (!ctx->wrongModeLogged[peer]) {
            ctx->wrongModeLogged[peer] = 1;
            char *addr;
            apr_sockaddr_ip_get(&addr, (apr_sockaddr_t *) from);
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ctx->server,
                         "repudiatord: peer %s uses RepudiatorPeerMode %s, this node %s: its packets are ignored",
                         addr, counters ? "counters" : "verdict", repudiator_peer.counters ? "counters" : "verdict");
        }
        return -2;
    }

    daemon_hdr_t *d = repudiator_state.daemon;
    for (uint16_t i = 0; i < count; ++i) {
        const unsigned char *e = buf + PEER_HEADER_SIZE + (size_t) i * PEER_ENTRY_SIZE;
        if (e[0] == PEER_KIND_TOKEN) {
            if (counters) {
                storePeerToken(peer, e + 4, getU32(e + 20), getU32(e + 24), (double) getU32(e + 28) / PEER_SCALE,
                               (double) getU32(e + 32) / PEER_SCALE, now, getU16(e + 36));
                d->entriesReceived++;
            }
            continue;
        }
        ip_node_t ip;
        uint32_t asn;
        const int kind = readEntry(e, &ip, &asn);
        // Networks and ASNs only in counters mode
        if (kind < 0 || (kind != PEER_KIND_IP && !counters)) {
            continue;
        }
        const peer_key_t key = {(uint8_t) kind, kind == PEER_KIND_ASN ? NULL : &ip, asn};
        peer_slot_t report;
        memset(&report, 0, sizeof(report));
        report.flags = e[3];
        report.abuse = (int32_t) getU32(e + 32);
        if (counters) {
            report.count = getU32(e + 20);
            report.content = (int32_t) getU32(e + 24);
            report.status = (int32_t) getU32(e + 28);
            report.backendSeconds = getU16(e + 38);
        } else {
            report.reputation = (int32_t) getU32(e + 24);
        }
        storePeerReport(peer, &key, &report, now, getU16(e + 36));
        d->entriesReceived++;
    }

    return 0;
}

static void receivePackets(daemon_ctx_t *ctx, const time_t now) {
    daemon_hdr_t *d = repudiator_state.daemon;
    unsigned char buf[PEER_PACKET_MAX + 1];
    apr_sockaddr_t from;

    for (int i = 0; i < PEER_RECV_PER_LOOP; ++i) {
        apr_size_t len = sizeof(buf);
        memset(&from, 0, sizeof(from));
        from.pool = ctx->pool;
        if (apr_socket_recvfrom(&from, repudiator_peer_socket, 0, (char *) buf, &len) != APR_SUCCESS) {
            return;
        }
        // apr_socket_recvfrom() fills the raw address; derive the fields apr_sockaddr_equal() compares
        from.family = from.sa.sin.sin_family;
        from.ipaddr_ptr = &from.sa.sin.sin_addr;
        from.ipaddr_len = sizeof(struct in_addr);
#if APR_HAVE_IPV6
        if (from.family == AF_INET6) {
            from.ipaddr_ptr = &from.sa.sin6.sin6_addr;
            from.ipaddr_len = sizeof(struct in6_addr);
        }
#endif

        const int rc = receivePacket(ctx, &from, buf, len, now);
        if (rc == 0) {
            d->packetsReceived++;
        } else {
            d->packetsRejected++;
            if (rc == -2) {
                d->packetsWrongMode++;
            }
        }
    }
}

// Measures the request rate of this node (once per second), sends it to the peers and enters or leaves the emergency
// mode
static void emergencyTick(daemon_ctx_t *ctx, const apr_time_t now) {
    daemon_hdr_t *d = repudiator_state.daemon;
    const uint64_t requests = __atomic_load_n(&d->emergencyRequests, __ATOMIC_RELAXED);
    if (ctx->rateAt == 0) {
        ctx->rateAt = now;
        ctx->rateRequests = requests;
        return;
    }
    if (now - ctx->rateAt < apr_time_from_sec(1)) {
        return;
    }

    const double local = (double) (requests - ctx->rateRequests) * (double) APR_USEC_PER_SEC
                         / (double) (now - ctx->rateAt);
    ctx->rateAt = now;
    ctx->rateRequests = requests;

    const time_t nowSec = (time_t) apr_time_sec(now);
    double total = local;
    for (int i = 0; i < repudiator_peer.numPeers; ++i) {
        if (ctx->peerRateExpires[i] > nowSec) {
            total += (double) ctx->peerRate[i];
        }
    }

    ctx->rates[ctx->rateNext] = total;
    ctx->rateNext = (ctx->rateNext + 1) % EMERGENCY_WINDOW;
    if (ctx->rateCount < EMERGENCY_WINDOW) {
        ctx->rateCount++;
    }
    double sum = 0.0;
    for (int i = 0; i < ctx->rateCount; ++i) {
        sum += ctx->rates[i];
    }
    const double average = sum / (double) ctx->rateCount;
    const double threshold = (double) repudiator_peer.emergencyRate;

    __atomic_store_n(&d->localRate, (uint32_t) (local + 0.5), __ATOMIC_RELAXED);
    __atomic_store_n(&d->totalRate, (uint32_t) (total + 0.5), __ATOMIC_RELAXED);

    if (!d->emergency) {
        if (ctx->rateCount == EMERGENCY_WINDOW && average >= threshold) {
            d->emergencySince = nowSec;
            d->emergencies++;
            ctx->lowSince = 0;
            __atomic_store_n(&d->emergency, 1, __ATOMIC_RELAXED);
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ctx->server,
                         "repudiatord: emergency mode started, %.0f requests/s in the last %d seconds "
                         "(RepudiatorEmergencyRate %ld)", average, EMERGENCY_WINDOW, repudiator_peer.emergencyRate);
        }
    } else if (total >= threshold * EMERGENCY_EXIT_RATIO) {
        ctx->lowSince = 0;
    } else if (ctx->lowSince == 0) {
        ctx->lowSince = now;
    } else if (now - ctx->lowSince >= apr_time_from_sec(EMERGENCY_HOLD)) {
        __atomic_store_n(&d->emergency, 0, __ATOMIC_RELAXED);
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ctx->server,
                     "repudiatord: emergency mode ended after %ld seconds, %.0f requests/s",
                     (long) (nowSec - d->emergencySince), total);
    }

    if (peersEnabled()) {
        unsigned char buf[PEER_HEADER_SIZE + PEER_ENTRY_SIZE + PEER_MAC_SIZE];
        unsigned char *e = buf + PEER_HEADER_SIZE;
        memset(buf, 0, sizeof(buf));
        e[0] = PEER_KIND_STATUS;
        e[3] = d->emergency ? PEER_FLAG_EMERGENCY : 0;
        putU32(e + 20, (uint32_t) (local + 0.5));
        putU16(e + 36, EMERGENCY_RATE_TTL);
        sendTypedPacket(ctx, buf, 1, PEER_TYPE_STATUS);
    }
}

static void daemonLoop(daemon_ctx_t *ctx) {
    const apr_interval_time_t interval = apr_time_from_msec(repudiator_peer.interval);
    apr_time_t nextFlush = apr_time_now() + interval;
    const pid_t parent = getppid();

    for (;;) {
        // The parent is gone (e.g. killed with SIGKILL): there is nobody left to serve
        if (getppid() != parent) {
            _exit(0);
        }

        const apr_time_t now = apr_time_now();
        __atomic_store_n(&repudiator_state.daemon->heartbeat, (time_t) apr_time_sec(now), __ATOMIC_RELAXED);

        apr_interval_time_t timeout = apr_time_from_sec(1);
        if (peersEnabled() && nextFlush - now < timeout) {
            timeout = nextFlush - now;
        }
        if (exportEnabled() && timeout > apr_time_from_msec(STATS_DRAIN_INTERVAL)) {
            timeout = apr_time_from_msec(STATS_DRAIN_INTERVAL);
        }
        if (timeout < 0) {
            timeout = 0;
        }

        // The peer socket and the connection to the stats server, as far as they exist
        apr_pollfd_t pfds[2];
        int numFds = 0;
        int peerFd = -1;
        int statsFd = -1;
        if (repudiator_peer_socket != NULL) {
            memset(&pfds[numFds], 0, sizeof(pfds[numFds]));
            pfds[numFds].p = ctx->pool;
            pfds[numFds].desc_type = APR_POLL_SOCKET;
            pfds[numFds].desc.s = repudiator_peer_socket;
            pfds[numFds].reqevents = APR_POLLIN;
            peerFd = numFds++;
        }
        if (exportEnabled() && statsDaemonPollfd(&pfds[numFds])) {
            statsFd = numFds++;
        }

        apr_int32_t num = 0;
        apr_status_t rv = APR_TIMEUP;
        if (numFds > 0) {
            rv = apr_poll(pfds, numFds, &num, timeout);
        } else {
            apr_sleep(timeout);
        }
        const int polled = rv == APR_SUCCESS && num > 0;

        if (polled && peerFd >= 0 && (pfds[peerFd].rtnevents & APR_POLLIN)) {
            receivePackets(ctx, stateNow());
        }

        if (exportEnabled()) {
            statsDaemonWork(polled && statsFd >= 0 ? pfds[statsFd].rtnevents : 0);
        }

        if (emergencyEnabled()) {
            emergencyTick(ctx, apr_time_now());
        }

        if (peersEnabled() && apr_time_now() >= nextFlush) {
            flushOutbox(ctx, stateNow());
            if (repudiator_peer.counters) {
                sendTokenCounts(ctx, stateNow());
            }
            nextFlush = apr_time_now() + interval;
        }
    }
}

#if APR_HAS_THREADS
// Thread of the daemon that fetches the revocation list: its network I/O (up to TOKEN_REVOKE_URL_TIMEOUT per step)
// never delays the peer exchange. It only uses its own pool, the configuration and the cache file.
static void *APR_THREAD_FUNC revokeFetchThread(apr_thread_t *thread, void *data) {
    server_rec *s = data;
    apr_pool_t *pool = apr_thread_pool_get(thread);
    revoke_fetch_t st;
    initRevokeFetch(&st, pool);
    for (;;) {
        revokeFetchOnce(&st, pool, s);
        apr_sleep(apr_time_from_sec(TOKEN_REVOKE_URL_INTERVAL));
    }
    return NULL;
}
#endif

// Entry point of the forked daemon process; never returns. It ends with _exit(): exit() could run the cleanups of the
// inherited pools, which would remove the mutexes and the shared memory still used by the parent and the children.
static void daemonMain(apr_pool_t *pconf, server_rec *s) {
    // The parent's handlers (graceful restart and stop) must not run here; SIGTERM ends the daemon
    apr_signal(SIGTERM, SIG_DFL);
    apr_signal(SIGHUP, SIG_IGN);
    apr_signal(SIGUSR1, SIG_IGN);
#ifdef SIGWINCH
    apr_signal(SIGWINCH, SIG_IGN);
#endif
    apr_signal(SIGPIPE, SIG_IGN);
    apr_signal(SIGCHLD, SIG_DFL);

    apr_pool_t *pool;
    if (apr_pool_create(&pool, pconf) != APR_SUCCESS) {
        _exit(1);
    }

    childInitState(pool, s);

    // The socket is bound already; from here on the daemon runs as the httpd user
    if (ap_run_drop_privileges(pool, s) != 0) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, 0, s, "repudiatord: couldn't drop privileges");
        _exit(1);
    }

    daemon_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.pool = pool;
    ctx.server = s;
    ctx.cfg = ap_get_module_config(s->module_config, &repudiator_module);
    if (apr_generate_random_bytes((unsigned char *) &ctx.nodeId, sizeof(ctx.nodeId)) != APR_SUCCESS) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, 0, s, "repudiatord: couldn't generate the node id");
        _exit(1);
    }

    if (exportEnabled()) {
        statsDaemonInit(pool, s);
    }

    if (tokenRevokeUrlEnabled()) {
#if APR_HAS_THREADS
        apr_thread_t *thread;
        apr_threadattr_t *attr;
        apr_status_t rv = apr_threadattr_create(&attr, pool);
        if (rv == APR_SUCCESS) {
            apr_threadattr_detach_set(attr, 1);
            rv = apr_thread_create(&thread, attr, revokeFetchThread, s, pool);
        }
        if (rv != APR_SUCCESS) {
            ap_log_error(APLOG_MARK, APLOG_CRIT, rv, s, "repudiatord: couldn't start fetching the revocation list");
        }
#else
        ap_log_error(APLOG_MARK, APLOG_CRIT, 0, s, "repudiatord: RepudiatorTokenRevokeURL needs APR with threads");
#endif
    }

    ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, s,
                 "repudiatord started (pid %d, %d peers, stats server %s, emergency rate %ld, revocation list %s)",
                 (int) getpid(), repudiator_peer.numPeers,
                 exportEnabled() ? repudiator_stats.serverName : "none", repudiator_peer.emergencyRate,
                 tokenRevokeUrlEnabled() ? repudiator_token.revokeUrl : "none");

    daemonLoop(&ctx);
    _exit(0);
}

// --------------------------------------------------------------------------------------------------------------------
// Daemon lifecycle (parent)
// --------------------------------------------------------------------------------------------------------------------

// The running daemon of the current configuration generation, NULL if none; only valid in the parent (owner)
static apr_proc_t *repudiator_daemon_proc = NULL;
static pid_t repudiator_daemon_owner = 0;
static apr_pool_t *repudiator_daemon_pconf = NULL;
static server_rec *repudiator_daemon_server = NULL;

static apr_status_t startDaemon(void);

// Called by the MPM for the registered daemon: restarts it if it died, lets go of it on a restart of httpd (the
// cleanup of the configuration pool stops it then).
static void daemonMaintenance(const int reason, void *data, __attribute__((unused)) apr_wait_t status) {
    apr_proc_t *proc = data;

    switch (reason) {
        case APR_OC_REASON_DEATH:
        case APR_OC_REASON_LOST:
            apr_proc_other_child_unregister(data);
            if (proc == repudiator_daemon_proc) {
                repudiator_daemon_proc = NULL;

                // On a stop the parent signals its whole process group, the daemon included: don't restart it then
                int state;
                if (ap_mpm_query(AP_MPMQ_MPM_STATE, &state) != APR_SUCCESS || state == AP_MPMQ_STOPPING) {
                    break;
                }

                ap_log_error(APLOG_MARK, APLOG_WARNING, 0, repudiator_daemon_server,
                             "repudiatord (pid %d) exited, restarting it", (int) proc->pid);
                startDaemon();
            }
            break;
        case APR_OC_REASON_RESTART:
            apr_proc_other_child_unregister(data);
            break;
        default:
            break;
    }
}

// Cleanup of the configuration pool: stops the daemon on a restart or stop of httpd
static apr_status_t stopDaemon(__attribute__((unused)) void *data) {
    apr_proc_t *proc = repudiator_daemon_proc;
    if (proc == NULL || getpid() != repudiator_daemon_owner) {
        return APR_SUCCESS;
    }
    repudiator_daemon_proc = NULL;

    // No apr_proc_other_child_unregister() here: the registration is gone already (dropped by the restart notice or by
    // its own cleanup of the configuration pool, which runs first), and unregistering twice crashes
    kill(proc->pid, SIGTERM);

    const apr_time_t deadline = apr_time_now() + apr_time_from_sec(DAEMON_STOP_TIMEOUT);
    while (waitpid(proc->pid, NULL, WNOHANG) == 0) {
        if (apr_time_now() >= deadline) {
            kill(proc->pid, SIGKILL);
            waitpid(proc->pid, NULL, 0);
            break;
        }
        apr_sleep(apr_time_from_msec(10));
    }

    return APR_SUCCESS;
}

static apr_status_t startDaemon(void) {
    apr_proc_t *proc = apr_pcalloc(repudiator_daemon_pconf, sizeof(*proc));

    const apr_status_t rv = apr_proc_fork(proc, repudiator_daemon_pconf);
    if (rv == APR_INCHILD) {
        daemonMain(repudiator_daemon_pconf, repudiator_daemon_server);
    }
    if (rv != APR_INPARENT) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, rv, repudiator_daemon_server, "Couldn't start repudiatord");
        return rv;
    }

    repudiator_daemon_proc = proc;
    apr_proc_other_child_register(proc, daemonMaintenance, proc, NULL, repudiator_daemon_pconf);

    return APR_SUCCESS;
}

// Validates the peer configuration and binds the peer socket. Returns OK or an HTTP error that aborts the startup.
static int initPeers(apr_pool_t *pconf, server_rec *s) {
    if (!peersEnabled()) {
        return OK;
    }

    if (repudiator_peer.listen == NULL) {
        ap_log_error(APLOG_MARK, APLOG_EMERG, 0, s, "RepudiatorPeer needs RepudiatorPeerListen");
        return HTTP_INTERNAL_SERVER_ERROR;
    }
    if (repudiator_peer.secret == NULL || strlen(repudiator_peer.secret) < PEER_MIN_SECRET) {
        ap_log_error(APLOG_MARK, APLOG_EMERG, 0, s, "RepudiatorPeer needs RepudiatorPeerSecret with at least %d characters",
                     PEER_MIN_SECRET);
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    const repudiator_config_t *cfg = ap_get_module_config(s->module_config, &repudiator_module);
    if (cfg->powCookiePassphrase == NULL) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, s,
                     "RepudiatorPeer without RepudiatorPOWCookiePassphrase: a POW solved on one node is not accepted "
                     "by the others");
    }

    apr_socket_t *sock;
    apr_status_t rv = apr_socket_create(&sock, repudiator_peer.listen->family, SOCK_DGRAM, APR_PROTO_UDP, pconf);
    if (rv == APR_SUCCESS) {
        apr_socket_opt_set(sock, APR_SO_REUSEADDR, 1);
        rv = apr_socket_bind(sock, repudiator_peer.listen);
    }
    if (rv == APR_SUCCESS) {
        rv = apr_socket_opt_set(sock, APR_SO_NONBLOCK, 1);
    }
    if (rv != APR_SUCCESS) {
        char *addr;
        apr_sockaddr_ip_get(&addr, repudiator_peer.listen);
        ap_log_error(APLOG_MARK, APLOG_EMERG, rv, s, "Couldn't bind RepudiatorPeerListen %s:%d", addr,
                     (int) repudiator_peer.listen->port);
        return HTTP_INTERNAL_SERVER_ERROR;
    }
    repudiator_peer_socket = sock;

    return OK;
}

// Sets up the peer exchange and starts the daemon, if peers or a stats server are configured. Called in post_config
// after the shared state was created. Returns OK or an HTTP error that aborts the startup.
static int initDaemon(apr_pool_t *pconf, server_rec *s) {
    if (!daemonEnabled()) {
        return OK;
    }

    int rv = checkStatsConfig(s);
    if (rv == OK) {
        rv = initPeers(pconf, s);
    }
    if (rv != OK) {
        return rv;
    }

    repudiator_daemon_pconf = pconf;
    repudiator_daemon_server = s;
    repudiator_daemon_owner = getpid();
    // Registered before the daemon's other child registration: cleanups run in reverse order, so the registration is
    // dropped first and the stop is not taken for a crash (no restart)
    apr_pool_cleanup_register(pconf, NULL, stopDaemon, apr_pool_cleanup_null);

    return startDaemon() == APR_SUCCESS ? OK : HTTP_INTERNAL_SERVER_ERROR;
}

// Children don't use the peer socket; closing it keeps the port free for the daemon of the next generation
static void childInitPeers(void) {
    if (repudiator_peer_socket != NULL) {
        apr_socket_close(repudiator_peer_socket);
        repudiator_peer_socket = NULL;
    }
}

// Live counters of the peer exchange for the statistics handler, NULL if it is disabled
static const char *peerStatsJson(apr_pool_t *p) {
    const daemon_hdr_t *d = repudiator_state.daemon;
    if (!peersEnabled() || d == NULL) {
        return NULL;
    }

    return apr_psprintf(p,
                        "{\"mode\": \"%s\", \"daemonAlive\": %s, \"packetsSent\": %lu, \"packetsReceived\": %lu, "
                        "\"packetsRejected\": %lu, \"packetsWrongMode\": %lu, \"sendErrors\": %lu, "
                        "\"entriesSent\": %lu, \"entriesReceived\": %lu, \"outboxDropped\": %lu}",
                        repudiator_peer.counters ? "counters" : "verdict", daemonAlive(stateNow()) ? "true" : "false",
                        (unsigned long) d->packetsSent, (unsigned long) d->packetsReceived,
                        (unsigned long) d->packetsRejected, (unsigned long) d->packetsWrongMode,
                        (unsigned long) d->sendErrors, (unsigned long) d->entriesSent,
                        (unsigned long) d->entriesReceived,
                        (unsigned long) shmRingDropped(&repudiator_state.outbox));
}

// State of the emergency mode for the statistics handler, NULL if it is disabled
static const char *emergencyJson(apr_pool_t *p) {
    const daemon_hdr_t *d = repudiator_state.daemon;
    if (!emergencyEnabled() || d == NULL) {
        return NULL;
    }

    return apr_psprintf(p,
                        "{\"active\": %s, \"threshold\": %ld, \"localRate\": %u, \"totalRate\": %u, "
                        "\"since\": %ld, \"activations\": %lu}",
                        emergencyActive() ? "true" : "false", repudiator_peer.emergencyRate,
                        (unsigned int) __atomic_load_n(&d->localRate, __ATOMIC_RELAXED),
                        (unsigned int) __atomic_load_n(&d->totalRate, __ATOMIC_RELAXED),
                        (long) d->emergencySince, (unsigned long) d->emergencies);
}

// --------------------------------------------------------------------------------------------------------------------
// Directives (global only)
// --------------------------------------------------------------------------------------------------------------------

// Resolves "host:port" (IPv6 as "[addr]:port"); a port is required
static const char *parsePeerAddress(cmd_parms *cmd, const char *value, apr_sockaddr_t **out) {
    char *host;
    char *scope;
    apr_port_t port;

    if (apr_parse_addr_port(&host, &scope, &port, value, cmd->pool) != APR_SUCCESS || port == 0) {
        return apr_psprintf(cmd->pool, "%s: invalid address '%s', expected host:port", cmd->cmd->name, value);
    }

    const apr_status_t rv = apr_sockaddr_info_get(out, host, APR_UNSPEC, port, 0, cmd->pool);
    if (rv != APR_SUCCESS) {
        return apr_psprintf(cmd->pool, "%s: couldn't resolve '%s'", cmd->cmd->name, value);
    }

    return NULL;
}

static const char *setPeerListen(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    return err != NULL ? err : parsePeerAddress(cmd, value, &repudiator_peer.listen);
}

static const char *setPeer(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }
    if (repudiator_peer.numPeers >= PEER_MAX) {
        return apr_psprintf(cmd->pool, "RepudiatorPeer: at most %d peers", PEER_MAX);
    }

    apr_sockaddr_t *addr;
    if ((err = parsePeerAddress(cmd, value, &addr)) != NULL) {
        return err;
    }
    repudiator_peer.peers[repudiator_peer.numPeers++] = addr;

    return NULL;
}

static const char *setPeerSecret(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }
    repudiator_peer.secret = value;
    return NULL;
}

// Parses a number in [min, max] for a global only peer directive
static const char *parsePeerLong(cmd_parms *cmd, const char *value, const long min, const long max, long *out) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }

    char *endptr;
    errno = 0;
    const long n = strtol(value, &endptr, 0);
    if (errno || *endptr != '\0' || n < min || n > max) {
        return apr_psprintf(cmd->pool, "%s: invalid value '%s', expected %ld to %ld", cmd->cmd->name, value, min,
                            max);
    }
    *out = n;

    return NULL;
}

static const char *setPeerInterval(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    return parsePeerLong(cmd, value, 50, 60000, &repudiator_peer.interval);
}

static const char *setPeerMinCount(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    return parsePeerLong(cmd, value, 1, 1000000, &repudiator_peer.minCount);
}

static const char *setPeerMaxPackets(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    return parsePeerLong(cmd, value, 1, 1024, &repudiator_peer.maxPackets);
}

static const char *setEmergencyRate(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    return parsePeerLong(cmd, value, 0, 100000000, &repudiator_peer.emergencyRate);
}

static const char *setPeerMode(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }
    if (strcasecmp(value, "verdict") == 0) {
        repudiator_peer.counters = 0;
    } else if (strcasecmp(value, "counters") == 0) {
        repudiator_peer.counters = 1;
    } else {
        return apr_psprintf(cmd->pool, "RepudiatorPeerMode: invalid value '%s', expected verdict or counters", value);
    }
    return NULL;
}

static const char *setPeerWeight(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }

    char *endptr;
    errno = 0;
    const double w = strtod(value, &endptr);
    if (errno || *endptr != '\0' || !(w >= 0.0 && w <= 10.0)) {
        return apr_psprintf(cmd->pool, "RepudiatorPeerWeight: invalid value '%s', expected 0 to 10", value);
    }
    repudiator_peer.weight = w;

    return NULL;
}
