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

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <errno.h>
#include <unistd.h>

#ifdef PCRE2
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#else
#include <regex.h>
#endif

#include "maxminddb.h"

#include "apr.h"
#include "apr_strings.h"
#include "apr_random.h"
#include "apr_file_io.h"
#include "apr_general.h"
#include "apr_anylock.h"
#include "apr_base64.h"
#include "apr_escape.h"
#include "httpd.h"
#include "http_core.h"
#include "http_config.h"
#include "http_log.h"
#include "http_main.h"
#include "http_request.h"
#include "http_protocol.h"
#include "util_cookies.h"
#include "ap_mpm.h"

#include "json.c"
#include "sha256.c"

#include "pow_template.c"
#include "state_template.c"

module AP_MODULE_DECLARE_DATA repudiator_module;

#define _STR(x) #x
#define STR(x) _STR(x)

#ifndef REP_VERSION
#define REP_VERSION                     "dev"
#endif

#define LP_ASN                          "autonomous_system_number"

#define REP_OK                          0
#define REP_WARN                        1
#define REP_BLOCK                       2

#define REP_STATS                       "repudiator-stats"
#define REP_STATS_MAGIC_TYPE            "application/x-rep-stats"

#define POW_PASSED_COOKIE               "REP-PASSED"
#define POW_REDIRECT_URI                "redirect_uri"

#define X_HEADER_REPUTATION             "X-Reputation"

#define STATE_TEMPLATE_PLACEHOLDER      "{JSON}"
#define POW_TEMPLATE_PLACEHOLDER        "{TOKEN}"

#define FIXUP_HEADERS_OUT_FILTER        "REP_FIXUP_HEADERS_OUT"
#define FIXUP_HEADERS_ERR_FILTER        "REP_FIXUP_HEADERS_ERR"

#define DEFAULT_POW_URI                 "/rep-pow-challenge"
#define DEFAULT_POW_COOKIE_MAXAGE       3600
#define DEFAULT_POW_DIFFICULTY          16
#define DEFAULT_POW_ABOVE_REPUTATION    (-150.0)
#define DEFAULT_POW_BELOW_REPUTATION    (-1000.0)

// Lifetime of an issued (signed) POW challenge token in seconds
#define POW_CHALLENGE_TTL               300
// Size of the random HMAC key used when no RepudiatorPOWCookiePassphrase is configured
#define POW_SECRET_SIZE                 32

#define DEFAULT_EVIL_DELAY              (-1)
#define DEFAULT_WARN_REPUTATION         (-200.0)
#define DEFAULT_BLOCK_REPUTATION        (-400.0)
#define DEFAULT_PER_IP_REPUTATION       (-0.033)
#define DEFAULT_PER_NET_REPUTATION      (-0.0033)
#define DEFAULT_PER_ASN_REPUTATION      (-0.00033)
#define DEFAULT_SCAN_TIME               60
#define DEFAULT_WARN_HTTP_REPLY         HTTP_TOO_MANY_REQUESTS
#define DEFAULT_BLOCK_HTTP_REPLY        HTTP_FORBIDDEN

#define MAX_BUF_LEN 1000000

// Initial/minimum capacity of the runtime vectors (requests, networks, ASNs)
#define VEC_MIN_CAPACITY 64

// Initial/minimum number of slots of a hash index. The index is rebuilt with a load factor of <= 0.25 and grown when
// it exceeds 0.5.
#define INDEX_MIN_CAPACITY 128

// Upper bound for the backtracking steps of a single pcre2_match() call. Protects against catastrophic patterns
// (ReDoS) on attacker controlled input such as the user agent or the URI. PCRE2's built-in default is 10,000,000.
#define REGEX_MATCH_LIMIT 100000

// Bit flags: which scalars were explicitly configured in this context (including the default value)?
enum {
    REP_SET_WARN_REPUTATION = 1u << 0,
    REP_SET_BLOCK_REPUTATION = 1u << 1,
    REP_SET_PER_IP_REPUTATION = 1u << 2,
    REP_SET_PER_NET_REPUTATION = 1u << 3,
    REP_SET_PER_ASN_REPUTATION = 1u << 4,
    REP_SET_SCAN_TIME = 1u << 5,
    REP_SET_WARN_HTTP_REPLY = 1u << 6,
    REP_SET_BLOCK_HTTP_REPLY = 1u << 7,
    REP_SET_STATE_TEMPLATE = 1u << 8,
    REP_SET_POW_TEMPLATE = 1u << 9,
    REP_SET_POW_URI = 1u << 10,
    REP_SET_POW_DIFFICULTY = 1u << 11,
    REP_SET_POW_COOKIE_MAXAGE = 1u << 12,
    REP_SET_POW_ABOVE_REPUTATION = 1u << 13,
    REP_SET_POW_BELOW_REPUTATION = 1u << 14,
};

// Open addressing hash index (linear probing) over the entries of a runtime vector: maps a key to the position of its
// entry, so lookups are O(1) instead of a linear search. A slot stores position + 1 (0 = empty). Entries are only
// removed by compactVector(), after which the index is rebuilt, so no tombstones are needed.
typedef struct {
    size_t *slots;
    size_t capacity; // power of two; 0 = no index, lookups fall back to a linear search
} hash_index_t;

typedef struct {
    union {
        struct in_addr v4;
        struct in6_addr v6;
    } ip;

    union {
        struct in_addr v4;
        struct in6_addr v6;
    } mask;

    double reputation;
    char family; // AF_INET or AF_INET6
} ip_node_t;

typedef struct {
    ip_node_t *data;
    size_t size;
} ip_vector_t;

typedef struct {
#ifdef PCRE2
    pcre2_code *re;
#else
    regex_t re;
#endif
    double reputation;
} re_node_t;

typedef struct {
    re_node_t *data;
    size_t size;
} re_vector_t;

typedef struct {
    uint32_t asn;
    double reputation;
} asn_node_t;

typedef struct {
    asn_node_t *data;
    size_t size;
} asn_vector_t;

typedef struct {
    char *code;
    double reputation;
} country_node_t;

typedef struct {
    country_node_t *data;
    size_t size;
} country_vector_t;

typedef struct {
    uint32_t status;
    double reputation;
} status_node_t;

typedef struct {
    status_node_t *data;
    size_t size;
} status_vector_t;

typedef struct {
    uint32_t asn;
    size_t count;
    time_t lastSeen;
    uint64_t hash;
} asn_count_t;

typedef struct {
    apr_anylock_t mutex;
    asn_count_t *data;
    size_t size;
    size_t capacity;
    hash_index_t index;
    time_t lastClean;
} asn_count_vector_t;

typedef struct {
    ip_node_t addr;
    size_t count;
    time_t lastSeen;
    uint64_t hash;
} nw_count_t;

typedef struct {
    apr_anylock_t mutex;
    nw_count_t *data;
    size_t size;
    size_t capacity;
    hash_index_t index;
    time_t lastClean;
} nw_count_vector_t;

// ISO 3166-1 alpha-2 country code plus terminating NUL
#define COUNTRY_CODE_SIZE 3

// A request entry holds no pointers, so it can be copied as a whole (snapshots) and later be moved into shared memory.
// addr also carries the network mask of the MaxMind lookup, i.e. the key of the network entry.
typedef struct {
    uint32_t asn;
    char countryCode[COUNTRY_CODE_SIZE];
    ip_node_t addr;

    size_t count;
    time_t lastSeen;
    uint64_t hash;

    double ipReputation;
    double uaReputation;
    double uriReputation;
    double asnReputation;
    double countryReputation;
    double statusReputation;
    double reputation;
} req_node_t;

typedef struct {
    apr_anylock_t mutex;
    req_node_t *data;
    size_t size;
    size_t capacity;
    hash_index_t index;
    time_t lastClean;
} req_vector_t;

// A template, split at its placeholder at configuration time. The value is written between two parts, so no copy of
// the whole template is needed per request.
typedef struct {
    const char *data;
    apr_size_t len;
} template_part_t;

typedef struct {
    template_part_t *parts;
    int count;
} template_t;

typedef struct {
    apr_pool_t *pool;

    int enabled;
    unsigned int set;
    char *asnDBPath;
    char *countryDBPath;
    ip_vector_t ipReputation;
    re_vector_t uaReputation;
    re_vector_t uriReputation;
    asn_vector_t asnReputation;
    country_vector_t countryReputation;
    status_vector_t statusReputation;
    double warnReputation;
    double blockReputation;
    double perIPReputation;
    double perNetworkReputation;
    double perASNReputation;
    long scanTime;
    int warnHttpReply;
    int blockHttpReply;

    MMDB_s *mmdbASN;
    MMDB_s *mmdbCountry;

    template_t *stateTemplate;

    template_t *powTemplate;
    char *powURI;
    char *powCookiePassphrase;
    int powDifficulty;
    int powCookieMaxAge;
    double powAboveReputation;
    double powBelowReputation;
} repudiator_config_t;

static asn_count_vector_t *repudiator_asns = NULL;
static nw_count_vector_t *repudiator_networks = NULL;
static req_vector_t *repudiator_requests = NULL;

#ifdef PCRE2
// Shared match context (only read while matching, so it may be used by all threads). Created at configuration time.
static pcre2_match_context *repudiator_match_context = NULL;
// Match data is written by pcre2_match(), so every thread gets its own one, created on first use and reused after.
static _Thread_local pcre2_match_data *repudiator_match_data = NULL;
#endif

// Random HMAC key, generated once in the parent process (post_config) and inherited by all children.
static unsigned char *repudiator_pow_secret = NULL;

// Random SipHash key for the hash indexes (keys are attacker controlled IP addresses, so the hash must be keyed to
// prevent precomputed collisions). Generated once in the parent process (post_config).
#define HASH_KEY_SIZE 16
static unsigned char *repudiator_hash_key = NULL;


// --------------------------------------------------------------------------------------------------------------------
// Counters
// --------------------------------------------------------------------------------------------------------------------

typedef struct {
    unsigned long requests;
    unsigned long blocked;
    unsigned long warned;
    unsigned long powRequests;
    unsigned long powCIFailed;
    unsigned long powCompleted;
    time_t updated;
} counters_t;

typedef struct {
    apr_status_t enabled;
    counters_t *counter;
    apr_time_t lastUpdate;
    apr_pool_t *pool;
    server_rec *s;
    apr_anylock_t mutex;
} repudiator_counters_t;

static repudiator_counters_t *repudiator_counters = NULL;

// --------------------------------------------------------------------------------------------------------------------
// Utils
// --------------------------------------------------------------------------------------------------------------------

static void qsToTable(const char *input, apr_table_t *parms, apr_pool_t *p);

static apr_table_t *parseFormData(request_rec *r);

static void *reallocArray(void *ptr, size_t nmemb, size_t size);

static int startsWith(const char *str, const char *prefix);

static int isLocalRedirect(const char *loc);

// https://stackoverflow.com/questions/779875/what-function-is-to-replace-a-substring-from-a-string-in-c
static char *strReplace(char *orig, const char *rep, const char *with);

static const char *jsonEscape(apr_pool_t *p, const char *str);

static template_t *compileTemplate(apr_pool_t *p, const char *src, const char *placeholder);

static void writeTemplate(request_rec *r, const template_t *tpl, const char *value);

static uint32_t prefix2mask(int prefix);

static void ipv6ApplyMask(struct in6_addr *restrict addr, const struct in6_addr *restrict mask);

static int ipv6PrefixToMask(unsigned prefix, struct in6_addr *mask);

static int isInRange(const ip_node_t *range, const ip_node_t *ipNode);

static int convertAddress(const char *addr, ip_node_t *ipNode);

static char const *getClientIp(const request_rec *r);

// --------------------------------------------------------------------------------------------------------------------
// Reputation
// --------------------------------------------------------------------------------------------------------------------

static int parseIPReputation(ip_vector_t *ipReputation, const char *ipm, const char *rep);

static int parseRegexReputation(re_vector_t *reVector, const char *regex, const char *rep);

static int parseASNReputation(asn_vector_t *asnVector, const char *asn, const char *rep);

static int parseCountryReputation(apr_pool_t *p, country_vector_t *countryVector, const char *code, const char *rep);

static int parseStatusReputation(status_vector_t *statusVector, const char *ret, const char *rep);

static double calcIPReputation(const ip_vector_t *ipReputation, const ip_node_t *ipNode);

static double calcRegexReputation(const re_vector_t *reVector, const char *str);

static double calcASNReputation(const asn_vector_t *asnVector, uint32_t asn);

static double calcCountryReputation(const country_vector_t *countryVector, const char *code);

static double calcStatusReputation(const status_vector_t *statusVector, uint32_t status);

static uint32_t lookupIPInfo(const MMDB_s *mmdb, ip_node_t *node);

static char *lookupCountryInfo(apr_pool_t *p, const MMDB_s *mmdb, const ip_node_t *node);

// State store: all access to the runtime tables (requests, networks, ASNs) goes through these functions. They lock
// internally and only hand out snapshots, never pointers into the tables.

static int addRequest(const repudiator_config_t *cfg, const ip_node_t *ip, uint32_t asn, const char *countryCode,
                      const char *userAgent, const char *uri, time_t timestamp, req_node_t *out);

static int getRequest(const ip_node_t *ip, req_node_t *out);

static void storeRequestReputation(const ip_node_t *ip, double reputation, int powPassed);

static void addRequestStatusReputation(const ip_node_t *ip, double reputation);

static int incNetworkCount(const ip_node_t *addr, time_t update, time_t scanTime);

static size_t getNetworkCount(const ip_node_t *addr);

static int incASNCount(uint32_t asn, time_t update, time_t scanTime);

static size_t getASNCount(uint32_t asn);

static void cleanState(time_t now, time_t before);

// Table internals, only called by the state store functions above

static long findRequest(const req_vector_t *requests, const ip_node_t *ip);

static int growVector(void **data, size_t size, size_t *capacity, size_t elemSize);

typedef int (*index_match_fn)(const void *elem, const void *key);

static uint64_t sipHash24(const unsigned char key[HASH_KEY_SIZE], const void *data, size_t len);

static uint64_t hashKey(const void *data, size_t len);

static long indexFind(const hash_index_t *index, const void *data, size_t count, size_t elemSize, size_t hashOffset,
                      uint64_t hash, const void *key, index_match_fn match);

static void indexFree(hash_index_t *index);

static int indexRebuild(hash_index_t *index, const void *data, size_t count, size_t elemSize, size_t hashOffset);

static int indexAdd(hash_index_t *index, const void *data, size_t count, size_t elemSize, size_t hashOffset);

static size_t compactVector(void **data, size_t size, size_t *capacity, size_t elemSize, size_t lastSeenOffset,
                            time_t before);

static void cleanRequests(req_vector_t *requests, time_t now, time_t before);

static long findNetwork(const nw_count_vector_t *networks, const ip_node_t *addr);

static void cleanNetworks(nw_count_vector_t *networks, time_t now, time_t before);

static long findASN(const asn_count_vector_t *asns, uint32_t asn);

static void cleanASNs(asn_count_vector_t *asns, time_t now, time_t before);

static int reputationState(const repudiator_config_t *cfg, double reputation);

static double calcReputation(const repudiator_config_t *cfg, const req_node_t *reqNode, int type);

static int accessChecker(request_rec *r);

static int doHeaders(const repudiator_config_t *cfg, request_rec *r, apr_table_t *headers);

static int handleStatusCode(const repudiator_config_t *cfg, request_rec *r);

static apr_status_t headersOutputFilter(ap_filter_t *f, apr_bucket_brigade *in);

static apr_status_t headersErrorFilter(ap_filter_t *f, apr_bucket_brigade *in);

// --------------------------------------------------------------------------------------------------------------------
// POW Challenge
// --------------------------------------------------------------------------------------------------------------------

static int countLeadingZeroBits(const uint8_t *hash, size_t nbytes);

static void hmacSha256(const unsigned char *key, size_t keyLen, const unsigned char *msg, size_t msgLen,
                       uint8_t out[SHA256_BYTES_SIZE]);

static int powHmacHex(const repudiator_config_t *cfg, const char *msg, char out[SHA256_HEX_SIZE]);

static int constTimeEquals(const char *a, const char *b, size_t n);

static void powGenerateRandomChallenge(char *challenge, size_t bytes);

static int powValidateClientInfo(const char *ci);

static int powCheckClientInfo(JsonValue *cijson);

static int powCookieHandler(request_rec *r);

static int powChallenge(request_rec *r);

// --------------------------------------------------------------------------------------------------------------------
// Counters
// --------------------------------------------------------------------------------------------------------------------

static const char *statsFilename(apr_pool_t *pool);

static apr_status_t statsEnabled(apr_pool_t *pool);

static apr_status_t readStats(apr_pool_t *pool, counters_t *counters);

static apr_status_t addStats(apr_pool_t *pool, const counters_t *delta);

static apr_status_t updateStats();

static void incCounter(unsigned long *counter);

static void incNumRequests();

static void incNumBlocked();

static void incNumWarned();

static void incNumPOWRequests();

static void incNumPOWCIFailed();

static void incNumPOWCompleted();

static int counterStats(request_rec *r);

// --------------------------------------------------------------------------------------------------------------------
// Utils
// --------------------------------------------------------------------------------------------------------------------

static void *reallocArray(void *ptr, const size_t nmemb, const size_t size) {
    if (size && nmemb > SIZE_MAX / size) {
        errno = ENOMEM;
        return NULL;
    }

    void *tmp;

    if (ptr == NULL) {
        tmp = malloc(nmemb * size);
    } else {
        tmp = realloc(ptr, nmemb * size);
    }

    if (tmp == NULL) {
        errno = ENOMEM;
        return NULL;
    }

    ptr = tmp;

    return ptr;
}

#define SIP_ROTL(x, b) (uint64_t) (((x) << (b)) | ((x) >> (64 - (b))))
#define SIP_ROUND                                                       \
    do {                                                                \
        v0 += v1; v1 = SIP_ROTL(v1, 13); v1 ^= v0; v0 = SIP_ROTL(v0, 32); \
        v2 += v3; v3 = SIP_ROTL(v3, 16); v3 ^= v2;                      \
        v0 += v3; v3 = SIP_ROTL(v3, 21); v3 ^= v0;                      \
        v2 += v1; v1 = SIP_ROTL(v1, 17); v1 ^= v2; v2 = SIP_ROTL(v2, 32); \
    } while (0)

static uint64_t sipLoad64(const unsigned char *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | p[i];
    }
    return v;
}

// SipHash-2-4 (Aumasson/Bernstein): a keyed hash that is resistant against hash flooding.
static uint64_t sipHash24(const unsigned char key[HASH_KEY_SIZE], const void *data, const size_t len) {
    const unsigned char *in = data;
    const uint64_t k0 = sipLoad64(key);
    const uint64_t k1 = sipLoad64(key + 8);

    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    const unsigned char *end = in + len - (len % 8);
    for (; in != end; in += 8) {
        const uint64_t m = sipLoad64(in);
        v3 ^= m;
        SIP_ROUND;
        SIP_ROUND;
        v0 ^= m;
    }

    uint64_t b = (uint64_t) len << 56;
    for (size_t i = 0; i < len % 8; ++i) {
        b |= (uint64_t) in[i] << (8 * i);
    }

    v3 ^= b;
    SIP_ROUND;
    SIP_ROUND;
    v0 ^= b;

    v2 ^= 0xff;
    SIP_ROUND;
    SIP_ROUND;
    SIP_ROUND;
    SIP_ROUND;

    return v0 ^ v1 ^ v2 ^ v3;
}

#undef SIP_ROUND
#undef SIP_ROTL

static uint64_t hashKey(const void *data, const size_t len) {
    static const unsigned char zeroKey[HASH_KEY_SIZE] = {0};
    return sipHash24(repudiator_hash_key != NULL ? repudiator_hash_key : zeroKey, data, len);
}

// Returns the position of the entry matching key, or -1. Without an index (OOM) a linear search is done instead.
static long indexFind(const hash_index_t *index, const void *data, const size_t count, const size_t elemSize,
                      const size_t hashOffset, const uint64_t hash, const void *key, const index_match_fn match) {
    const char *base = data;

    if (index->capacity == 0) {
        for (size_t i = 0; i < count; ++i) {
            if (match(base + i * elemSize, key)) {
                return (long) i;
            }
        }
        return -1;
    }

    // terminates: the load factor is kept <= 0.5, so there is always an empty slot
    const size_t mask = index->capacity - 1;
    for (size_t i = (size_t) hash & mask;; i = (i + 1) & mask) {
        const size_t slot = index->slots[i];
        if (slot == 0) {
            return -1;
        }

        const char *elem = base + (slot - 1) * elemSize;
        uint64_t elemHash;
        memcpy(&elemHash, elem + hashOffset, sizeof(elemHash));

        if (elemHash == hash && match(elem, key)) {
            return (long) (slot - 1);
        }
    }
}

static void indexInsert(hash_index_t *index, const size_t pos, const uint64_t hash) {
    const size_t mask = index->capacity - 1;
    size_t i = (size_t) hash & mask;
    while (index->slots[i] != 0) {
        i = (i + 1) & mask;
    }
    index->slots[i] = pos + 1;
}

static void indexFree(hash_index_t *index) {
    free(index->slots);
    index->slots = NULL;
    index->capacity = 0;
}

// (Re)builds the index for all entries. On OOM the index is dropped and lookups fall back to a linear search, so the
// result is always correct. Returns 0 on success, -1 on OOM.
static int indexRebuild(hash_index_t *index, const void *data, const size_t count, const size_t elemSize,
                        const size_t hashOffset) {
    size_t capacity = INDEX_MIN_CAPACITY;
    while (capacity / 4 < count) {
        if (capacity > SIZE_MAX / 2 / sizeof(*index->slots)) {
            indexFree(index);
            return -1;
        }
        capacity *= 2;
    }

    if (capacity != index->capacity) {
        size_t *slots = calloc(capacity, sizeof(*slots));
        if (slots == NULL) {
            indexFree(index);
            return -1;
        }
        free(index->slots);
        index->slots = slots;
        index->capacity = capacity;
    } else {
        memset(index->slots, 0, capacity * sizeof(*index->slots));
    }

    const char *base = data;
    for (size_t i = 0; i < count; ++i) {
        uint64_t hash;
        memcpy(&hash, base + i * elemSize + hashOffset, sizeof(hash));
        indexInsert(index, i, hash);
    }

    return 0;
}

// Adds the last entry (position count - 1) to the index, growing it if the load factor would exceed 0.5.
static int indexAdd(hash_index_t *index, const void *data, const size_t count, const size_t elemSize,
                    const size_t hashOffset) {
    if (index->capacity == 0 || count > index->capacity / 2) {
        return indexRebuild(index, data, count, elemSize, hashOffset);
    }

    uint64_t hash;
    memcpy(&hash, (const char *) data + (count - 1) * elemSize + hashOffset, sizeof(hash));
    indexInsert(index, count - 1, hash);

    return 0;
}

// Only local absolute paths are allowed as redirect target. Rejects protocol relative URLs ("//host", "/\host")
// and control characters, which browsers strip before parsing (e.g. "/\t/host" becomes "//host").
static int isLocalRedirect(const char *loc) {
    if (loc == NULL || loc[0] != '/' || loc[1] == '/' || loc[1] == '\\') {
        return 0;
    }

    for (const unsigned char *c = (const unsigned char *) loc; *c != '\0'; ++c) {
        if (*c < 0x20 || *c == 0x7f) {
            return 0;
        }
    }

    return 1;
}

static int startsWith(const char *str, const char *prefix) {
    while (*prefix && *str == *prefix) ++str, ++prefix;
    return *prefix == 0;
}

static char *strReplace(char *orig, const char *rep, const char *with) {
    char *result; // the return string
    char *ins; // the next insert point
    char *tmp; // varies
    size_t len_rep; // length of rep (the string to remove)
    size_t len_with; // length of with (the string to replace rep with)
    size_t len_front; // distance between rep and end of last rep
    size_t count; // number of replacements

    // sanity checks and initialization
    if (!orig || !rep)
        return NULL;
    len_rep = strlen(rep);
    if (len_rep == 0)
        return NULL; // empty rep causes infinite loop during count
    if (!with)
        with = "";
    len_with = strlen(with);

    // count the number of replacements needed
    ins = orig;
    for (count = 0; (tmp = strstr(ins, rep)); ++count) {
        ins = tmp + len_rep;
    }

    tmp = result = malloc(strlen(orig) + (len_with - len_rep) * count + 1);

    if (!result)
        return NULL;

    // first time through the loop, all the variable are set correctly
    // from here on,
    //    tmp points to the end of the result string
    //    ins points to the next occurrence of rep in orig
    //    orig points to the remainder of orig after "end of rep"
    while (count--) {
        ins = strstr(orig, rep);
        len_front = ins - orig;
        tmp = strncpy(tmp, orig, len_front) + len_front;
        tmp = strcpy(tmp, with) + len_with;
        orig += len_front + len_rep; // move to next "end of rep"
    }
    strcpy(tmp, orig);
    return result;
}

// Escapes a string for use inside a JSON string literal (quotes, backslash and control characters).
static const char *jsonEscape(apr_pool_t *p, const char *str) {
    static const char hex[] = "0123456789abcdef";

    if (str == NULL) {
        return "";
    }

    // worst case: every character becomes \u00XX
    char *out = apr_palloc(p, strlen(str) * 6 + 1);
    char *o = out;

    for (const unsigned char *c = (const unsigned char *) str; *c != '\0'; ++c) {
        switch (*c) {
            case '"': *o++ = '\\'; *o++ = '"'; break;
            case '\\': *o++ = '\\'; *o++ = '\\'; break;
            case '\b': *o++ = '\\'; *o++ = 'b'; break;
            case '\f': *o++ = '\\'; *o++ = 'f'; break;
            case '\n': *o++ = '\\'; *o++ = 'n'; break;
            case '\r': *o++ = '\\'; *o++ = 'r'; break;
            case '\t': *o++ = '\\'; *o++ = 't'; break;
            default:
                if (*c < 0x20) {
                    *o++ = '\\'; *o++ = 'u'; *o++ = '0'; *o++ = '0';
                    *o++ = hex[*c >> 4];
                    *o++ = hex[*c & 0x0f];
                } else {
                    *o++ = (char) *c;
                }
        }
    }
    *o = '\0';

    return out;
}

static template_t *compileTemplate(apr_pool_t *p, const char *src, const char *placeholder) {
    if (src == NULL) {
        return NULL;
    }

    const size_t plen = strlen(placeholder);

    int count = 1;
    for (const char *c = src; (c = strstr(c, placeholder)) != NULL; c += plen) {
        ++count;
    }

    template_t *tpl = apr_palloc(p, sizeof(*tpl));
    tpl->parts = apr_palloc(p, sizeof(*tpl->parts) * count);
    tpl->count = count;

    const char *start = src;
    for (int i = 0; i < count; ++i) {
        const char *end = i + 1 < count ? strstr(start, placeholder) : start + strlen(start);
        tpl->parts[i].data = start;
        tpl->parts[i].len = (apr_size_t) (end - start);
        start = end + plen;
    }

    return tpl;
}

// Writes the template with value inserted at every placeholder.
static void writeTemplate(request_rec *r, const template_t *tpl, const char *value) {
    const apr_size_t vlen = strlen(value);

    for (int i = 0; i < tpl->count; ++i) {
        ap_rwrite(tpl->parts[i].data, (int) tpl->parts[i].len, r);
        if (i + 1 < tpl->count) {
            ap_rwrite(value, (int) vlen, r);
        }
    }
}

static void qsToTable(const char *input, apr_table_t *parms, apr_pool_t *p) {
    char *strtok_state;

    if (input == NULL) {
        return;
    }

    char *query_string = apr_pstrdup(p, input);

    char *key = apr_strtok(query_string, "&", &strtok_state);
    while (key) {
        char *value = strchr(key, '=');
        if (value) {
            *value = '\0';
            value++;
        } else {
            value = "1";
        }
        ap_unescape_url(key);
        ap_unescape_url(value);
        apr_table_set(parms, key, value);
        key = apr_strtok(NULL, "&", &strtok_state);
    }
}

static apr_table_t *parseFormData(request_rec *r) {
    apr_array_header_t *pairs = NULL;
    apr_off_t len;
    apr_size_t size;

    const int res = ap_parse_form_data(r, NULL, &pairs, -1, HUGE_STRING_LEN);
    if (res != OK || !pairs) return NULL;

    apr_table_t *tbl = apr_table_make(r->pool, pairs->nelts + 1);

    while (pairs && !apr_is_empty_array(pairs)) {
        ap_form_pair_t *pair = (ap_form_pair_t *) apr_array_pop(pairs);
        apr_brigade_length(pair->value, 1, &len);
        size = (apr_size_t) len;
        char *buffer = apr_palloc(r->pool, size + 1);
        apr_brigade_flatten(pair->value, buffer, &size);
        buffer[len] = 0;
        apr_table_set(tbl, apr_pstrdup(r->pool, pair->name), buffer);
    }

    return tbl;
}

static char const *getClientIp(const request_rec *r) {
#if AP_SERVER_MAJORVERSION_NUMBER == 2 && AP_SERVER_MINORVERSION_NUMBER == 4
    return r->useragent_ip;
#else
    return r->connection->remote_ip;
#endif
}

static uint32_t prefix2mask(int prefix) {
    if (prefix <= 0)
        return htonl(0U);

    if (prefix >= 32)
        return htonl(UINT32_MAX);

    return htonl(UINT32_MAX << (32 - prefix));
}

static void ipv6ApplyMask(struct in6_addr *restrict addr, const struct in6_addr *restrict mask) {
    for (size_t i = 0; i < sizeof(struct in6_addr); i++) {
        addr->s6_addr[i] &= mask->s6_addr[i];
    }
}

static int ipv6PrefixToMask(const unsigned prefix, struct in6_addr *mask) {
    struct in6_addr in6;
    int i, j;

    if (prefix > 128)
        return -1;

    memset(&in6, 0x0, sizeof(in6));
    for (i = (int) prefix, j = 0; i > 0; i -= 8, j++) {
        if (i >= 8) {
            in6.s6_addr[j] = 0xff;
        } else {
            in6.s6_addr[j] = (unsigned long) (0xffU << (8 - i));
        }
    }

    memcpy(mask, &in6, sizeof(*mask));
    return 0;
}

static int isInRange(const ip_node_t *range, const ip_node_t *ipNode) {
    if (range->family != ipNode->family) {
        return 0;
    }

    if (range->family == AF_INET) {
        const unsigned long ip = ntohl(ipNode->ip.v4.s_addr);
        const unsigned long fip = ntohl(range->ip.v4.s_addr & range->mask.v4.s_addr);
        const unsigned long lip = ntohl(range->ip.v4.s_addr | ~(range->mask.v4.s_addr));

        return fip <= ip && lip >= ip;
    }

    struct in6_addr network = range->ip.v6;
    ipv6ApplyMask(&network, &range->mask.v6);

    struct in6_addr ip = ipNode->ip.v6;
    ipv6ApplyMask(&ip, &range->mask.v6);

    return memcmp(&ip, &network, sizeof(network)) == 0;
}

// Returns 0 on success, -1 if the address is missing or invalid.
static int convertAddress(const char *addr, ip_node_t *ipNode) {
    if (addr == NULL) {
        return -1;
    }

    memset(ipNode, 0, sizeof(*ipNode));

    int rc;
    if (strchr(addr, ':') != NULL) {
        ipNode->family = AF_INET6;
        rc = inet_pton(AF_INET6, addr, &ipNode->ip.v6);
    } else {
        ipNode->family = AF_INET;
        rc = inet_pton(AF_INET, addr, &ipNode->ip.v4);
    }

    // inet_pton() returns 1 on success, 0 for an unparsable address and -1 for an unsupported family
    return rc == 1 ? 0 : -1;
}

// --------------------------------------------------------------------------------------------------------------------
// Reputation
// --------------------------------------------------------------------------------------------------------------------

static int parseIPReputation(ip_vector_t *ipReputation, const char *ipm, const char *rep) {
    int rc = 0;
    int pos = 0;
    int m = 0;
    char family = AF_INET;
    char addr[128] = {0};
    char mask[128] = {0};

    for (size_t i = 0; i < strlen(ipm); i++) {
        if (ipm[i] == ':') {
            family = AF_INET6;
        }
        if (ipm[i] != '|') {
            if (ipm[i] == '/') {
                addr[pos] = '\0';
                pos = 0;
                m = 1;
                continue;
            }

            if (m == 0) {
                if (pos < sizeof(addr) - 1) {
                    addr[pos] = ipm[i];
                    ++pos;
                }
            } else {
                if (pos < sizeof(mask) - 1) {
                    mask[pos] = ipm[i];
                    ++pos;
                }
            }
        } else {
            break;
        }
    }

    if (m == 1) {
        mask[pos] = '\0';
    }

    int prefix = (int) strtol(mask, NULL, 10);
    struct in_addr ipv4, mv4 = {};
    struct in6_addr ipv6, mv6 = {};

    if (family == AF_INET) {
        rc = inet_pton(AF_INET, addr, &ipv4);
        mv4.s_addr = prefix2mask(strlen(mask) == 0 ? 32 : prefix);
    } else {
        rc = inet_pton(AF_INET6, addr, &ipv6);
        ipv6PrefixToMask(strlen(mask) == 0 ? 128 : prefix, &mv6);
    }

    if (rc != 0) {
        ip_node_t *node = reallocArray(ipReputation->data, ipReputation->size + 1, sizeof(*(ipReputation->data)));
        if (!node) {
            return -1;
        }

        ipReputation->data = node;

        if (family == AF_INET) {
            ipReputation->data[ipReputation->size++] = (ip_node_t){
                .family = AF_INET,
                .ip.v4 = ipv4,
                .mask.v4 = mv4,
                .reputation = strtod(rep, NULL)
            };
        } else {
            ipReputation->data[ipReputation->size++] = (ip_node_t){
                .family = AF_INET6,
                .ip.v6 = ipv6,
                .mask.v6 = mv6,
                .reputation = strtod(rep, NULL)
            };
        }

        rc = 0;
    } else {
        rc = -2;
    }

    return rc;
}

static int parseRegexReputation(re_vector_t *reVector, const char *regex, const char *rep) {
    int rc = 0;

    if (strlen(regex) != 0 && strlen(rep) != 0) {
#ifdef PCRE2
        int errornumber;
        PCRE2_SIZE erroroffset;

        PCRE2_SPTR pattern = (PCRE2_SPTR) regex;

        pcre2_code *re = pcre2_compile(
            pattern, /* the pattern */
            PCRE2_ZERO_TERMINATED, /* indicates pattern is zero-terminated */
            PCRE2_NO_AUTO_CAPTURE | PCRE2_CASELESS,
            /* No numbered capturing parentheses, case-insensitive like REG_ICASE */
            &errornumber, /* for error number */
            &erroroffset, /* for error offset */
            NULL); /* use default compile context */

        if (re == NULL) {
            PCRE2_UCHAR errbuf[256];
            pcre2_get_error_message(errornumber, errbuf, sizeof(errbuf));
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                         "Invalid regular expression '%s' at offset %d: %s", regex, (int) erroroffset,
                         (const char *) errbuf);
            rc = -2;
        } else {
            // JIT compiled patterns match considerably faster. If JIT isn't available, pcre2_match() transparently
            // falls back to the interpreter, so a failure here is not an error.
            const int jrc = pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);
            if (jrc != 0) {
                ap_log_error(APLOG_MARK, APLOG_DEBUG, 0, ap_server_conf,
                             "JIT compilation of '%s' not available (%d), using interpreter", regex, jrc);
            }

            if (repudiator_match_context == NULL) {
                repudiator_match_context = pcre2_match_context_create(NULL);
                if (repudiator_match_context == NULL) {
                    pcre2_code_free(re);
                    return -1;
                }
                pcre2_set_match_limit(repudiator_match_context, REGEX_MATCH_LIMIT);
            }

            re_node_t *node = reallocArray(reVector->data, reVector->size + 1, sizeof(*(reVector->data)));
            if (!node) {
                pcre2_code_free(re);
                return -1;
            }

            reVector->data = node;
            reVector->data[reVector->size++] = (re_node_t){
                .re = re,
                .reputation = strtod(rep, NULL)
            };
        }
#else
        regex_t re;
        rc = regcomp(&re, regex, REG_EXTENDED | REG_ICASE);

        if (!rc) {
            re_node_t *node = reallocArray(reVector->data, reVector->size + 1, sizeof(*(reVector->data)));
            if (!node) {
                return -1;
            }

            reVector->data = node;
            reVector->data[reVector->size++] = (re_node_t){
                .re = re,
                .reputation = strtod(rep, NULL)
            };
        }
#endif
    }

    return rc;
}

static int parseASNReputation(asn_vector_t *asnVector, const char *asn, const char *rep) {
    int rc = 0;

    if (strlen(asn) != 0 && strlen(rep) != 0) {
        asn_node_t *node = reallocArray(asnVector->data, asnVector->size + 1, sizeof(*(asnVector->data)));
        if (!node) {
            return -1;
        }

        asnVector->data = node;
        asnVector->data[asnVector->size++] = (asn_node_t){
            .asn = strtol(asn, NULL, 10),
            .reputation = strtod(rep, NULL)
        };
    } else {
        rc = -2;
    }

    return rc;
}

static int parseCountryReputation(apr_pool_t *p, country_vector_t *countryVector, const char *code, const char *rep) {
    int rc = 0;

    if (strlen(code) != 0 && strlen(rep) != 0) {
        country_node_t *node = reallocArray(countryVector->data, countryVector->size + 1,
                                            sizeof(*(countryVector->data)));
        if (!node) {
            return -1;
        }

        countryVector->data = node;
        countryVector->data[countryVector->size++] = (country_node_t){
            .code = apr_pstrdup(p, code),
            .reputation = strtod(rep, NULL)
        };
    } else {
        rc = -2;
    }

    return rc;
}

static int parseStatusReputation(status_vector_t *statusVector, const char *ret, const char *rep) {
    int rc = 0;

    if (strlen(ret) != 0 && strlen(rep) != 0) {
        uint32_t status = strtol(ret, NULL, 10);
        if (status < 99 || status > 599) {
            rc = -2;
        } else {
            status_node_t *node = reallocArray(statusVector->data, statusVector->size + 1,
                                               sizeof(*(statusVector->data)));
            if (!node) {
                return -1;
            }

            statusVector->data = node;
            statusVector->data[statusVector->size++] = (status_node_t){
                .status = status,
                .reputation = strtod(rep, NULL)
            };
        }
    } else {
        rc = -2;
    }

    return rc;
}

double calcIPReputation(const ip_vector_t *ipReputation, const ip_node_t *ipNode) {
    double rc = 0.0;
    for (size_t i = 0; i < ipReputation->size; ++i) {
        const ip_node_t *node = &ipReputation->data[i];
        if (node->family == ipNode->family) {
            if ((node->family == AF_INET && (node->ip.v4.s_addr == ipNode->ip.v4.s_addr || isInRange(node, ipNode))) ||
                (node->family == AF_INET6 && (memcmp(&node->ip.v6, &ipNode->ip.v6, sizeof(node->ip.v6)) == 0 ||
                                              isInRange(node, ipNode)))) {
                rc += node->reputation;
            }
        }
    }
    return rc;
}

double calcRegexReputation(const re_vector_t *reVector, const char *str) {
    double ret = 0.0;

    if (str == NULL || *str == '\0' || reVector->size == 0) {
        return ret;
    }

#ifdef PCRE2
    // One small ovector is enough: only the match result is needed. The match data is reused by this thread.
    if (repudiator_match_data == NULL) {
        repudiator_match_data = pcre2_match_data_create(1, NULL);
    }
    if (repudiator_match_data == NULL || repudiator_match_context == NULL) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "Regex matching: OOM");
        return ret;
    }

    const PCRE2_SPTR subject = (PCRE2_SPTR) str;
    const size_t subject_length = strlen(str);

    for (size_t i = 0; i < reVector->size; ++i) {
        const re_node_t *node = &reVector->data[i];

        int rc = pcre2_match(
            node->re, /* the compiled pattern */
            subject, /* the subject string */
            subject_length, /* the length of the subject */
            0, /* start at offset 0 in the subject */
            0, /* default options */
            repudiator_match_data, /* block for storing the result */
            repudiator_match_context); /* match limit */

        if (rc == PCRE2_ERROR_JIT_STACKLIMIT) {
            // The default JIT stack (32 KiB) is too small for this pattern/subject: retry with the interpreter,
            // which is still bounded by the match limit.
            rc = pcre2_match(node->re, subject, subject_length, 0, PCRE2_NO_JIT, repudiator_match_data,
                             repudiator_match_context);
        }

        if (rc >= 0) {
            ret += node->reputation;
        } else if (rc != PCRE2_ERROR_NOMATCH) {
            // e.g. PCRE2_ERROR_MATCHLIMIT: punishment for this too
            PCRE2_UCHAR errbuf[256];
            pcre2_get_error_message(rc, errbuf, sizeof(errbuf));
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf, "Regex matching failed: %s",
                         (const char *) errbuf);

            ret += node->reputation;
        }
    }
#else
    for (size_t i = 0; i < reVector->size; ++i) {
        const re_node_t *node = &reVector->data[i];

        if (!regexec(&node->re, str, 0, NULL, 0)) {
            ret += node->reputation;
        }
    }
#endif

    return ret;
}

double calcASNReputation(const asn_vector_t *asnVector, const uint32_t asn) {
    const asn_node_t *wnode = NULL;
    for (size_t i = 0; i < asnVector->size; ++i) {
        const asn_node_t *node = &asnVector->data[i];
        if (node->asn == asn) {
            return node->reputation;
        }
        if (node->asn == 0) {
            wnode = node;
        }
    }

    if (wnode != NULL) {
        return wnode->reputation;
    }

    return 0.0;
}

double calcCountryReputation(const country_vector_t *countryVector, const char *code) {
    for (size_t i = 0; i < countryVector->size; ++i) {
        const country_node_t *node = &countryVector->data[i];
        if (code != NULL && node->code != NULL && strcasecmp(node->code, code) == 0) {
            return node->reputation;
        }
    }

    return 0.0;
}

double calcStatusReputation(const status_vector_t *statusVector, const uint32_t status) {
    for (size_t i = 0; i < statusVector->size; ++i) {
        const status_node_t *node = &statusVector->data[i];
        if (node->status == status) {
            return node->reputation;
        }
    }
    return 0.0;
}

// Converts an address into a sockaddr for MMDB_lookup_sockaddr(). This avoids the round trip through inet_ntop() and
// getaddrinfo() that MMDB_lookup_string() needs.
static const struct sockaddr *toSockaddr(const ip_node_t *node, struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof(*ss));

    if (node->family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *) ss;
        sin->sin_family = AF_INET;
        sin->sin_addr = node->ip.v4;
    } else {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) ss;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = node->ip.v6;
    }

    return (const struct sockaddr *) ss;
}

uint32_t lookupIPInfo(const MMDB_s *mmdb, ip_node_t *node) {
    if (mmdb != NULL) {
        struct sockaddr_storage ss;
        int mmdb_error = MMDB_SUCCESS;

        MMDB_lookup_result_s lookup_result = MMDB_lookup_sockaddr(mmdb, toSockaddr(node, &ss), &mmdb_error);
        if (mmdb_error == MMDB_SUCCESS && lookup_result.found_entry) {
            if (node->family == AF_INET) {
                int prefix = lookup_result.netmask;
                // IPv6 databases (e.g. GeoLite2) map IPv4 into ::/96 and return an IPv6 prefix length for IPv4
                // addresses as well, see libmaxminddb(3). Without the correction every IPv4 network became a /32.
                if (mmdb->metadata.ip_version == 6) {
                    prefix = prefix >= 96 ? prefix - 96 : 32;
                }
                node->mask.v4.s_addr = prefix2mask(prefix);
            } else {
                struct in6_addr m = node->ip.v6;
                ipv6PrefixToMask(lookup_result.netmask, &m);
                node->mask.v6 = m;
            }

            uint32_t asn = 0;
            MMDB_entry_data_s entry_data;
            if (MMDB_get_value(&lookup_result.entry, &entry_data, LP_ASN, NULL) == MMDB_SUCCESS
                && entry_data.has_data && entry_data.type == MMDB_DATA_TYPE_UINT32) {
                asn = entry_data.uint32;
            }

            return asn;
        }
    }

    if (node->family == AF_INET) {
        node->mask.v4.s_addr = prefix2mask(32);
    } else {
        struct in6_addr m = node->ip.v6;
        ipv6PrefixToMask(128, &m);
        node->mask.v6 = m;
    }

    return 0;
}

// The returned country code is allocated from pool p (no free() needed).
char *lookupCountryInfo(apr_pool_t *p, const MMDB_s *mmdb, const ip_node_t *node) {
    if (mmdb == NULL) {
        return NULL;
    }

    struct sockaddr_storage ss;
    int mmdb_error = MMDB_SUCCESS;

    MMDB_lookup_result_s lookup_result = MMDB_lookup_sockaddr(mmdb, toSockaddr(node, &ss), &mmdb_error);
    if (mmdb_error != MMDB_SUCCESS || !lookup_result.found_entry) {
        return NULL;
    }

    MMDB_entry_data_s entry_data;
    if (MMDB_get_value(&lookup_result.entry, &entry_data, "country", "iso_code", NULL) == MMDB_SUCCESS
        && entry_data.has_data && entry_data.type == MMDB_DATA_TYPE_UTF8_STRING) {
        return apr_pstrmemdup(p, entry_data.utf8_string, entry_data.data_size);
    }

    return NULL;
}

static uint64_t hashRequestKey(const ip_node_t *ip) {
    return ip->family == AF_INET
               ? hashKey(&ip->ip.v4, sizeof(ip->ip.v4))
               : hashKey(&ip->ip.v6, sizeof(ip->ip.v6));
}

static int matchRequest(const void *elem, const void *key) {
    const req_node_t *node = elem;
    const ip_node_t *ip = key;

    if (node->addr.family != ip->family) {
        return 0;
    }

    return ip->family == AF_INET
               ? node->addr.ip.v4.s_addr == ip->ip.v4.s_addr
               : memcmp(&node->addr.ip.v6, &ip->ip.v6, sizeof(ip->ip.v6)) == 0;
}

static long findRequestHashed(const req_vector_t *requests, const ip_node_t *ip, const uint64_t hash) {
    return indexFind(&requests->index, requests->data, requests->size, sizeof(*(requests->data)),
                     offsetof(req_node_t, hash), hash, ip, matchRequest);
}

long findRequest(const req_vector_t *requests, const ip_node_t *ip) {
    return findRequestHashed(requests, ip, hashRequestKey(ip));
}

// Adds/updates the request entry for ip and stores a snapshot of it in *out. A snapshot is returned instead of a
// pointer because the vector may be reallocated or compacted by other threads (or cleanRequests()) once the mutex
// is released. Returns 0 on success, -1 on error.
int addRequest(const repudiator_config_t *cfg, const ip_node_t *ip, const uint32_t asn,
               const char *countryCode, const char *userAgent,
               const char *uri, const time_t timestamp, req_node_t *out) {
    if (cfg == NULL || ip == NULL || out == NULL) {
        return -1;
    }

    const double ipRep = calcIPReputation(&cfg->ipReputation, ip);
    const double uaRep = calcRegexReputation(&cfg->uaReputation, userAgent);
    const double uriRep = calcRegexReputation(&cfg->uriReputation, uri);
    const double asnRep = calcASNReputation(&cfg->asnReputation, asn);
    const double countryRep = calcCountryReputation(&cfg->countryReputation, countryCode);

    apr_status_t rv = APR_ANYLOCK_LOCK(&(repudiator_requests->mutex));
    if (rv != APR_SUCCESS) {
        return -1;
    }

    const uint64_t hash = hashRequestKey(ip);
    const long idx = findRequestHashed(repudiator_requests, ip, hash);

    if (idx == -1) {
        if (growVector((void **) &repudiator_requests->data, repudiator_requests->size,
                       &repudiator_requests->capacity, sizeof(*(repudiator_requests->data))) != 0) {
            APR_ANYLOCK_UNLOCK(&(repudiator_requests->mutex));
            return -1;
        }

        req_node_t *node = &repudiator_requests->data[repudiator_requests->size++];
        *node = (req_node_t){
            .asn = asn,
            .addr = *ip,
            .count = 1,
            .lastSeen = timestamp,
            .hash = hash
        };

        if (countryCode != NULL) {
            apr_cpystrn(node->countryCode, countryCode, sizeof(node->countryCode));
        }

        node->ipReputation = ipRep;
        node->uaReputation = uaRep;
        node->uriReputation = uriRep;
        node->asnReputation = asnRep;
        node->countryReputation = countryRep;

        *out = *node;

        indexAdd(&repudiator_requests->index, repudiator_requests->data, repudiator_requests->size,
                 sizeof(*(repudiator_requests->data)), offsetof(req_node_t, hash));

        APR_ANYLOCK_UNLOCK(&(repudiator_requests->mutex));

        return 0;
    }

    req_node_t *node = &repudiator_requests->data[idx];

    if (node->lastSeen > timestamp - cfg->scanTime) {
        if (node->count == SIZE_MAX) {
            APR_ANYLOCK_UNLOCK(&(repudiator_requests->mutex));
            return -1;
        }
        node->count++;
        node->ipReputation += ipRep;
        node->uaReputation += uaRep;
        node->uriReputation += uriRep;
        node->asnReputation += asnRep;
        node->countryReputation += countryRep;
    } else {
        // scan window expired: start over, including the status code based reputation
        node->count = 1;
        node->ipReputation = ipRep;
        node->uaReputation = uaRep;
        node->uriReputation = uriRep;
        node->asnReputation = asnRep;
        node->countryReputation = countryRep;
        node->statusReputation = 0;
    }
    node->lastSeen = timestamp;

    *out = *node;

    APR_ANYLOCK_UNLOCK(&(repudiator_requests->mutex));

    return 0;
}

// Writes the computed reputation back into the shared request entry. If powPassed is set, the content based
// reputation parts are reset as well (the client solved the POW challenge).
static void storeRequestReputation(const ip_node_t *ip, const double reputation, const int powPassed) {
    apr_status_t rv = APR_ANYLOCK_LOCK(&(repudiator_requests->mutex));
    if (rv != APR_SUCCESS) {
        return;
    }

    const long idx = findRequest(repudiator_requests, ip);
    if (idx != -1) {
        req_node_t *node = &repudiator_requests->data[idx];
        if (powPassed) {
            node->uaReputation = 0;
            node->uriReputation = 0;
            node->statusReputation = 0;
            node->countryReputation = 0;
            node->asnReputation = 0;
        }
        node->reputation = reputation;
    }

    APR_ANYLOCK_UNLOCK(&(repudiator_requests->mutex));
}

// Stores a snapshot of the request entry for ip in *out. Returns 0 if found, -1 otherwise.
static int getRequest(const ip_node_t *ip, req_node_t *out) {
    apr_status_t rv = APR_ANYLOCK_LOCK(&(repudiator_requests->mutex));
    if (rv != APR_SUCCESS) {
        return -1;
    }

    const long idx = findRequest(repudiator_requests, ip);
    if (idx != -1) {
        *out = repudiator_requests->data[idx];
    }

    APR_ANYLOCK_UNLOCK(&(repudiator_requests->mutex));

    return idx != -1 ? 0 : -1;
}

// Adds the HTTP status code based reputation to the request entry for ip (if any).
static void addRequestStatusReputation(const ip_node_t *ip, const double reputation) {
    apr_status_t rv = APR_ANYLOCK_LOCK(&(repudiator_requests->mutex));
    if (rv != APR_SUCCESS) {
        return;
    }

    const long idx = findRequest(repudiator_requests, ip);
    if (idx != -1) {
        repudiator_requests->data[idx].statusReputation += reputation;
    }

    APR_ANYLOCK_UNLOCK(&(repudiator_requests->mutex));
}

// Makes room for at least one more element. The capacity is doubled when full, so appending is amortized O(1)
// instead of a realloc() per new entry. Returns 0 on success, -1 on OOM (the vector is left untouched).
static int growVector(void **data, const size_t size, size_t *capacity, const size_t elemSize) {
    if (*data != NULL && size < *capacity) {
        return 0;
    }

    const size_t newCapacity = *capacity >= VEC_MIN_CAPACITY ? *capacity * 2 : VEC_MIN_CAPACITY;
    if (newCapacity < *capacity) {
        return -1;
    }

    void *tmp = reallocArray(*data, newCapacity, elemSize);
    if (tmp == NULL) {
        return -1;
    }

    *data = tmp;
    *capacity = newCapacity;

    return 0;
}

// Removes all entries with lastSeen < before in a single pass (O(n)). The array is only shrunk if it is used to less
// than a quarter, so a fluctuating number of entries doesn't cause a realloc() on every cleanup. Returns the new
// number of entries; *data is set to NULL if none are left.
static size_t compactVector(void **data, const size_t size, size_t *capacity, const size_t elemSize,
                            const size_t lastSeenOffset, const time_t before) {
    char *base = *data;
    size_t keep = 0;

    if (base == NULL) {
        *capacity = 0;
        return 0;
    }

    for (size_t i = 0; i < size; ++i) {
        char *elem = base + i * elemSize;
        time_t lastSeen;
        memcpy(&lastSeen, elem + lastSeenOffset, sizeof(lastSeen));

        if (lastSeen >= before) {
            if (keep != i) {
                memcpy(base + keep * elemSize, elem, elemSize);
            }
            ++keep;
        }
    }

    if (keep == 0) {
        free(base);
        *data = NULL;
        *capacity = 0;
        return 0;
    }

    if (*capacity > VEC_MIN_CAPACITY && keep < *capacity / 4) {
        size_t newCapacity = keep * 2;
        if (newCapacity < VEC_MIN_CAPACITY) {
            newCapacity = VEC_MIN_CAPACITY;
        }

        /* Shrinking is an optimization only; failure must not corrupt the live vector. */
        void *tmp = reallocArray(base, newCapacity, elemSize);
        if (tmp != NULL) {
            *data = tmp;
            *capacity = newCapacity;
        }
    }

    return keep;
}

static void cleanRequests(req_vector_t *requests, const time_t now, const time_t before) {
    apr_status_t rv = APR_ANYLOCK_LOCK(&(requests->mutex));
    if (rv != APR_SUCCESS) {
        return;
    }

    // At most once per second (timestamps have second resolution); checked under the mutex
    if (requests->lastClean != now) {
        requests->lastClean = now;
        const size_t oldSize = requests->size;
        requests->size = compactVector((void **) &requests->data, requests->size, &requests->capacity,
                                  sizeof(*(requests->data)), offsetof(req_node_t, lastSeen), before);
        if (requests->size != oldSize) {
            // positions have changed
            indexRebuild(&requests->index, requests->data, requests->size, sizeof(*(requests->data)), offsetof(req_node_t, hash));
        }
    }

    APR_ANYLOCK_UNLOCK(&(requests->mutex));
}

// A network is identified by its (masked) address and its mask, both as returned by the MaxMind lookup.
static uint64_t hashNetworkKey(const ip_node_t *addr) {
    if (addr->family == AF_INET) {
        const uint32_t key[2] = {addr->ip.v4.s_addr & addr->mask.v4.s_addr, addr->mask.v4.s_addr};
        return hashKey(key, sizeof(key));
    }

    unsigned char key[32];
    for (size_t i = 0; i < 16; ++i) {
        key[i] = addr->ip.v6.s6_addr[i] & addr->mask.v6.s6_addr[i];
    }
    memcpy(key + 16, addr->mask.v6.s6_addr, 16);

    return hashKey(key, sizeof(key));
}

static int matchNetwork(const void *elem, const void *key) {
    const nw_count_t *node = elem;
    const ip_node_t *addr = key;

    if (node->addr.family != addr->family) {
        return 0;
    }

    const int sameMask = addr->family == AF_INET
                             ? node->addr.mask.v4.s_addr == addr->mask.v4.s_addr
                             : memcmp(&node->addr.mask.v6, &addr->mask.v6, sizeof(addr->mask.v6)) == 0;

    return sameMask && isInRange(&node->addr, addr);
}

static long findNetworkHashed(const nw_count_vector_t *networks, const ip_node_t *addr, const uint64_t hash) {
    return indexFind(&networks->index, networks->data, networks->size, sizeof(*(networks->data)),
                     offsetof(nw_count_t, hash), hash, addr, matchNetwork);
}

long findNetwork(const nw_count_vector_t *networks, const ip_node_t *addr) {
    return findNetworkHashed(networks, addr, hashNetworkKey(addr));
}

int incNetworkCount(const ip_node_t *addr, const time_t update, const time_t scanTime) {
    nw_count_vector_t *networks = repudiator_networks;
    apr_status_t rv = APR_ANYLOCK_LOCK(&(networks->mutex));
    if (rv != APR_SUCCESS) {
        return -1;
    }

    const uint64_t hash = hashNetworkKey(addr);
    const long idx = findNetworkHashed(networks, addr, hash);
    if (idx != -1) {
        nw_count_t *node = &networks->data[idx];
        if (node->lastSeen < update - scanTime)
            node->count = 1;
        else
            node->count++;
        node->lastSeen = update;
    } else {
        if (growVector((void **) &networks->data, networks->size, &networks->capacity,
                       sizeof(*(networks->data))) != 0) {
            APR_ANYLOCK_UNLOCK(&(networks->mutex));
            return -1;
        }

        networks->data[networks->size++] = (nw_count_t){
            .addr = *addr,
            .count = 1,
            .lastSeen = update,
            .hash = hash
        };

        indexAdd(&networks->index, networks->data, networks->size, sizeof(*(networks->data)),
                 offsetof(nw_count_t, hash));
    }

    APR_ANYLOCK_UNLOCK(&(networks->mutex));

    return 0;
}

void cleanNetworks(nw_count_vector_t *networks, const time_t now, const time_t before) {
    apr_status_t rv = APR_ANYLOCK_LOCK(&(networks->mutex));
    if (rv != APR_SUCCESS) {
        return;
    }

    // At most once per second (timestamps have second resolution); checked under the mutex
    if (networks->lastClean != now) {
        networks->lastClean = now;
        const size_t oldSize = networks->size;
        networks->size = compactVector((void **) &networks->data, networks->size, &networks->capacity,
                                  sizeof(*(networks->data)), offsetof(nw_count_t, lastSeen), before);
        if (networks->size != oldSize) {
            // positions have changed
            indexRebuild(&networks->index, networks->data, networks->size, sizeof(*(networks->data)), offsetof(nw_count_t, hash));
        }
    }

    APR_ANYLOCK_UNLOCK(&(networks->mutex));
}

static uint64_t hashASNKey(const uint32_t asn) {
    return hashKey(&asn, sizeof(asn));
}

static int matchASN(const void *elem, const void *key) {
    return ((const asn_count_t *) elem)->asn == *(const uint32_t *) key;
}

static long findASNHashed(const asn_count_vector_t *asns, const uint32_t asn, const uint64_t hash) {
    return indexFind(&asns->index, asns->data, asns->size, sizeof(*(asns->data)), offsetof(asn_count_t, hash), hash,
                     &asn, matchASN);
}

long findASN(const asn_count_vector_t *asns, const uint32_t asn) {
    return findASNHashed(asns, asn, hashASNKey(asn));
}

int incASNCount(const uint32_t asn, const time_t update, const time_t scanTime) {
    asn_count_vector_t *asns = repudiator_asns;
    apr_status_t rv = APR_ANYLOCK_LOCK(&(asns->mutex));
    if (rv != APR_SUCCESS) {
        return -1;
    }

    const uint64_t hash = hashASNKey(asn);
    const long idx = findASNHashed(asns, asn, hash);

    if (idx != -1) {
        asn_count_t *node = &asns->data[idx];
        if (node->lastSeen < update - scanTime)
            node->count = 1;
        else
            node->count++;
        node->lastSeen = update;
    } else {
        if (growVector((void **) &asns->data, asns->size, &asns->capacity, sizeof(*(asns->data))) != 0) {
            APR_ANYLOCK_UNLOCK(&(asns->mutex));
            return -1;
        }

        asns->data[asns->size++] = (asn_count_t){
            .asn = asn,
            .count = 1,
            .lastSeen = update,
            .hash = hash
        };

        indexAdd(&asns->index, asns->data, asns->size, sizeof(*(asns->data)), offsetof(asn_count_t, hash));
    }

    APR_ANYLOCK_UNLOCK(&(asns->mutex));

    return 0;
}

void cleanASNs(asn_count_vector_t *asns, const time_t now, const time_t before) {
    apr_status_t rv = APR_ANYLOCK_LOCK(&(asns->mutex));
    if (rv != APR_SUCCESS) {
        return;
    }

    // At most once per second (timestamps have second resolution); checked under the mutex
    if (asns->lastClean != now) {
        asns->lastClean = now;
        const size_t oldSize = asns->size;
        asns->size = compactVector((void **) &asns->data, asns->size, &asns->capacity,
                                  sizeof(*(asns->data)), offsetof(asn_count_t, lastSeen), before);
        if (asns->size != oldSize) {
            // positions have changed
            indexRebuild(&asns->index, asns->data, asns->size, sizeof(*(asns->data)), offsetof(asn_count_t, hash));
        }
    }

    APR_ANYLOCK_UNLOCK(&(asns->mutex));
}

// Current request count of the network addr belongs to (addr must carry the mask of the MaxMind lookup).
static size_t getNetworkCount(const ip_node_t *addr) {
    apr_status_t rv = APR_ANYLOCK_LOCK(&(repudiator_networks->mutex));
    if (rv != APR_SUCCESS) {
        return 0;
    }

    const long idx = findNetwork(repudiator_networks, addr);
    const size_t count = idx != -1 ? repudiator_networks->data[idx].count : 0;

    APR_ANYLOCK_UNLOCK(&(repudiator_networks->mutex));

    return count;
}

// Current request count of the ASN.
static size_t getASNCount(const uint32_t asn) {
    apr_status_t rv = APR_ANYLOCK_LOCK(&(repudiator_asns->mutex));
    if (rv != APR_SUCCESS) {
        return 0;
    }

    const long idx = findASN(repudiator_asns, asn);
    const size_t count = idx != -1 ? repudiator_asns->data[idx].count : 0;

    APR_ANYLOCK_UNLOCK(&(repudiator_asns->mutex));

    return count;
}

// Removes all entries last seen before the given time from all runtime tables.
static void cleanState(const time_t now, const time_t before) {
    cleanASNs(repudiator_asns, now, before);
    cleanNetworks(repudiator_networks, now, before);
    cleanRequests(repudiator_requests, now, before);
}

int reputationState(const repudiator_config_t *cfg, const double reputation) {
    if (cfg->blockReputation < cfg->warnReputation) {
        if (reputation <= cfg->warnReputation && reputation >= cfg->blockReputation) {
            return REP_WARN;
        }
        if (reputation <= cfg->blockReputation) {
            return REP_BLOCK;
        }
    } else {
        if (reputation >= cfg->warnReputation && reputation <= cfg->blockReputation) {
            return REP_WARN;
        }
        if (reputation >= cfg->blockReputation) {
            return REP_BLOCK;
        }
    }

    return REP_OK;
}

double calcReputation(const repudiator_config_t *cfg, const req_node_t *reqNode, const int type) {
    switch (type) {
        case 1:
            return cfg->perIPReputation * (double) reqNode->count;
        case 2:
            return cfg->perNetworkReputation * (double) getNetworkCount(&reqNode->addr);
        case 3:
            return reqNode->asn != 0 ? cfg->perASNReputation * (double) getASNCount(reqNode->asn) : 0.0;
        default:
            return (reqNode->ipReputation + reqNode->uaReputation + reqNode->uriReputation + reqNode->asnReputation +
                    reqNode->countryReputation) / (double) reqNode->count;
    }
}

static int accessChecker(request_rec *r) {
    repudiator_config_t *cfg = (repudiator_config_t *) ap_get_module_config(
        r->server->module_config, &repudiator_module);

    int ret = OK;

    if (cfg->enabled > 0 && r->prev == NULL && r->main == NULL) {
        incNumRequests();

        apr_time_t t = r->request_time / 1000 / 1000;

        ip_node_t addr;
        if (convertAddress(getClientIp(r), &addr) != 0) {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "Couldn't parse ip address");
            return OK;
        }

        const uint32_t asn = lookupIPInfo(cfg->mmdbASN, &addr);
        const char *countryCode = lookupCountryInfo(r->pool, cfg->mmdbCountry, &addr);
        const char *userAgent = apr_table_get(r->headers_in, "user-agent");

        incASNCount(asn, t, cfg->scanTime);
        incNetworkCount(&addr, t, cfg->scanTime);

        // Local snapshot of the shared entry; the state store never hands out pointers into its tables.
        req_node_t reqSnapshot;
        req_node_t *req = &reqSnapshot;
        if (addRequest(cfg, &addr, asn, countryCode, userAgent, r->unparsed_uri, t, req) != 0) {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "Couldn't add request: OOM");
            return OK;
        }

        double basicRep = calcReputation(cfg, req, 0);
        double perIPRep = calcReputation(cfg, req, 1);
        double perNetRep = calcReputation(cfg, req, 2);
        double perASNRep = calcReputation(cfg, req, 3);

        req->reputation = basicRep + perIPRep + perNetRep + perASNRep + req->statusReputation;
        storeRequestReputation(&addr, req->reputation, 0);

        int repState = reputationState(cfg, req->reputation);

        if (req->reputation < cfg->powAboveReputation && req->reputation >= cfg->powBelowReputation) {
            if (powCookieHandler(r) != OK) {
                ap_cookie_remove(r, POW_PASSED_COOKIE, NULL, r->headers_out, r->err_headers_out, NULL);

                // apr_table_set() copies the value; the header must not reference a stack buffer
                apr_table_set(r->headers_out, "Location",
                              apr_psprintf(r->pool, "%s?%s=%s", cfg->powURI, POW_REDIRECT_URI,
                                           apr_pescape_urlencoded(r->pool, r->unparsed_uri)));
                return r->method_number == M_POST || r->method_number == M_PUT
                           ? HTTP_SEE_OTHER
                           : HTTP_MOVED_TEMPORARILY;
            }

            req->uaReputation = 0;
            req->uriReputation = 0;
            req->statusReputation = 0;
            req->countryReputation = 0;
            req->asnReputation = 0;

            basicRep = calcReputation(cfg, req, 0);
            perIPRep = calcReputation(cfg, req, 1);
            perNetRep = calcReputation(cfg, req, 2);
            perASNRep = calcReputation(cfg, req, 3);

            req->reputation = basicRep + perIPRep + perNetRep + perASNRep + req->statusReputation;
            storeRequestReputation(&addr, req->reputation, 1);

            repState = reputationState(cfg, req->reputation);
        }

#ifdef REP_DEBUG
        const size_t nwCount = getNetworkCount(&addr);
        const size_t asnCount = getASNCount(req->asn);
#endif

        cleanState(t, t - cfg->scanTime * 2);

#ifndef REP_DEBUG
        if (repState != REP_OK) {
#endif
            char ip[128] = {0};
            char mask[128] = {0};
            char asnStr[20] = {0};
            char countryStr[20] = {0};

            if (req->addr.family == AF_INET) {
                inet_ntop(AF_INET, &req->addr.ip.v4, ip, sizeof(ip));
                inet_ntop(AF_INET, &req->addr.mask.v4, mask, sizeof(mask));
            } else {
                inet_ntop(AF_INET6, &req->addr.ip.v6, ip, sizeof(ip));
                inet_ntop(AF_INET6, &req->addr.mask.v6, mask, sizeof(mask));
            }

            snprintf(asnStr, sizeof(asnStr), "AS%u", (unsigned int) asn);
            snprintf(countryStr, sizeof(countryStr), "|%s", countryCode != NULL ? countryCode : "private");

#ifdef REP_DEBUG
            ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, ap_server_conf,
                         "%s/%s (%s%s) %s %s \"%s\" - %s (b:%4.2f (%4.2f %4.2f %4.2f %4.2f %4.2f)|ip:%4.2f (%lu)|net:%4.2f (%lu)|asn:%4.2f (%lu) %4.2f)",
                         ip, mask, asnStr, countryStr, r->hostname, r->unparsed_uri, userAgent ? userAgent : "-",
                         repState == REP_OK ? "OK" : repState == REP_WARN ? "WARN" : "BLOCK", basicRep,
                         req->ipReputation / req->count, req->uaReputation / req->count,
                         req->uriReputation / req->count, req->countryReputation / req->count, req->statusReputation,
                         perIPRep, req->count, perNetRep,
                         nwCount,
                         perASNRep, asnCount, req->reputation);
#else
            ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, ap_server_conf,
                         "%s/%s (%s%s) %s %s \"%s\" - %s (%4.2f)",
                         ip, mask, asnStr, countryStr, r->hostname, r->unparsed_uri, userAgent ? userAgent : "-",
                         repState == REP_OK ? "OK" : repState == REP_WARN ? "WARN" : "BLOCK", req->reputation);
#endif

            if (repState == REP_WARN) {
                incNumWarned();
            } else if (repState == REP_BLOCK) {
                incNumBlocked();
            }

#ifdef REP_DEBUG
            if (repState != REP_OK) {
#endif

            if (cfg->stateTemplate != NULL && !r->header_only) {
                // Allocated from the request pool: no 1 MB stack buffer (and memset) per blocked/warned request
                char *json = apr_psprintf(
                    r->pool,
                    "{\"state\": \"%s\", \"warn\": %4.2f, \"block\": %4.2f, \"ip\": %4.2f, \"asn\": %4.2f, \"ua\": %4.2f, \"uri\": %4.2f, \"country\": %4.2f, \"status\": %4.2f, \"perIp\": %4.2f, \"perNet\": %4.2f, \"perASN\": %4.2f}",
                    repState == REP_WARN ? "warn" : "block",
                    cfg->warnReputation,
                    cfg->blockReputation,
                    req->ipReputation / req->count,
                    req->asnReputation / req->count,
                    req->uaReputation / req->count,
                    req->uriReputation / req->count,
                    req->countryReputation / req->count,
                    req->statusReputation,
                    perIPRep,
                    perNetRep,
                    perASNRep
                );

                ap_set_content_type(r, "text/html");
                writeTemplate(r, cfg->stateTemplate, json);

                r->status = repState == REP_WARN ? cfg->warnHttpReply : cfg->blockHttpReply;

                updateStats();

                return DONE;
            }

            updateStats();

            return repState == REP_WARN ? cfg->warnHttpReply : cfg->blockHttpReply;
        }

        updateStats();
    }

    return ret;
}

int doHeaders(const repudiator_config_t *cfg, request_rec *r, apr_table_t *headers) {
    if (cfg->enabled > 0) {
        ip_node_t addr;
        if (convertAddress(getClientIp(r), &addr) != 0) {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "Couldn't parse ip address");
            return DECLINED;
        }

        req_node_t reqSnapshot;
        if (getRequest(&addr, &reqSnapshot) == 0) {
            const req_node_t *req = &reqSnapshot;

            const int repState = reputationState(cfg, req->reputation);

            char repStr[50] = {0};
            snprintf(repStr, sizeof(repStr), "%s (%4.2f)",
                     repState == REP_OK ? "OK" : repState == REP_WARN ? "WARN" : "BLOCK", req->reputation);

            if (apr_table_get(headers, X_HEADER_REPUTATION) != NULL) {
                apr_table_unset(headers, X_HEADER_REPUTATION);
            }

            apr_table_add(headers, X_HEADER_REPUTATION, apr_pstrdup(r->pool, repStr));
        }
    }

    return OK;
}

int handleStatusCode(const repudiator_config_t *cfg, request_rec *r) {
    if (cfg->enabled > 0) {
        ip_node_t addr;
        if (convertAddress(getClientIp(r), &addr) != 0) {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "Couldn't parse ip address");
            return DECLINED;
        }

        addRequestStatusReputation(&addr, calcStatusReputation(&cfg->statusReputation, r->status));
    }

    return OK;
}

static apr_status_t headersOutputFilter(ap_filter_t *f, apr_bucket_brigade *in) {
    const repudiator_config_t *cfg = (repudiator_config_t *) ap_get_module_config(
        f->r->server->module_config, &repudiator_module);

    doHeaders(cfg, f->r, f->r->headers_out);

    handleStatusCode(cfg, f->r);

    ap_remove_output_filter(f);

    return ap_pass_brigade(f->next, in);
}

static apr_status_t headersErrorFilter(ap_filter_t *f, apr_bucket_brigade *in) {
    const repudiator_config_t *cfg = (repudiator_config_t *) ap_get_module_config(
        f->r->server->module_config, &repudiator_module);

    doHeaders(cfg, f->r, f->r->err_headers_out);

    handleStatusCode(cfg, f->r);

    ap_remove_output_filter(f);

    return ap_pass_brigade(f->next, in);
}

// --------------------------------------------------------------------------------------------------------------------
// POW Challenge
// --------------------------------------------------------------------------------------------------------------------

int countLeadingZeroBits(const uint8_t *hash, size_t nbytes) {
    int zeroBits = 0;

    for (int i = 0; i < nbytes; i++) {
        if (hash[i] == 0) {
            zeroBits += 8;
        } else {
            uint8_t byte = hash[i];
            while (byte < 128) {
                zeroBits++;
                byte <<= 1;
            }
            break;
        }
    }

    return zeroBits;
}

// HMAC-SHA256 (RFC 2104)
static void hmacSha256(const unsigned char *key, size_t keyLen, const unsigned char *msg, const size_t msgLen,
                       uint8_t out[SHA256_BYTES_SIZE]) {
    uint8_t k[64] = {0};
    uint8_t pad[64];
    uint8_t inner[SHA256_BYTES_SIZE];
    sha256 sha;

    if (keyLen > sizeof(k)) {
        sha256_bytes(key, keyLen, k);
    } else if (keyLen > 0) {
        memcpy(k, key, keyLen);
    }

    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = k[i] ^ 0x36;
    sha256_init(&sha);
    sha256_append(&sha, pad, sizeof(pad));
    sha256_append(&sha, msg, msgLen);
    sha256_finalize_bytes(&sha, inner);

    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = k[i] ^ 0x5c;
    sha256_init(&sha);
    sha256_append(&sha, pad, sizeof(pad));
    sha256_append(&sha, inner, sizeof(inner));
    sha256_finalize_bytes(&sha, out);
}

// Hex encoded HMAC of msg. The key is the configured passphrase, otherwise the random per-start secret.
// Returns 0 on success, -1 if no key is available.
static int powHmacHex(const repudiator_config_t *cfg, const char *msg, char out[SHA256_HEX_SIZE]) {
    static const char hex[] = "0123456789abcdef";
    const unsigned char *key;
    size_t keyLen;

    if (cfg->powCookiePassphrase != NULL) {
        key = (const unsigned char *) cfg->powCookiePassphrase;
        keyLen = strlen(cfg->powCookiePassphrase);
    } else if (repudiator_pow_secret != NULL) {
        key = repudiator_pow_secret;
        keyLen = POW_SECRET_SIZE;
    } else {
        return -1;
    }

    uint8_t mac[SHA256_BYTES_SIZE];
    hmacSha256(key, keyLen, (const unsigned char *) msg, strlen(msg), mac);

    for (size_t i = 0; i < SHA256_BYTES_SIZE; i++) {
        out[i * 2] = hex[mac[i] >> 4];
        out[i * 2 + 1] = hex[mac[i] & 0x0f];
    }
    out[SHA256_HEX_SIZE - 1] = '\0';

    return 0;
}

static int constTimeEquals(const char *a, const char *b, const size_t n) {
    unsigned char diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= (unsigned char) a[i] ^ (unsigned char) b[i];
    }
    return diff == 0;
}

// Signature over all security relevant parts of a challenge token. The difficulty is not part of it because the
// server always verifies against the configured difficulty.
static int powSignChallenge(const repudiator_config_t *cfg, request_rec *r, const char *challenge,
                            const unsigned long expire, char out[SHA256_HEX_SIZE]) {
    const char *msg = apr_psprintf(r->pool, "challenge|%s|%lu|%s", challenge, expire, getClientIp(r));
    return powHmacHex(cfg, msg, out);
}

static void powGenerateRandomChallenge(char *challenge, const size_t bytes) {
    if (challenge == NULL || bytes == 0) {
        return;
    }

    // rand() is seeded once per child process in childInitHook(). Reseeding here with the current second gave every
    // client within the same second the identical challenge (and thus the same solution).

    // Values 1..255 only: the decoded challenge is handled as a C string on verification, so a NUL byte would cut it
    // off there while the client hashes all bytes, and the (correct) solution would be rejected.
    for (size_t i = 0; i < bytes; i++) {
        challenge[i] = (char) (1 + rand() % 255);
    }
}

static int powValidateClientInfo(const char *ci) {
    if (ci == NULL) return DECLINED;

    JsonValue *cijson = readValue(&ci);
    const int ret = powCheckClientInfo(cijson);
    freeJsonValue(cijson);

    return ret;
}

static int powCheckClientInfo(JsonValue *cijson) {
    if (cijson != NULL) {
        const JsonValue *webdriver = getValue(cijson, "webdriver");
        if (webdriver != NULL &&
            webdriver->type == TYPE_BOOL && webdriver->boolValue == 1) {
            return DECLINED;
        }

        const JsonValue *headless = getValue(cijson, "headless");
        if (headless != NULL &&
            headless->type == TYPE_BOOL && headless->boolValue == 1) {
            return DECLINED;
        }

        const JsonValue *cookieEnabled = getValue(cijson, "cookieEnabled");
        if (cookieEnabled != NULL &&
            cookieEnabled->type == TYPE_BOOL && cookieEnabled->boolValue == 0) {
            return DECLINED;
        }

        const JsonValue *hardwareConcurrency = getValue(cijson, "hardwareConcurrency");
        if (hardwareConcurrency != NULL &&
            hardwareConcurrency->type == TYPE_NUMBER && hardwareConcurrency->numberValue == 0) {
            return DECLINED;
        }

        const JsonValue *screenResolution = getValue(cijson, "screenResolution");
        if (screenResolution != NULL &&
            screenResolution->type == TYPE_STRING && strcmp("0x0", screenResolution->stringValue) == 0) {
            return DECLINED;
        }

        const JsonValue *colorDepth = getValue(cijson, "colorDepth");
        if (colorDepth != NULL &&
            colorDepth->type == TYPE_NUMBER && colorDepth->numberValue == 0) {
            return DECLINED;
        }

        const JsonValue *languages = getValue(cijson, "languages");
        if (languages != NULL &&
            languages->type == TYPE_ARRAY && languages->arrayValue.count == 0) {
            return DECLINED;
        }
    }

    return OK;
}

// Cookie format: base64(json) "." hex(HMAC-SHA256("cookie|" base64(json)))
static int powCookieHandler(request_rec *r) {
    const char *cookie_value = NULL;

    const repudiator_config_t *cfg = (repudiator_config_t *)
            ap_get_module_config(r->server->module_config, &repudiator_module);

    if (ap_cookie_read(r, POW_PASSED_COOKIE, &cookie_value, 0) != APR_SUCCESS || cookie_value == NULL) {
        return DECLINED;
    }

    const char *dot = strrchr(cookie_value, '.');
    if (dot == NULL || dot == cookie_value || strlen(dot + 1) != SHA256_HEX_SIZE - 1) {
        return DECLINED;
    }

    const char *payload = apr_pstrmemdup(r->pool, cookie_value, (apr_size_t) (dot - cookie_value));

    char sig[SHA256_HEX_SIZE];
    if (powHmacHex(cfg, apr_pstrcat(r->pool, "cookie|", payload, NULL), sig) != 0
        || !constTimeEquals(sig, dot + 1, SHA256_HEX_SIZE - 1)) {
        return DECLINED;
    }

    char *json = apr_palloc(r->pool, apr_base64_decode_len(payload) + 1);
    const int len = apr_base64_decode_binary((unsigned char *) json, payload);
    if (len <= 0) {
        return DECLINED;
    }
    json[len] = '\0';

    int ret = DECLINED;
    const char *cursor = json;
    JsonValue *tjson = readValue(&cursor);
    if (tjson != NULL) {
        const JsonValue *ip = getValue(tjson, "ip");
        const JsonValue *expire = getValue(tjson, "expire");
        if (ip != NULL && ip->type == TYPE_STRING && expire != NULL && expire->type == TYPE_NUMBER) {
            if (strcmp(ip->stringValue, getClientIp(r)) == 0 && expire->numberValue > (double) time(NULL)) {
                ret = OK;
            }
        }
    }
    freeJsonValue(tjson);

    return ret;
}

static int powChallenge(request_rec *r) {
    repudiator_config_t *cfg = (repudiator_config_t *) ap_get_module_config(
        r->server->module_config, &repudiator_module);

    if (!r->uri || startsWith(r->uri, cfg->powURI) == 0) return (DECLINED);

    if (r->method_number == M_GET) {
        if (cfg->powTemplate != NULL) {
            char challenge[16] = {0};
            powGenerateRandomChallenge(challenge, sizeof(challenge));

            apr_table_t *tbl = apr_table_make(r->pool, 10);
            qsToTable(r->parsed_uri.query, tbl, r->pool);
            const char *uri = apr_table_get(tbl, POW_REDIRECT_URI);

            char cEncoded[sizeof(challenge) * 2] = {'\0'};
            apr_base64_encode_binary(cEncoded, (const unsigned char *) challenge, sizeof(challenge));

            // The token is signed so the client can neither forge its own challenge nor reuse it forever
            const unsigned long expire = (unsigned long) time(NULL) + POW_CHALLENGE_TTL;
            char sig[SHA256_HEX_SIZE];
            if (powSignChallenge(cfg, r, cEncoded, expire, sig) != 0) {
                ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "POW challenge: no signing key available");
                return HTTP_INTERNAL_SERVER_ERROR;
            }

            // All string values are JSON escaped: "uri" comes straight from the query string. apr_psprintf() also
            // avoids truncating (and thereby breaking) the JSON for long URIs.
            char *json = apr_psprintf(
                r->pool,
                "{\"challenge\": \"%s\", \"difficulty\": %d, \"expire\": %lu, \"sig\": \"%s\", \"powURI\": \"%s\", \"uri\": \"%s\"}",
                cEncoded,
                cfg->powDifficulty,
                expire,
                sig,
                jsonEscape(r->pool, cfg->powURI),
                jsonEscape(r->pool, uri == NULL ? "/" : uri)
            );

            ap_set_content_type(r, "text/html");
            writeTemplate(r, cfg->powTemplate, ap_pbase64encode(r->pool, json));

            incNumPOWRequests();

            return DONE;
        }
    } else if (r->method_number == M_POST) {
        const apr_table_t *formData = parseFormData(r);

        if (formData != NULL) {
            const char *et = apr_table_get(formData, "pow_challenge_token");
            const char *ps = apr_table_get(formData, "pow_solution");
            const char *ci = apr_table_get(formData, "information");

            if (et != NULL && ps != NULL && ci != NULL) {
                if (powValidateClientInfo(ci) != OK) {
                    incNumPOWCIFailed();
                    return (DECLINED);
                }

                int ret = DECLINED;
                const char *token = ap_pbase64decode(r->pool, et);
                JsonValue *tjson = readValue(&token);
                if (tjson != NULL) {
                    const JsonValue *challenge = getValue(tjson, "challenge");
                    const JsonValue *expire = getValue(tjson, "expire");
                    const JsonValue *sig = getValue(tjson, "sig");
                    const JsonValue *uri = getValue(tjson, "uri");
                    const char *uriStr = uri != NULL && uri->type == TYPE_STRING ? uri->stringValue : NULL;

                    if (challenge != NULL && challenge->type == TYPE_STRING) {
                        int solved = 0;

                        // Only accept challenges issued by this server, for this client and not yet expired
                        if (expire != NULL && expire->type == TYPE_NUMBER && expire->numberValue > 0
                            && expire->numberValue >= (double) time(NULL)
                            && sig != NULL && sig->type == TYPE_STRING
                            && strlen(sig->stringValue) == SHA256_HEX_SIZE - 1) {
                            char expected[SHA256_HEX_SIZE];
                            if (powSignChallenge(cfg, r, challenge->stringValue,
                                                 (unsigned long) expire->numberValue, expected) == 0
                                && constTimeEquals(expected, sig->stringValue, SHA256_HEX_SIZE - 1)) {
                                const char *decodedChallenge = ap_pbase64decode(r->pool, challenge->stringValue);
                                const char *input = apr_psprintf(r->pool, "%s%d", decodedChallenge,
                                                                 (int) strtol(ps, NULL, 10));

                                uint8_t hash[SHA256_BYTES_SIZE];
                                sha256_bytes(input, strlen(input), hash);

                                // The difficulty is always taken from the server configuration, never from the token
                                solved = countLeadingZeroBits(hash, SHA256_BYTES_SIZE) >= cfg->powDifficulty;
                            }
                        }

                        const char *location = NULL;

                        if (solved) {
                            const char *cookieJson = apr_psprintf(r->pool, "{\"ip\": \"%s\", \"expire\": %lu}",
                                                                  getClientIp(r),
                                                                  (unsigned long) (time(NULL) + cfg->powCookieMaxAge));
                            const char *payload = ap_pbase64encode(r->pool, (char *) cookieJson);

                            char csig[SHA256_HEX_SIZE];
                            if (powHmacHex(cfg, apr_pstrcat(r->pool, "cookie|", payload, NULL), csig) == 0) {
                                ap_cookie_write(r, POW_PASSED_COOKIE,
                                                apr_pstrcat(r->pool, payload, ".", csig, NULL),
                                                "Path=/; HttpOnly; SameSite=lax;",
                                                cfg->powCookieMaxAge, r->headers_out, r->err_headers_out,
                                                NULL);

                                const char *loc;
                                // Check both the raw value (sent as Location) and its decoded form
                                if (isLocalRedirect(uriStr)
                                    && ((loc = apr_punescape_url(r->pool, uriStr, NULL, NULL, 0)))
                                    && isLocalRedirect(loc) && startsWith(loc, cfg->powURI) == 0) {
                                    location = uriStr;
                                } else {
                                    location = "/";
                                }

                                incNumPOWCompleted();
                            }
                        }

                        if (location == NULL) {
                            location = apr_psprintf(r->pool, "%s?%s=%s", cfg->powURI, POW_REDIRECT_URI,
                                                    apr_pescape_urlencoded(r->pool, uriStr != NULL ? uriStr : "/"));
                        }

                        // apr_table_set() copies the value; the header must not reference a stack buffer
                        apr_table_set(r->headers_out, "Location", location);
                        ret = HTTP_MOVED_TEMPORARILY;
                    }
                }
                freeJsonValue(tjson);

                return ret;
            }
        }
    }

    return (DECLINED);
}

// --------------------------------------------------------------------------------------------------------------------
// Counters
// --------------------------------------------------------------------------------------------------------------------
static const char *statsFilename(apr_pool_t *pool) {
    const char *fname = ap_runtime_dir_relative(pool, "repudiator_stats");
    return fname;
}

static apr_status_t statsEnabled(apr_pool_t *pool) {
    apr_status_t rv = APR_SUCCESS;
    apr_file_t *f;

    const char *fname = statsFilename(pool);
    const apr_int32_t flags = APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE | APR_FOPEN_BINARY |
                              APR_FOPEN_XTHREAD;
    if ((rv = apr_file_open(&f, fname, flags, APR_FPROT_OS_DEFAULT, pool)) == APR_SUCCESS) {
        apr_file_close(f);
        apr_file_perms_set(fname, APR_FPROT_UREAD | APR_FPROT_UWRITE |
                                  APR_FPROT_GREAD | APR_FPROT_GWRITE |
                                  APR_FPROT_WREAD | APR_FPROT_WWRITE);
    }

    return rv;
}

static apr_status_t readStats(apr_pool_t *pool, counters_t *counters) {
    apr_file_t *f;
    apr_status_t rv = APR_SUCCESS;

    if (repudiator_counters->enabled == APR_SUCCESS) {
        const apr_int32_t flags = APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_BINARY | APR_FOPEN_XTHREAD;
        if ((rv = apr_file_open(&f, statsFilename(pool), flags, APR_FPROT_OS_DEFAULT, pool)) != APR_SUCCESS) {
            return rv;
        }

        rv = apr_file_lock(f, APR_FLOCK_SHARED);
        if (rv != APR_SUCCESS) {
            apr_file_close(f);
            return rv;
        }

        apr_size_t size = sizeof(counters_t);
        apr_file_read(f, counters, &size);

        apr_file_unlock(f);

        apr_file_close(f);
    }

    return rv;
}

static void addCounters(counters_t *dst, const counters_t *src) {
    dst->requests += src->requests;
    dst->blocked += src->blocked;
    dst->warned += src->warned;
    dst->powRequests += src->powRequests;
    dst->powCIFailed += src->powCIFailed;
    dst->powCompleted += src->powCompleted;
}

// Adds delta to the stats file. Read, modify and write happen under one exclusive file lock, so concurrent updates
// from several child processes can't overwrite each other.
static apr_status_t addStats(apr_pool_t *pool, const counters_t *delta) {
    apr_file_t *f;
    apr_status_t rv;

    const apr_int32_t flags = APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE | APR_FOPEN_BINARY |
                              APR_FOPEN_XTHREAD;
    if ((rv = apr_file_open(&f, statsFilename(pool), flags, APR_FPROT_OS_DEFAULT, pool)) != APR_SUCCESS) {
        return rv;
    }

    if ((rv = apr_file_lock(f, APR_FLOCK_EXCLUSIVE)) != APR_SUCCESS) {
        apr_file_close(f);
        return rv;
    }

    counters_t stats = {0};
    apr_size_t size = sizeof(stats);
    rv = apr_file_read(f, &stats, &size);
    if (rv == APR_EOF || (rv == APR_SUCCESS && size != sizeof(stats))) {
        // new (empty) or foreign sized file: start from zero
        stats = (counters_t){0};
        rv = APR_SUCCESS;
    }

    if (rv == APR_SUCCESS) {
        addCounters(&stats, delta);
        stats.updated = time(NULL);

        apr_off_t offset = 0;
        if ((rv = apr_file_seek(f, APR_SET, &offset)) == APR_SUCCESS) {
            rv = apr_file_write_full(f, &stats, sizeof(stats), NULL);
        }
    }

    apr_file_unlock(f);
    apr_file_close(f);

    return rv;
}

static apr_status_t updateStats() {
    if (repudiator_counters->enabled != APR_SUCCESS) {
        return APR_SUCCESS;
    }

    apr_status_t rv = APR_ANYLOCK_LOCK(&(repudiator_counters->mutex));
    if (rv != APR_SUCCESS) {
        return rv;
    }

    // At most one update per second. The check and the claim happen under the mutex, so only one thread writes.
    const apr_time_t now = apr_time_now();
    if (repudiator_counters->lastUpdate != 0 && now - repudiator_counters->lastUpdate <= apr_time_from_sec(1)) {
        APR_ANYLOCK_UNLOCK(&(repudiator_counters->mutex));
        return APR_SUCCESS;
    }
    repudiator_counters->lastUpdate = now;

    APR_ANYLOCK_UNLOCK(&(repudiator_counters->mutex));

    // Take the pending counts and reset them atomically: increments made by other threads in the meantime are kept
    // for the next update instead of being lost.
    counters_t *pending = repudiator_counters->counter;
    const counters_t delta = {
        .requests = __atomic_exchange_n(&pending->requests, 0, __ATOMIC_RELAXED),
        .blocked = __atomic_exchange_n(&pending->blocked, 0, __ATOMIC_RELAXED),
        .warned = __atomic_exchange_n(&pending->warned, 0, __ATOMIC_RELAXED),
        .powRequests = __atomic_exchange_n(&pending->powRequests, 0, __ATOMIC_RELAXED),
        .powCIFailed = __atomic_exchange_n(&pending->powCIFailed, 0, __ATOMIC_RELAXED),
        .powCompleted = __atomic_exchange_n(&pending->powCompleted, 0, __ATOMIC_RELAXED)
    };

    // Temporary top level pool: its parent (the global pool) has a mutex protected allocator, so it may be
    // created and destroyed concurrently by several threads, unlike a subpool of the shared process pool.
    apr_pool_t *pool = NULL;
    if ((rv = apr_pool_create(&pool, NULL)) == APR_SUCCESS) {
        rv = addStats(pool, &delta);
        apr_pool_destroy(pool);
    }

    if (rv != APR_SUCCESS) {
        // Writing failed: give the counts back so they are written with the next update (retried after 1s)
        __atomic_fetch_add(&pending->requests, delta.requests, __ATOMIC_RELAXED);
        __atomic_fetch_add(&pending->blocked, delta.blocked, __ATOMIC_RELAXED);
        __atomic_fetch_add(&pending->warned, delta.warned, __ATOMIC_RELAXED);
        __atomic_fetch_add(&pending->powRequests, delta.powRequests, __ATOMIC_RELAXED);
        __atomic_fetch_add(&pending->powCIFailed, delta.powCIFailed, __ATOMIC_RELAXED);
        __atomic_fetch_add(&pending->powCompleted, delta.powCompleted, __ATOMIC_RELAXED);
    }

    return rv;
}

// Lock-free: called on every request, so an atomic increment instead of a mutex round trip.
static void incCounter(unsigned long *counter) {
    if (repudiator_counters->enabled == APR_SUCCESS) {
        __atomic_fetch_add(counter, 1, __ATOMIC_RELAXED);
    }
}

static void incNumRequests() {
    incCounter(&repudiator_counters->counter->requests);
}

static void incNumBlocked() {
    incCounter(&repudiator_counters->counter->blocked);
}

static void incNumWarned() {
    incCounter(&repudiator_counters->counter->warned);
}

static void incNumPOWRequests() {
    incCounter(&repudiator_counters->counter->powRequests);
}

static void incNumPOWCIFailed() {
    incCounter(&repudiator_counters->counter->powCIFailed);
}

static void incNumPOWCompleted() {
    incCounter(&repudiator_counters->counter->powCompleted);
}

static int counterStats(request_rec *r) {
    if (strcmp(r->handler, REP_STATS_MAGIC_TYPE) != 0 && strcmp(r->handler, REP_STATS) != 0) {
        return DECLINED;
    }

    if (repudiator_counters->enabled != APR_SUCCESS) {
        return HTTP_NOT_FOUND;
    }

    if (r->method_number != M_GET) {
        return DECLINED;
    }

    ap_set_content_type(r, "application/json");

    // Request pool instead of the long-lived (and not thread-safe) counter pool; zeroed in case reading fails
    counters_t *counters = apr_pcalloc(r->pool, sizeof(counters_t));
    readStats(r->pool, counters);

    char *version = strReplace(STR(REP_VERSION), "\"", "");

    ap_rprintf(r,
               "{\"version\": \"%s\", \"requests\": %lu, \"blocked\": %lu, \"warned\": %lu, \"powRequests\": %lu, \"powCIFailed\": %lu, \"powCompleted\": %lu, \"updated\": %lu}\n",
               version != NULL ? version : "", counters->requests, counters->blocked, counters->warned,
               counters->powRequests, counters->powCIFailed, counters->powCompleted, (unsigned long) counters->updated
    );

    free(version);

    return DONE;
}

// --------------------------------------------------------------------------------------------------------------------
// Module
// --------------------------------------------------------------------------------------------------------------------

static int preConfigHook(apr_pool_t *mp, apr_pool_t *mp_log, apr_pool_t *mp_temp) {
    void *data = NULL;
    const char *key = "repudiator-pre-config-init-flag";
    int first_time = 0;

    apr_pool_userdata_get(&data, key, mp);
    if (data == NULL) {
        apr_pool_userdata_set((const void *) 1, key, apr_pool_cleanup_null, mp);
        first_time = 1;
    }

    if (!first_time) {
        return OK;
    }

    ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, ap_server_conf, "ModRepudiator version %s", STR(REP_VERSION));

    return OK;
}

#if APR_HAS_THREADS
static apr_status_t createThreadMutex(apr_anylock_t *lock, const char *name, apr_pool_t *p, server_rec *s) {
    const apr_status_t rv = apr_thread_mutex_create(&lock->lock.tm, APR_THREAD_MUTEX_DEFAULT, p);
    if (rv != APR_SUCCESS) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, rv, s, "Couldn't initialize %s mutex", name);
        lock->type = apr_anylock_none;
        return rv;
    }

    lock->type = apr_anylock_threadmutex;
    return APR_SUCCESS;
}
#endif

static int postConfigHook(apr_pool_t *pconf, apr_pool_t *plog, apr_pool_t *ptemp, server_rec *s) {
    int mpm_threads;

    if (ap_state_query(AP_SQ_MAIN_STATE) == AP_SQ_MS_CREATE_PRE_CONFIG) {
        return OK;
    }

    ap_mpm_query(AP_MPMQ_MAX_THREADS, &mpm_threads);

    const char *ra = "repudiator_asns";
    const char *rn = "repudiator_networks";
    const char *rr = "repudiator_requests";
    const char *rc = "repudiator_counters";

    apr_pool_t *pproc = s->process->pool;

    apr_pool_userdata_get((void *) &repudiator_asns, ra, pproc);
    if (!repudiator_asns) {
        if (!((repudiator_asns = apr_pcalloc(pproc, sizeof(asn_count_vector_t)))))
            return APR_ENOMEM;

        apr_pool_userdata_set(repudiator_asns, ra, apr_pool_cleanup_null, pproc);
    }

    apr_pool_userdata_get((void *) &repudiator_networks, rn, pproc);
    if (!repudiator_networks) {
        if (!((repudiator_networks = apr_pcalloc(pproc, sizeof(nw_count_vector_t)))))
            return APR_ENOMEM;

        apr_pool_userdata_set(repudiator_networks, rn, apr_pool_cleanup_null, pproc);
    }

    apr_pool_userdata_get((void *) &repudiator_requests, rr, pproc);
    if (!repudiator_requests) {
        if (!((repudiator_requests = apr_pcalloc(pproc, sizeof(req_vector_t)))))
            return APR_ENOMEM;

        apr_pool_userdata_set(repudiator_requests, rr, apr_pool_cleanup_null, pproc);
    }

    apr_pool_userdata_get((void *) &repudiator_counters, rc, pproc);
    if (!repudiator_counters) {
        if (!((repudiator_counters = apr_pcalloc(pproc, sizeof(repudiator_counters_t)))))
            return APR_ENOMEM;

        if (!((repudiator_counters->counter = apr_pcalloc(pproc, sizeof(counters_t)))))
            return APR_ENOMEM;

        apr_pool_create(&repudiator_counters->pool, pproc);

        repudiator_counters->enabled = statsEnabled(repudiator_counters->pool);
        if (repudiator_counters->enabled != APR_SUCCESS) {
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                         "Couldn't access repudiator stats file '%s'. Create it manual.",
                         statsFilename(repudiator_counters->pool));
        }

        apr_pool_userdata_set(repudiator_counters, rc, apr_pool_cleanup_null, pproc);
    }
    repudiator_counters->s = s;

    // HMAC key for POW tokens/cookies if no RepudiatorPOWCookiePassphrase is configured. Kept in the process pool so
    // it survives graceful restarts; generated in the parent so all children share the same key.
    const char *rs = "repudiator_pow_secret";
    apr_pool_userdata_get((void *) &repudiator_pow_secret, rs, pproc);
    if (!repudiator_pow_secret) {
        unsigned char *secret = apr_palloc(pproc, POW_SECRET_SIZE);
        apr_status_t rv = apr_generate_random_bytes(secret, POW_SECRET_SIZE);
        if (rv != APR_SUCCESS) {
            ap_log_error(APLOG_MARK, APLOG_CRIT, rv, s, "Couldn't generate POW secret");
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        repudiator_pow_secret = secret;
        apr_pool_userdata_set(repudiator_pow_secret, rs, apr_pool_cleanup_null, pproc);
    }

    // SipHash key for the hash indexes; like the vectors it lives in the process pool, so it stays stable.
    const char *rh = "repudiator_hash_key";
    apr_pool_userdata_get((void *) &repudiator_hash_key, rh, pproc);
    if (!repudiator_hash_key) {
        unsigned char *key = apr_palloc(pproc, HASH_KEY_SIZE);
        apr_status_t rv = apr_generate_random_bytes(key, HASH_KEY_SIZE);
        if (rv != APR_SUCCESS) {
            ap_log_error(APLOG_MARK, APLOG_CRIT, rv, s, "Couldn't generate hash key");
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        repudiator_hash_key = key;
        apr_pool_userdata_set(repudiator_hash_key, rh, apr_pool_cleanup_null, pproc);
    }

#if APR_HAS_THREADS
    if (mpm_threads > 1) {
        // Without these mutexes the shared vectors would be modified concurrently, so a failure aborts the startup
        // instead of silently running unprotected.
        if (createThreadMutex(&repudiator_asns->mutex, "ASNs", pproc, s) != APR_SUCCESS
            || createThreadMutex(&repudiator_networks->mutex, "networks", pproc, s) != APR_SUCCESS
            || createThreadMutex(&repudiator_requests->mutex, "requests", pproc, s) != APR_SUCCESS
            || createThreadMutex(&repudiator_counters->mutex, "counters", pproc, s) != APR_SUCCESS) {
            return HTTP_INTERNAL_SERVER_ERROR;
        }
    } else
#endif
    {
        repudiator_asns->mutex.type = apr_anylock_none;
        repudiator_networks->mutex.type = apr_anylock_none;
        repudiator_requests->mutex.type = apr_anylock_none;
        repudiator_counters->mutex.type = apr_anylock_none;
    }

    return OK;
}

static void headersInsertOutputFilter(request_rec *r) {
    ap_add_output_filter(FIXUP_HEADERS_OUT_FILTER, NULL, r, r->connection);
}

static void headersInsertErrorFilter(request_rec *r) {
    ap_add_output_filter(FIXUP_HEADERS_ERR_FILTER, NULL, r, r->connection);
}

static void destroyREVector(const re_vector_t *vec) {
#ifdef PCRE2
    for (size_t i = 0; i < vec->size; i++) {
        re_node_t *node = &vec->data[i];
        pcre2_code_free(node->re);
    }
#else
    for (size_t i = 0; i < vec->size; i++) {
        regfree(&vec->data[i].re);
    }
#endif
    free(vec->data);
}

static apr_status_t destroyConfig(void *dconfig) {
    repudiator_config_t *cfg = (repudiator_config_t *) dconfig;

    if (cfg != NULL) {
        free(cfg->ipReputation.data);
        destroyREVector(&cfg->uaReputation);
        destroyREVector(&cfg->uriReputation);
        free(cfg->asnReputation.data);
        free(cfg->statusReputation.data);
        free(cfg->countryReputation.data);
    }
    return APR_SUCCESS;
}

static void *concatNodes(apr_pool_t *p, const void *a, const size_t na, const void *b, const size_t nb,
                         const size_t elem, size_t *outSize) {
    *outSize = na + nb;
    if (*outSize == 0) {
        return NULL;
    }

    char *out = apr_palloc(p, *outSize * elem);
    if (na > 0) {
        memcpy(out, a, na * elem);
    }
    if (nb > 0) {
        memcpy(out + na * elem, b, nb * elem);
    }
    return out;
}

static void mergeIPVector(apr_pool_t *p, ip_vector_t *dst, const ip_vector_t *base, const ip_vector_t *ovr) {
    dst->data = concatNodes(p, base->data, base->size, ovr->data, ovr->size, sizeof(*dst->data), &dst->size);
}

static void mergeREVector(apr_pool_t *p, re_vector_t *dst, const re_vector_t *base, const re_vector_t *ovr) {
    dst->data = concatNodes(p, base->data, base->size, ovr->data, ovr->size, sizeof(*dst->data), &dst->size);
}

static void mergeASNVector(apr_pool_t *p, asn_vector_t *dst, const asn_vector_t *base, const asn_vector_t *ovr) {
    dst->data = NULL;
    dst->size = 0;
    if (base->size + ovr->size == 0) {
        return;
    }

    dst->data = apr_palloc(p, (base->size + ovr->size) * sizeof(*dst->data));
    for (size_t i = 0; i < ovr->size; ++i) {
        dst->data[dst->size++] = ovr->data[i];
    }
    for (size_t i = 0; i < base->size; ++i) {
        int shadowed = 0;
        for (size_t j = 0; j < ovr->size && !shadowed; ++j) {
            shadowed = (ovr->data[j].asn == base->data[i].asn);
        }
        if (!shadowed) {
            dst->data[dst->size++] = base->data[i];
        }
    }
}

static void mergeCountryVector(apr_pool_t *p, country_vector_t *dst, const country_vector_t *base,
                               const country_vector_t *ovr) {
    dst->data = NULL;
    dst->size = 0;
    if (base->size + ovr->size == 0) {
        return;
    }

    dst->data = apr_palloc(p, (base->size + ovr->size) * sizeof(*dst->data));
    for (size_t i = 0; i < ovr->size; ++i) {
        dst->data[dst->size++] = ovr->data[i];
    }
    for (size_t i = 0; i < base->size; ++i) {
        int shadowed = 0;
        for (size_t j = 0; j < ovr->size && !shadowed; ++j) {
            shadowed = (ovr->data[j].code != NULL && base->data[i].code != NULL &&
                        strcasecmp(ovr->data[j].code, base->data[i].code) == 0);
        }
        if (!shadowed) {
            dst->data[dst->size++] = base->data[i];
        }
    }
}

static void mergeStatusVector(apr_pool_t *p, status_vector_t *dst, const status_vector_t *base,
                              const status_vector_t *ovr) {
    dst->data = NULL;
    dst->size = 0;
    if (base->size + ovr->size == 0) {
        return;
    }

    dst->data = apr_palloc(p, (base->size + ovr->size) * sizeof(*dst->data));
    for (size_t i = 0; i < ovr->size; ++i) {
        dst->data[dst->size++] = ovr->data[i];
    }
    for (size_t i = 0; i < base->size; ++i) {
        int shadowed = 0;
        for (size_t j = 0; j < ovr->size && !shadowed; ++j) {
            shadowed = (ovr->data[j].status == base->data[i].status);
        }
        if (!shadowed) {
            dst->data[dst->size++] = base->data[i];
        }
    }
}

static void *createSrvConf(apr_pool_t *p, __attribute__((unused)) server_rec *s) {
    repudiator_config_t *cfg = apr_palloc(p, sizeof(repudiator_config_t));
    if (!cfg) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "Failed to allocate configuration");
        return NULL;
    }

    *cfg = (repudiator_config_t){
        .pool = p,
        .enabled = -1,
        .asnDBPath = NULL,
        .countryDBPath = NULL,
        .ipReputation = (ip_vector_t){.data = NULL, .size = 0},
        .uaReputation = (re_vector_t){.data = NULL, .size = 0},
        .uriReputation = (re_vector_t){.data = NULL, .size = 0},
        .asnReputation = (asn_vector_t){.data = NULL, .size = 0},
        .countryReputation = (country_vector_t){.data = NULL, .size = 0},
        .warnReputation = DEFAULT_WARN_REPUTATION,
        .blockReputation = DEFAULT_BLOCK_REPUTATION,
        .perIPReputation = DEFAULT_PER_IP_REPUTATION,
        .perNetworkReputation = DEFAULT_PER_NET_REPUTATION,
        .perASNReputation = DEFAULT_PER_ASN_REPUTATION,
        .scanTime = DEFAULT_SCAN_TIME,
        .warnHttpReply = DEFAULT_WARN_HTTP_REPLY,
        .blockHttpReply = DEFAULT_BLOCK_HTTP_REPLY,
        .stateTemplate = compileTemplate(p, apr_pstrdup(p, (const char *) state_html_file),
                                         STATE_TEMPLATE_PLACEHOLDER),
        .powTemplate = compileTemplate(p, apr_pstrdup(p, (const char *) pow_html_file),
                                       POW_TEMPLATE_PLACEHOLDER),
        .powURI = apr_pstrdup(p, DEFAULT_POW_URI),
        .powCookiePassphrase = NULL,
        .powDifficulty = DEFAULT_POW_DIFFICULTY,
        .powCookieMaxAge = DEFAULT_POW_COOKIE_MAXAGE,
        .powAboveReputation = DEFAULT_POW_ABOVE_REPUTATION,
        .powBelowReputation = DEFAULT_POW_BELOW_REPUTATION
    };

    apr_pool_cleanup_register(p, cfg, apr_pool_cleanup_null, destroyConfig);

    return cfg;
}

static void *mergeSrvConf(apr_pool_t *p, void *basev, void *overridesv) {
    const repudiator_config_t *base = (const repudiator_config_t *) basev;
    const repudiator_config_t *overrides = (const repudiator_config_t *) overridesv;

    repudiator_config_t *cfg = apr_pcalloc(p, sizeof(repudiator_config_t));
    if (!cfg) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "Failed to allocate configuration");
        return NULL;
    }

    *cfg = *base;
    cfg->pool = base->pool;

    cfg->enabled = overrides->enabled != -1 ? overrides->enabled : cfg->enabled;

    mergeIPVector(p, &cfg->ipReputation, &base->ipReputation, &overrides->ipReputation);
    mergeREVector(p, &cfg->uaReputation, &base->uaReputation, &overrides->uaReputation);
    mergeREVector(p, &cfg->uriReputation, &base->uriReputation, &overrides->uriReputation);
    mergeASNVector(p, &cfg->asnReputation, &base->asnReputation, &overrides->asnReputation);
    mergeCountryVector(p, &cfg->countryReputation, &base->countryReputation, &overrides->countryReputation);
    mergeStatusVector(p, &cfg->statusReputation, &base->statusReputation, &overrides->statusReputation);

    cfg->set = base->set | overrides->set;

    // A value from overrides takes precedence as soon as it is explicitly set in this context, even if it corresponds to the default.
#define MERGE_IF_SET(flag, field)       \
    do {                                \
        if (overrides->set & (flag)) {  \
            cfg->field = overrides->field; \
        }                               \
    } while (0)

    MERGE_IF_SET(REP_SET_WARN_REPUTATION, warnReputation);
    MERGE_IF_SET(REP_SET_BLOCK_REPUTATION, blockReputation);
    MERGE_IF_SET(REP_SET_PER_IP_REPUTATION, perIPReputation);
    MERGE_IF_SET(REP_SET_PER_NET_REPUTATION, perNetworkReputation);
    MERGE_IF_SET(REP_SET_PER_ASN_REPUTATION, perASNReputation);
    MERGE_IF_SET(REP_SET_SCAN_TIME, scanTime);
    MERGE_IF_SET(REP_SET_WARN_HTTP_REPLY, warnHttpReply);
    MERGE_IF_SET(REP_SET_BLOCK_HTTP_REPLY, blockHttpReply);
    MERGE_IF_SET(REP_SET_STATE_TEMPLATE, stateTemplate);
    MERGE_IF_SET(REP_SET_POW_TEMPLATE, powTemplate);
    MERGE_IF_SET(REP_SET_POW_URI, powURI);
    MERGE_IF_SET(REP_SET_POW_DIFFICULTY, powDifficulty);
    MERGE_IF_SET(REP_SET_POW_COOKIE_MAXAGE, powCookieMaxAge);
    MERGE_IF_SET(REP_SET_POW_ABOVE_REPUTATION, powAboveReputation);
    MERGE_IF_SET(REP_SET_POW_BELOW_REPUTATION, powBelowReputation);

#undef MERGE_IF_SET

    cfg->powCookiePassphrase = overrides->powCookiePassphrase != NULL
                                   ? overrides->powCookiePassphrase
                                   : cfg->powCookiePassphrase;

    return cfg;
}

static const char *setEnabled(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    if (strcmp("true", value) == 0) {
        cfg->enabled = 1;
    } else if (strcmp("false", value) == 0) {
        cfg->enabled = 0;
    } else {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorEnabled value '%s', mod_repudiator disabled.", value);
        cfg->enabled = 0;
    }

    return NULL;
}

static apr_status_t cleanupDatabase(void *mmdb) {
    MMDB_close((MMDB_s *) mmdb);
    return APR_SUCCESS;
}

static const char *setASNDatabase(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    cfg->asnDBPath = apr_pstrdup(cfg->pool, value);

    MMDB_s *mmdb = apr_pcalloc(cmd->pool, sizeof(MMDB_s));
    int mmdb_error = MMDB_open(cfg->asnDBPath, MMDB_MODE_MMAP, mmdb);
    if (mmdb_error != MMDB_SUCCESS) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf, "ASNDatabase: Failed to open %s: %s",
                     cfg->asnDBPath, MMDB_strerror(mmdb_error));
        return NULL;
    }

    apr_pool_pre_cleanup_register(cmd->pool, mmdb, cleanupDatabase);

    cfg->mmdbASN = mmdb;

    return NULL;
}

static const char *setCountryDatabase(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    cfg->countryDBPath = apr_pstrdup(cfg->pool, value);

    MMDB_s *mmdb = apr_pcalloc(cmd->pool, sizeof(MMDB_s));
    int mmdb_error = MMDB_open(cfg->countryDBPath, MMDB_MODE_MMAP, mmdb);
    if (mmdb_error != MMDB_SUCCESS) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf, "CountryDatabase: Failed to open %s: %s",
                     cfg->countryDBPath, MMDB_strerror(mmdb_error));
        return NULL;
    }

    apr_pool_pre_cleanup_register(cmd->pool, mmdb, cleanupDatabase);

    cfg->mmdbCountry = mmdb;

    return NULL;
}

static const char *setIPReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value,
                                   const char *value2) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    const int rc = parseIPReputation(&cfg->ipReputation, value, value2);

    if (rc == -1) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "IPReputation: OOM");
    } else if (rc != 0) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf, "Invalid RepudiatorIPReputation value '%s' '%s'",
                     value, value2);
    }

    return NULL;
}

static const char *setUAReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value,
                                   const char *value2) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    const int rc = parseRegexReputation(&cfg->uaReputation, value, value2);

    if (rc == -1) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "UAReputation: OOM");
    } else if (rc != 0) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf, "Invalid RepudiatorUAReputation value '%s' '%s'",
                     value, value2);
    }

    return NULL;
}

static const char *setURIReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value,
                                    const char *value2) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    const int rc = parseRegexReputation(&cfg->uriReputation, value, value2);

    if (rc == -1) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "URIReputation: OOM");
    } else if (rc != 0) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf, "Invalid RepudiatorURIReputation value '%s' '%s'",
                     value, value2);
    }

    return NULL;
}

static const char *setASNReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value,
                                    const char *value2) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    const int rc = parseASNReputation(&cfg->asnReputation, value, value2);

    if (rc == -1) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "ASNReputation: OOM");
    } else if (rc != 0) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf, "Invalid RepudiatorASNReputation value '%s' '%s'",
                     value, value2);
    }

    return NULL;
}

static const char *setCountryReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value,
                                        const char *value2) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    const int rc = parseCountryReputation(cfg->pool, &cfg->countryReputation, value, value2);

    if (rc == -1) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "CountryReputation: OOM");
    } else if (rc != 0) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf, "Invalid RepudiatorCountryReputation value '%s' '%s'",
                     value, value2);
    }

    return NULL;
}

static const char *setStatusReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value,
                                       const char *value2) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    const int rc = parseStatusReputation(&cfg->statusReputation, value, value2);

    if (rc == -1) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "StatusReputation: OOM");
    } else if (rc != 0) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf, "Invalid RepudiatorStatusReputation value '%s' '%s'",
                     value, value2);
    }

    return NULL;
}

static const char *setWarnReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_WARN_REPUTATION;
    char *endptr;
    double n;

    errno = 0;
    n = strtod(value, &endptr);
    if (errno || *endptr != '\0') {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorWarnReputation value '%s', using default %4.2f.",
                     value, DEFAULT_WARN_REPUTATION);
        cfg->warnReputation = DEFAULT_WARN_REPUTATION;
    } else {
        cfg->warnReputation = n;
    }

    return NULL;
}

static const char *setBlockReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_BLOCK_REPUTATION;
    char *endptr;
    double n;

    errno = 0;
    n = strtod(value, &endptr);
    if (errno || *endptr != '\0') {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorBlockReputation value '%s', using default %4.2f.",
                     value, DEFAULT_BLOCK_REPUTATION);
        cfg->blockReputation = DEFAULT_BLOCK_REPUTATION;
    } else {
        cfg->blockReputation = n;
    }

    return NULL;
}

static const char *setPerIPReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_PER_IP_REPUTATION;
    char *endptr;
    double n;

    errno = 0;
    n = strtod(value, &endptr);
    if (errno || *endptr != '\0') {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorPerIPReputation value '%s', using default %4.2f.",
                     value, DEFAULT_PER_IP_REPUTATION);
        cfg->perIPReputation = DEFAULT_PER_IP_REPUTATION;
    } else {
        cfg->perIPReputation = n;
    }

    return NULL;
}

static const char *setPerNetworkReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_PER_NET_REPUTATION;
    char *endptr;
    double n;

    errno = 0;
    n = strtod(value, &endptr);
    if (errno || *endptr != '\0') {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorPerNetReputation value '%s', using default %4.2f.",
                     value, DEFAULT_PER_NET_REPUTATION);
        cfg->perNetworkReputation = DEFAULT_PER_NET_REPUTATION;
    } else {
        cfg->perNetworkReputation = n;
    }

    return NULL;
}

static const char *setPerASNReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_PER_ASN_REPUTATION;
    char *endptr;
    double n;

    errno = 0;
    n = strtod(value, &endptr);
    if (errno || *endptr != '\0') {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorPerASNReputation value '%s', using default %4.2f.",
                     value, DEFAULT_PER_ASN_REPUTATION);
        cfg->perASNReputation = DEFAULT_PER_ASN_REPUTATION;
    } else {
        cfg->perASNReputation = n;
    }

    return NULL;
}

static const char *setScanTime(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_SCAN_TIME;
    char *endptr;
    long n;

    errno = 0;
    n = strtol(value, &endptr, 0);
    if (errno || *endptr != '\0' || n < 1) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorScanTime value '%s', using default %d.",
                     value, DEFAULT_SCAN_TIME);
        cfg->scanTime = DEFAULT_SCAN_TIME;
    } else {
        cfg->scanTime = n;
    }

    return NULL;
}

static const char *setWarnHttpReply(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_WARN_HTTP_REPLY;
    char *endptr;
    long n;

    errno = 0;
    n = strtol(value, &endptr, 0);
    if (errno || *endptr != '\0' || ((n < 99 || n > 599) && n != OK && n != DECLINED)) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorWarnHttpReply value '%s', using default %d.",
                     value, DEFAULT_WARN_HTTP_REPLY);
        cfg->warnHttpReply = DEFAULT_WARN_HTTP_REPLY;
    } else {
        cfg->warnHttpReply = (int) n;
    }

    return NULL;
}

static const char *setBlockHttpReply(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_BLOCK_HTTP_REPLY;
    char *endptr;
    long n;

    errno = 0;
    n = strtol(value, &endptr, 0);
    if (errno || *endptr != '\0' || ((n < 99 || n > 599) && n != OK && n != DECLINED)) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorBlockHttpReply value '%s', using default %d.",
                     value, DEFAULT_BLOCK_HTTP_REPLY);
        cfg->blockHttpReply = DEFAULT_BLOCK_HTTP_REPLY;
    } else {
        cfg->blockHttpReply = (int) n;
    }

    return NULL;
}

// Loads a template file completely into pool p. On any error a warning is logged, APR_SUCCESS is not returned and
// the caller keeps the previous (built-in) template.
static apr_status_t readTemplateFile(apr_pool_t *p, apr_pool_t *ptemp, const char *directive, const char *path,
                                     char **out) {
    apr_file_t *f;
    apr_finfo_t finfo;

    apr_status_t rv = apr_file_open(&f, path, APR_FOPEN_READ | APR_FOPEN_BINARY, APR_FPROT_OS_DEFAULT, ptemp);
    if (rv != APR_SUCCESS) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, rv, ap_server_conf, "%s: Couldn't open '%s', using built-in template",
                     directive, path);
        return rv;
    }

    if ((rv = apr_file_info_get(&finfo, APR_FINFO_SIZE, f)) != APR_SUCCESS) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, rv, ap_server_conf, "%s: Couldn't stat '%s', using built-in template",
                     directive, path);
        apr_file_close(f);
        return rv;
    }

    if (finfo.size <= 0 || finfo.size > MAX_BUF_LEN) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "%s: '%s' is empty or larger than %d bytes, using built-in template", directive, path,
                     MAX_BUF_LEN);
        apr_file_close(f);
        return APR_EINVAL;
    }

    const apr_size_t size = (apr_size_t) finfo.size;
    char *buf = apr_palloc(p, size + 1);
    apr_size_t read = 0;

    rv = apr_file_read_full(f, buf, size, &read);
    apr_file_close(f);

    if (rv != APR_SUCCESS || read != size) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, rv, ap_server_conf, "%s: Couldn't read '%s', using built-in template",
                     directive, path);
        return rv != APR_SUCCESS ? rv : APR_EGENERAL;
    }

    buf[size] = '\0';
    *out = buf;

    return APR_SUCCESS;
}

static const char *setStateTemplateFile(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    char *tpl = NULL;
    if (readTemplateFile(cfg->pool, cmd->temp_pool, "RepudiatorStateTemplateFile", value, &tpl) == APR_SUCCESS) {
        cfg->stateTemplate = compileTemplate(cfg->pool, tpl, STATE_TEMPLATE_PLACEHOLDER);
        cfg->set |= REP_SET_STATE_TEMPLATE;
    }

    return NULL;
}

static const char *setPOWUri(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_POW_URI;

    if (value != NULL && value[0] == '/') {
        cfg->powURI = apr_pstrdup(cfg->pool, value);
    } else {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorPOWUri value '%s', using default %s.",
                     value, DEFAULT_POW_URI);
        cfg->powURI = apr_pstrdup(cfg->pool, DEFAULT_POW_URI);
    }

    return NULL;
}

static const char *setPOWTemplateFile(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    char *tpl = NULL;
    if (readTemplateFile(cfg->pool, cmd->temp_pool, "RepudiatorPOWTemplateFile", value, &tpl) == APR_SUCCESS) {
        cfg->powTemplate = compileTemplate(cfg->pool, tpl, POW_TEMPLATE_PLACEHOLDER);
        cfg->set |= REP_SET_POW_TEMPLATE;
    }

    return NULL;
}

static const char *setPOWCookiePassphrase(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    if (value != NULL && *value != '\0') {
        cfg->powCookiePassphrase = apr_pstrdup(cfg->pool, value);
    }

    return NULL;
}

static const char *setPOWDifficulty(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_POW_DIFFICULTY;
    char *endptr;
    long n;

    errno = 0;
    n = strtol(value, &endptr, 0);
    if (errno || *endptr != '\0' || n < 1 || n > 32) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorPOWDifficulty value '%s', using default %d.",
                     value, DEFAULT_POW_DIFFICULTY);
        cfg->powDifficulty = DEFAULT_POW_DIFFICULTY;
    } else {
        cfg->powDifficulty = (int) n;
    }

    return NULL;
}

static const char *setPOWCookieMaxAge(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_POW_COOKIE_MAXAGE;
    char *endptr;
    long n;

    errno = 0;
    n = strtol(value, &endptr, 0);
    if (errno || *endptr != '\0') {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorPOWCookieMaxAge value '%s', using default %d.",
                     value, DEFAULT_POW_COOKIE_MAXAGE);
        cfg->powCookieMaxAge = DEFAULT_POW_COOKIE_MAXAGE;
    } else {
        cfg->powCookieMaxAge = (int) n;
    }

    return NULL;
}

static const char *setPOWAboveReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_POW_ABOVE_REPUTATION;
    char *endptr;
    double n;

    errno = 0;
    n = strtod(value, &endptr);
    if (errno || *endptr != '\0') {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorPOWAboveReputation value '%s', using default %4.2f.",
                     value, DEFAULT_POW_ABOVE_REPUTATION);
        cfg->powAboveReputation = DEFAULT_POW_ABOVE_REPUTATION;
    } else {
        cfg->powAboveReputation = n;
    }

    return NULL;
}

static const char *setPOWBelowReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_POW_BELOW_REPUTATION;
    char *endptr;
    double n;

    errno = 0;
    n = strtod(value, &endptr);
    if (errno || *endptr != '\0') {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorPOWBelowReputation value '%s', using default %4.2f.",
                     value, DEFAULT_POW_BELOW_REPUTATION);
        cfg->powBelowReputation = DEFAULT_POW_BELOW_REPUTATION;
    } else {
        cfg->powBelowReputation = n;
    }

    return NULL;
}

static const command_rec configCmds[] = {
    AP_INIT_TAKE1("RepudiatorEnabled", setEnabled, NULL, RSRC_CONF,
                  "Enable mod_repudiator (either globally or in the virtualhost where it is specified)"),

    AP_INIT_TAKE1("RepudiatorASNDatabase", setASNDatabase, NULL, RSRC_CONF, "Set path to Maxmind ASN database"),

    AP_INIT_TAKE1("RepudiatorCountryDatabase", setCountryDatabase, NULL, RSRC_CONF,
                  "Set path to Maxmind country database"),

    AP_INIT_ITERATE2("RepudiatorIPReputation", setIPReputation, NULL, RSRC_CONF, "IP-address based reputation"),

    AP_INIT_ITERATE2("RepudiatorUAReputation", setUAReputation, NULL, RSRC_CONF, "User agent based reputation"),

    AP_INIT_ITERATE2("RepudiatorURIReputation", setURIReputation, NULL, RSRC_CONF, "URI based reputation"),

    AP_INIT_ITERATE2("RepudiatorASNReputation", setASNReputation, NULL, RSRC_CONF, "ASN based reputation"),

    AP_INIT_ITERATE2("RepudiatorCountryReputation", setCountryReputation, NULL, RSRC_CONF, "Country based reputation"),

    AP_INIT_ITERATE2("RepudiatorStatusReputation", setStatusReputation, NULL, RSRC_CONF,
                     "Return Code based reputation"),

    AP_INIT_TAKE1("RepudiatorWarnReputation", setWarnReputation, NULL, RSRC_CONF, "Warning reputation"),

    AP_INIT_TAKE1("RepudiatorBlockReputation", setBlockReputation, NULL, RSRC_CONF, "Blocking reputation"),

    AP_INIT_TAKE1("RepudiatorPerIPReputation", setPerIPReputation, NULL, RSRC_CONF, "Per IP reputation"),

    AP_INIT_TAKE1("RepudiatorPerNetReputation", setPerNetworkReputation, NULL, RSRC_CONF, "Per network reputation"),

    AP_INIT_TAKE1("RepudiatorPerASNReputation", setPerASNReputation, NULL, RSRC_CONF, "Per ASN reputation"),

    AP_INIT_TAKE1("RepudiatorScanTime", setScanTime, NULL, RSRC_CONF, "Scan time"),

    AP_INIT_TAKE1("RepudiatorWarnHttpReply", setWarnHttpReply, NULL, RSRC_CONF, "Warning HTTP error code"),

    AP_INIT_TAKE1("RepudiatorBlockHttpReply", setBlockHttpReply, NULL, RSRC_CONF, "Blocking HTTP error code"),

    AP_INIT_TAKE1("RepudiatorStateTemplateFile", setStateTemplateFile, NULL, RSRC_CONF, "State template file"),

    AP_INIT_TAKE1("RepudiatorPOWUri", setPOWUri, NULL, RSRC_CONF, "POW URI"),

    AP_INIT_TAKE1("RepudiatorPOWTemplateFile", setPOWTemplateFile, NULL, RSRC_CONF, "POW template file"),

    AP_INIT_TAKE1("RepudiatorPOWCookiePassphrase", setPOWCookiePassphrase, NULL, RSRC_CONF, "POW Cookie passphrase"),

    AP_INIT_TAKE1("RepudiatorPOWDifficulty", setPOWDifficulty, NULL, RSRC_CONF, "POW Challenge difficulty"),

    AP_INIT_TAKE1("RepudiatorPOWCookieMaxAge", setPOWCookieMaxAge, NULL, RSRC_CONF, "POW Cookie max age"),

    AP_INIT_TAKE1("RepudiatorPOWAboveReputation", setPOWAboveReputation, NULL, RSRC_CONF,
                  "POW challenge above reputation"),

    AP_INIT_TAKE1("RepudiatorPOWBelowReputation", setPOWBelowReputation, NULL, RSRC_CONF,
                  "POW challenge below reputation"),

    {NULL, {NULL}, NULL, 0, RAW_ARGS, NULL}
};

// Seeds rand() for the POW challenges once per child process. Time in microseconds and the process id make sure that
// children started in the same second get different sequences.
static void childInitHook(apr_pool_t *p, server_rec *s) {
    const apr_time_t now = apr_time_now();
    srand((unsigned int) (now ^ (now >> 32) ^ ((apr_time_t) getpid() << 16)));
}

static void registerHooks(apr_pool_t *p) {
    ap_hook_pre_config(preConfigHook, NULL, NULL, APR_HOOK_FIRST);
    ap_hook_post_config(postConfigHook,NULL,NULL,APR_HOOK_LAST);
    ap_hook_child_init(childInitHook, NULL, NULL, APR_HOOK_MIDDLE);

    ap_register_output_filter(FIXUP_HEADERS_OUT_FILTER, headersOutputFilter,NULL, AP_FTYPE_CONTENT_SET);
    ap_register_output_filter(FIXUP_HEADERS_ERR_FILTER, headersErrorFilter,NULL, AP_FTYPE_CONTENT_SET);

    ap_hook_insert_filter(headersInsertOutputFilter, NULL, NULL, APR_HOOK_LAST);
    ap_hook_insert_error_filter(headersInsertErrorFilter, NULL, NULL, APR_HOOK_LAST);

    ap_hook_handler(counterStats, NULL, NULL, APR_HOOK_REALLY_FIRST);

    ap_hook_access_checker(powChallenge, NULL, NULL, APR_HOOK_REALLY_FIRST);
    ap_hook_access_checker(accessChecker, NULL, NULL, APR_HOOK_REALLY_FIRST);
}

AP_DECLARE_MODULE(repudiator) = {
    STANDARD20_MODULE_STUFF,
    NULL,
    NULL,
    createSrvConf,
    mergeSrvConf,
    configCmds,
    registerHooks,
    AP_MODULE_FLAG_NONE
};
