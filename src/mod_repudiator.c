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
#include "apr_shm.h"
#include "apr_global_mutex.h"
#include "httpd.h"
#include "http_core.h"
#include "http_config.h"
#include "http_log.h"
#include "http_main.h"
#include "http_request.h"
#include "http_protocol.h"
#include "http_connection.h"
#include "util_cookies.h"
#include "util_mutex.h"
#include "ap_mpm.h"

#include "json.c"
#include "shm_table.c"
#include "shm_ring.c"
#include "sha256.c"
#include "hmac.c"
#include "stats_batch.c"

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
#define DEFAULT_ERROR_MIN_REQUESTS      20
#define DEFAULT_OUTAGE_MIN_RESPONSES    20

// Backend outage detection: responses of proxied requests are counted in time buckets, the outage ratio is evaluated
// over the last OUTAGE_BUCKETS buckets (30 seconds).
#define OUTAGE_BUCKET_SECONDS           5
#define OUTAGE_BUCKETS                  6

// Set in r->notes when the module itself answers the request with the warn or block reply; such responses don't count
// as errors of the client.
#define NOTE_REJECTED                   "repudiator-rejected"

#define MAX_BUF_LEN 1000000

// Number of request entries (client IPs) in shared memory; networks and ASNs get a fraction of it.
#define DEFAULT_MAX_ENTRIES             65536
#define MIN_MAX_ENTRIES                 1024
#define MAX_MAX_ENTRIES                 (16 * 1024 * 1024)
#define NETWORK_ENTRIES_DIVISOR         4
#define ASN_ENTRIES_DIVISOR             16
#define CONN_ENTRIES_DIVISOR            4
#define OUTBOX_ENTRIES_DIVISOR          4
#define PEER_ENTRIES_DIVISOR            4

// Peers per node (RepudiatorPeer), also the report slots per peer table entry
#define PEER_MAX                        8

// Open connections per IP are counted only while a connection holds a slot. The expiry of a counter is set when its
// first connection opens and not extended afterwards: a counter left too high by a killed child (no cleanup) heals
// after this time, at the price of undercounting connections that stay open longer (fail-open).
#define CONN_ENTRY_LIFETIME             600

// Connection level checks need conn_rec->outgoing (httpd 2.4.49) to tell client connections from mod_proxy's
// backend connections, which run through the same pre_connection hook.
#if AP_MODULE_MAGIC_AT_LEAST(20120211, 116)
#define REP_CONN_CHECKS                 1
#else
#define REP_CONN_CHECKS                 0
#endif

#define CONN_INPUT_FILTER               "REPUDIATOR_CONN_IN"

// Mutex type of the shared memory tables, configurable with "Mutex <mech> repudiator-shm"
#define REP_SHM_MUTEX                   "repudiator-shm"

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
    REP_SET_EARLY_REJECT = 1u << 15,
    REP_SET_MAX_CONNS_PER_IP = 1u << 16,
    REP_SET_CONN_LIMIT_REPUTATION = 1u << 17,
    REP_SET_SLOW_REPUTATION = 1u << 18,
    REP_SET_ERROR_RATIO = 1u << 19,
    REP_SET_ERROR_REPUTATION = 1u << 20,
    REP_SET_PER_BACKEND_SECOND_REPUTATION = 1u << 21,
    REP_SET_TOKEN_INVALID_REPUTATION = 1u << 22,
    REP_SET_TOKEN_STATUS_DAMP = 1u << 23,
    REP_SET_EMERGENCY_POW_ABOVE = 1u << 24,
};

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

// Runtime table entries, stored in shared memory (see shm_table.c): they start with a shm_entry_t and hold no
// pointers.

// Requests of an ASN or a network within the scan window that started at windowStart

typedef struct {
    shm_entry_t e;
    uint32_t asn;
    time_t windowStart;
    size_t count;
} asn_count_t;

typedef struct {
    shm_entry_t e;
    ip_node_t addr;
    time_t windowStart;
    size_t count;
} nw_count_t;

// Open connections of one client IP
typedef struct {
    shm_entry_t e;
    ip_node_t addr;
    size_t count;
} conn_count_t;

// Responses of proxied requests within one time bucket, updated lock-free
typedef struct {
    int64_t epoch; // bucket number: time / OUTAGE_BUCKET_SECONDS
    uint32_t total;
    uint32_t failed; // 502, 503, 504
} outage_bucket_t;

// Backend responses of all clients, shared by all child processes
typedef struct {
    outage_bucket_t buckets[OUTAGE_BUCKETS];
    int outage; // state of the last evaluation, to log its changes
} backend_state_t;

// ISO 3166-1 alpha-2 country code plus terminating NUL
#define COUNTRY_CODE_SIZE 3

// A request entry can be copied as a whole (snapshots). addr also carries the network mask of the MaxMind lookup,
// i.e. the key of the network entry.
typedef struct {
    shm_entry_t e;

    uint32_t asn;
    char countryCode[COUNTRY_CODE_SIZE];
    ip_node_t addr;

    // Start of the scan window: the counters and reputations below cover the requests since then and start over once
    // it is RepudiatorScanTime seconds old, even if the client never paused
    time_t windowStart;
    size_t count;
    // Error responses (4xx/5xx) within the scan window, without the module's own warn/block replies
    uint32_t err4xx;
    uint32_t err5xx;
    uint32_t errPenalties;
    // Seconds the backends took to answer the proxied requests within the scan window
    double backendSeconds;

    double ipReputation;
    double uaReputation;
    double uriReputation;
    double asnReputation;
    double countryReputation;
    double statusReputation;
    // Penalties of the connection level checks (too many connections, slow requests) and of the error ratio. Not reset
    // by a solved POW challenge.
    double abuseReputation;
    double reputation;
    // Reputation without the reports of the peers: the value shared with them (no echo)
    double ownReputation;
    // The reputation was sent to the peers; set and cleared by repudiatord
    int peerShared;
} req_node_t;

// Process local handles of the runtime tables. The shared memory segment and the mutexes are created per
// configuration generation in the parent (post_config) and inherited by the children.
typedef struct {
    apr_shm_t *shm;
    shm_table_t requests;
    shm_table_t networks;
    shm_table_t asns;
    shm_table_t conns;
    backend_state_t *backend;
    // Peer exchange (repudiatord.c); only set up if peers are configured
    struct daemon_hdr_s *daemon;
    shm_ring_t outbox;
    shm_table_t peers;
    // Statistics export (stats_export.c); only set up if a stats server is configured
    shm_ring_t events;
    // Limits per token (token.c); only set up if tokens are configured
    shm_table_t tokens;
} repudiator_state_t;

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
    // POW boundary closer to OK while the emergency mode is active (only if REP_SET_EMERGENCY_POW_ABOVE is set)
    double emergencyPOWAbove;

    // Connection level checks; they use the configuration of the connection's base server (see preConnectionHook)
    int earlyReject;
    long maxConnsPerIP;
    double connLimitReputation;
    double slowReputation;
    ip_vector_t connExempt;

    // Error ratio per IP: penalty for each error response while the ratio is exceeded
    double errorRatio;
    long errorMinRequests;
    double errorReputation;

    // Penalty per second the backends took to answer the proxied requests of an IP within the scan window
    double perBackendSecondReputation;

    // Tokens: penalty for an invalid token, factor for the status reputation of requests with a valid token
    double tokenInvalidReputation;
    double tokenStatusDamp;
} repudiator_config_t;

// Timing of a proxied request, kept in its request_config: from the end of the fixups (the handler starts) to the
// first response data (the backend answered).
typedef struct {
    apr_time_t start;
    apr_time_t firstByte;
} backend_timing_t;

// Request phases of an HTTP/1.x connection, tracked by the connection input filter
enum {
    CONN_PHASE_NONE = 0,
    CONN_PHASE_HEADER,
    CONN_PHASE_BODY,
};

// Per connection state of the connection level checks, allocated from c->pool
typedef struct {
    const repudiator_config_t *cfg;
    ip_node_t addr;
    int counted;   // holds a slot in the connection counter
    int phase;     // CONN_PHASE_*
    int dataSeen;  // header phase: data of the request has arrived
    int penalized; // a connection is penalized at most once
} conn_ctx_t;

static repudiator_state_t repudiator_state;

// RepudiatorMaxEntries (global only); reset to the default in pre_config, so a removed directive takes effect on
// restart.
static size_t repudiator_max_entries = DEFAULT_MAX_ENTRIES;

// RepudiatorBackendOutageRatio (global only, the counters are shared by all virtual hosts); reset in pre_config.
static double repudiator_outage_ratio = 0.0;
static long repudiator_outage_min_responses = DEFAULT_OUTAGE_MIN_RESPONSES;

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

static int sameIP(const ip_node_t *a, const ip_node_t *b);

static int ipMatches(const ip_node_t *node, const ip_node_t *ipNode);

static __attribute__((unused)) int ipInList(const ip_vector_t *list, const ip_node_t *ipNode);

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

static void storeRequestReputation(const ip_node_t *ip, double reputation, double ownReputation, int powPassed);

// Peer exchange (repudiatord.c)
static void resetPeerConfig(void);

static int peersEnabled(void);

static int daemonEnabled(void);

static apr_size_t daemonStateBytes(void);

static void daemonStateInit(char *base);

static void markDirty(const ip_node_t *ip);

static int shareworthy(const repudiator_config_t *cfg, const req_node_t *req);

static double peerReputation(const repudiator_config_t *cfg, const ip_node_t *ip, double own, int powPassed);

static int peerCountersMode(void);

static double peerCountersReputation(const repudiator_config_t *cfg, const ip_node_t *ip, const req_node_t *req,
                                     double damp, double statusDamp, int powPassed, int *peers);

static int initDaemon(apr_pool_t *pconf, server_rec *s);

static void childInitPeers(void);

static const char *peerStatsJson(apr_pool_t *p);

static int emergencyActive(void);

static void countEmergencyRequest(void);

static const char *emergencyJson(apr_pool_t *p);

// Statistics export (stats_export.c)
static void resetStatsConfig(void);

static int exportEnabled(void);

static void statsDecide(request_rec *r, int state, unsigned int flags, const req_node_t *req, int located,
                        uint32_t asn, const char *country);

static int statsLogTransaction(request_rec *r);

static void statsConnectionEvent(const conn_rec *c, int state, double abuse);

static const char *statsExportJson(apr_pool_t *p);

static const char *setPenalty(cmd_parms *cmd, const char *value, double *field, unsigned int flag);

// Tokens (token.c)
static int tokensEnabled(void);

static apr_size_t tokenStateBytes(void);

static void tokenStateInit(char *base);

static int addRequestResult(const repudiator_config_t *cfg, const ip_node_t *ip, double statusReputation, int status,
                            int countError, double backendSeconds, req_node_t *out);

static int incNetworkCount(const ip_node_t *addr, time_t update, time_t scanTime);

static size_t getNetworkCount(const ip_node_t *addr);

static int incASNCount(uint32_t asn, time_t update, time_t scanTime);

static size_t getASNCount(uint32_t asn);

static __attribute__((unused)) void addAbuseReputation(const ip_node_t *ip, double penalty, time_t now, time_t scanTime);

static __attribute__((unused)) int isRejectedEarly(const repudiator_config_t *cfg, const ip_node_t *ip, time_t now);

static __attribute__((unused)) size_t acquireConn(const ip_node_t *ip, time_t now);

static __attribute__((unused)) void releaseConn(const ip_node_t *ip);

static apr_status_t createState(apr_pool_t *pconf, server_rec *s);

static void childInitState(apr_pool_t *p, server_rec *s);

static uint64_t sipHash24(const unsigned char key[HASH_KEY_SIZE], const void *data, size_t len);

static uint64_t hashKey(const void *data, size_t len);

static int reputationState(const repudiator_config_t *cfg, double reputation);

static int inPOWRange(const repudiator_config_t *cfg, double reputation);

static double calcReputation(const repudiator_config_t *cfg, const req_node_t *reqNode, int type);

static int accessChecker(request_rec *r);

static int doHeaders(const repudiator_config_t *cfg, request_rec *r, apr_table_t *headers);

static void handleStatusCode(const repudiator_config_t *cfg, const request_rec *r);

static apr_status_t headersOutputFilter(ap_filter_t *f, apr_bucket_brigade *in);

static apr_status_t headersErrorFilter(ap_filter_t *f, apr_bucket_brigade *in);

// --------------------------------------------------------------------------------------------------------------------
// POW Challenge
// --------------------------------------------------------------------------------------------------------------------

static int countLeadingZeroBits(const uint8_t *hash, size_t nbytes);

static int powHmacHex(const repudiator_config_t *cfg, const char *msg, char out[SHA256_HEX_SIZE]);


static void powGenerateRandomChallenge(char *challenge, size_t bytes);

static int powValidateClientInfo(const char *ci);

static int powCheckClientInfo(JsonValue *cijson);

static int powCookieHandler(request_rec *r);

static int powChallenge(request_rec *r);

static int powCapable(const request_rec *r);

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

static int sameIP(const ip_node_t *a, const ip_node_t *b) {
    if (a->family != b->family) {
        return 0;
    }

    return a->family == AF_INET
               ? a->ip.v4.s_addr == b->ip.v4.s_addr
               : memcmp(&a->ip.v6, &b->ip.v6, sizeof(a->ip.v6)) == 0;
}

// Does ipNode match the address or network node (as parsed by parseIPReputation())?
static int ipMatches(const ip_node_t *node, const ip_node_t *ipNode) {
    return node->family == ipNode->family && (sameIP(node, ipNode) || isInRange(node, ipNode));
}

static int ipInList(const ip_vector_t *list, const ip_node_t *ipNode) {
    for (size_t i = 0; i < list->size; ++i) {
        if (ipMatches(&list->data[i], ipNode)) {
            return 1;
        }
    }
    return 0;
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
        if (ipMatches(&ipReputation->data[i], ipNode)) {
            rc += ipReputation->data[i].reputation;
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

// --------------------------------------------------------------------------------------------------------------------
// State store
// --------------------------------------------------------------------------------------------------------------------

static time_t stateNow(void) {
    return (time_t) apr_time_sec(apr_time_now());
}

static uint64_t hashRequestKey(const ip_node_t *ip) {
    return ip->family == AF_INET
               ? hashKey(&ip->ip.v4, sizeof(ip->ip.v4))
               : hashKey(&ip->ip.v6, sizeof(ip->ip.v6));
}

static int matchRequest(const void *elem, const void *key) {
    return sameIP(&((const req_node_t *) elem)->addr, key);
}

static req_node_t *findRequest(const ip_node_t *ip, const time_t now) {
    return shmTableFind(&repudiator_state.requests, hashRequestKey(ip), ip, matchRequest, now);
}

// Adds/updates the request entry for ip and stores a snapshot of it in *out. Returns 0 on success, -1 on error.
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

    const shm_table_t *t = &repudiator_state.requests;
    if (shmTableLock(t) != APR_SUCCESS) {
        return -1;
    }

    int created;
    req_node_t *node = shmTableUpsert(t, hashRequestKey(ip), ip, matchRequest, timestamp, &created);

    const int inWindow = !created && timestamp - node->windowStart < cfg->scanTime;

    if (!inWindow || node->count == 0) {
        // New entry, expired scan window (start over, including the status code based reputation) or an entry
        // created by a connection level penalty (count 0), whose penalty and window stay.
        const shm_entry_t e = node->e;
        const double abuseRep = inWindow ? node->abuseReputation : 0.0;
        const time_t windowStart = inWindow ? node->windowStart : timestamp;

        memset(node, 0, sizeof(*node));
        node->e = e;
        node->windowStart = windowStart;
        node->asn = asn;
        node->addr = *ip;
        node->count = 1;
        if (countryCode != NULL) {
            apr_cpystrn(node->countryCode, countryCode, sizeof(node->countryCode));
        }

        node->ipReputation = ipRep;
        node->uaReputation = uaRep;
        node->uriReputation = uriRep;
        node->asnReputation = asnRep;
        node->countryReputation = countryRep;
        node->abuseReputation = abuseRep;
        node->reputation = abuseRep;
    } else {
        if (node->count == SIZE_MAX) {
            shmTableUnlock(t);
            return -1;
        }
        node->count++;
        node->ipReputation += ipRep;
        node->uaReputation += uaRep;
        node->uriReputation += uriRep;
        node->asnReputation += asnRep;
        node->countryReputation += countryRep;
    }
    node->e.lastSeen = timestamp;
    node->e.expires = timestamp + cfg->scanTime * 2;

    *out = *node;

    shmTableUnlock(t);

    return 0;
}

// Stores a snapshot of the request entry for ip in *out. Returns 0 if found, -1 otherwise.
static int getRequest(const ip_node_t *ip, req_node_t *out) {
    const shm_table_t *t = &repudiator_state.requests;
    if (shmTableLock(t) != APR_SUCCESS) {
        return -1;
    }

    const req_node_t *node = findRequest(ip, stateNow());
    if (node != NULL) {
        *out = *node;
    }

    shmTableUnlock(t);

    return node != NULL ? 0 : -1;
}

// Writes the computed reputation (with the reports of the peers) and the own reputation (without them) back into the
// shared request entry. If powPassed is set, the content based reputation parts are reset as well (the client solved
// the POW challenge).
static void storeRequestReputation(const ip_node_t *ip, const double reputation, const double ownReputation,
                                   const int powPassed) {
    const shm_table_t *t = &repudiator_state.requests;
    if (shmTableLock(t) != APR_SUCCESS) {
        return;
    }

    req_node_t *node = findRequest(ip, stateNow());
    if (node != NULL) {
        if (powPassed) {
            node->uaReputation = 0;
            node->uriReputation = 0;
            node->statusReputation = 0;
            node->countryReputation = 0;
            node->asnReputation = 0;
        }
        node->reputation = reputation;
        node->ownReputation = ownReputation;
    }

    shmTableUnlock(t);
}

// Is the error ratio check of cfg enabled?
static int errorRatioEnabled(const repudiator_config_t *cfg) {
    return cfg->errorRatio > 0.0 && cfg->errorReputation != 0.0;
}

// Records the outcome of a finished request in the request entry for ip (if any): adds the status code based
// reputation and the backend time and, if countError is set, counts an error response (4xx/5xx). While the error
// ratio of the scan window exceeds the configured one, each error response adds the error penalty to the abuse
// reputation. Returns 1 if the penalty was added (*out then holds a snapshot of the entry), otherwise 0.
static int addRequestResult(const repudiator_config_t *cfg, const ip_node_t *ip, const double statusReputation,
                            const int status, const int countError, const double backendSeconds, req_node_t *out) {
    const shm_table_t *t = &repudiator_state.requests;
    if (shmTableLock(t) != APR_SUCCESS) {
        return 0;
    }

    int penalized = 0;
    req_node_t *node = findRequest(ip, stateNow());
    if (node != NULL) {
        node->statusReputation += statusReputation;
        node->backendSeconds += backendSeconds;

        if (countError) {
            if (status >= 500) {
                node->err5xx += node->err5xx < UINT32_MAX;
            } else {
                node->err4xx += node->err4xx < UINT32_MAX;
            }

            const double errors = (double) node->err4xx + (double) node->err5xx;
            if (errorRatioEnabled(cfg) && node->count >= (size_t) cfg->errorMinRequests
                && errors > cfg->errorRatio * (double) node->count) {
                node->abuseReputation += cfg->errorReputation;
                node->reputation += cfg->errorReputation;
                node->ownReputation += cfg->errorReputation;
                node->errPenalties += node->errPenalties < UINT32_MAX;
                *out = *node;
                penalized = 1;
            }
        }
    }

    shmTableUnlock(t);

    return penalized;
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

int incNetworkCount(const ip_node_t *addr, const time_t update, const time_t scanTime) {
    const shm_table_t *t = &repudiator_state.networks;
    if (shmTableLock(t) != APR_SUCCESS) {
        return -1;
    }

    int created;
    nw_count_t *node = shmTableUpsert(t, hashNetworkKey(addr), addr, matchNetwork, update, &created);

    if (created) {
        node->addr = *addr;
        node->windowStart = update;
        node->count = 1;
    } else if (update - node->windowStart >= scanTime) {
        node->windowStart = update;
        node->count = 1;
    } else {
        node->count++;
    }
    node->e.lastSeen = update;
    node->e.expires = update + scanTime * 2;

    shmTableUnlock(t);

    return 0;
}

// Current request count of the network addr belongs to (addr must carry the mask of the MaxMind lookup).
static size_t getNetworkCount(const ip_node_t *addr) {
    const shm_table_t *t = &repudiator_state.networks;
    if (shmTableLock(t) != APR_SUCCESS) {
        return 0;
    }

    const nw_count_t *node = shmTableFind(t, hashNetworkKey(addr), addr, matchNetwork, stateNow());
    const size_t count = node != NULL ? node->count : 0;

    shmTableUnlock(t);

    return count;
}

static uint64_t hashASNKey(const uint32_t asn) {
    return hashKey(&asn, sizeof(asn));
}

static int matchASN(const void *elem, const void *key) {
    return ((const asn_count_t *) elem)->asn == *(const uint32_t *) key;
}

int incASNCount(const uint32_t asn, const time_t update, const time_t scanTime) {
    const shm_table_t *t = &repudiator_state.asns;
    if (shmTableLock(t) != APR_SUCCESS) {
        return -1;
    }

    int created;
    asn_count_t *node = shmTableUpsert(t, hashASNKey(asn), &asn, matchASN, update, &created);

    if (created) {
        node->asn = asn;
        node->windowStart = update;
        node->count = 1;
    } else if (update - node->windowStart >= scanTime) {
        node->windowStart = update;
        node->count = 1;
    } else {
        node->count++;
    }
    node->e.lastSeen = update;
    node->e.expires = update + scanTime * 2;

    shmTableUnlock(t);

    return 0;
}

// Current request count of the ASN.
static size_t getASNCount(const uint32_t asn) {
    const shm_table_t *t = &repudiator_state.asns;
    if (shmTableLock(t) != APR_SUCCESS) {
        return 0;
    }

    const asn_count_t *node = shmTableFind(t, hashASNKey(asn), &asn, matchASN, stateNow());
    const size_t count = node != NULL ? node->count : 0;

    shmTableUnlock(t);

    return count;
}

// Adds a penalty of the connection level checks to the request entry of ip. The entry is created if needed (count 0:
// the client may not have completed a request yet). The stored reputation is updated right away, so the early reject
// takes effect without another request.
static void addAbuseReputation(const ip_node_t *ip, const double penalty, const time_t now, const time_t scanTime) {
    const shm_table_t *t = &repudiator_state.requests;
    if (shmTableLock(t) != APR_SUCCESS) {
        return;
    }

    int created;
    req_node_t *node = shmTableUpsert(t, hashRequestKey(ip), ip, matchRequest, now, &created);

    if (created || now - node->windowStart >= scanTime) {
        const shm_entry_t e = node->e;
        memset(node, 0, sizeof(*node));
        node->e = e;
        node->addr = *ip;
        node->windowStart = now;
    }
    node->abuseReputation += penalty;
    node->reputation += penalty;
    node->ownReputation += penalty;
    node->e.lastSeen = now;
    node->e.expires = now + scanTime * 2;

    shmTableUnlock(t);
}

// Is the last reputation of ip within the scan window in the BLOCK state of cfg (in the emergency mode also WARN)?
// Reputations in the POW range are excluded: a client that solved the challenge passes the request based check, e.g. a
// user behind the same NAT as an abusive client.
static int isRejectedEarly(const repudiator_config_t *cfg, const ip_node_t *ip, const time_t now) {
    const int emergency = emergencyActive();
    const shm_table_t *t = &repudiator_state.requests;
    if (shmTableLock(t) != APR_SUCCESS) {
        return 0;
    }

    const req_node_t *node = findRequest(ip, now);
    const int state = node != NULL ? reputationState(cfg, node->reputation) : REP_OK;
    const int rejected = node != NULL && node->e.lastSeen > now - cfg->scanTime
                         && (state == REP_BLOCK || (emergency && state == REP_WARN))
                         && !inPOWRange(cfg, node->reputation);

    shmTableUnlock(t);

    return rejected;
}

static int matchConn(const void *elem, const void *key) {
    return sameIP(&((const conn_count_t *) elem)->addr, key);
}

// Counts a new connection of ip. Returns the number of its open connections including this one, 0 on error.
static size_t acquireConn(const ip_node_t *ip, const time_t now) {
    const shm_table_t *t = &repudiator_state.conns;
    if (shmTableLock(t) != APR_SUCCESS) {
        return 0;
    }

    int created;
    conn_count_t *node = shmTableUpsert(t, hashRequestKey(ip), ip, matchConn, now, &created);

    if (created) {
        node->addr = *ip;
    }
    if (node->count == 0) {
        node->e.expires = now + CONN_ENTRY_LIFETIME;
    }
    node->count++;
    node->e.lastSeen = now;

    const size_t count = node->count;

    shmTableUnlock(t);

    return count;
}

// Releases a connection counted by acquireConn(). A counter that expired in the meantime is left alone.
static void releaseConn(const ip_node_t *ip) {
    const shm_table_t *t = &repudiator_state.conns;
    if (shmTableLock(t) != APR_SUCCESS) {
        return;
    }

    conn_count_t *node = shmTableFind(t, hashRequestKey(ip), ip, matchConn, stateNow());
    if (node != NULL && node->count > 0) {
        node->count--;
    }

    shmTableUnlock(t);
}

static apr_status_t createStateMutex(shm_table_t *t, const char *instance, apr_pool_t *pconf, server_rec *s) {
    const apr_status_t rv = ap_global_mutex_create(&t->mutex, NULL, REP_SHM_MUTEX, instance, s, pconf, 0);
    if (rv != APR_SUCCESS) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, rv, s, "Couldn't create %s mutex for %s", REP_SHM_MUTEX, instance);
    }
    return rv;
}

// Creates the shared memory segment with the runtime tables and their mutexes. Called in the parent for every
// configuration generation: children of an older generation keep their mapping and mutexes until they exit, so the
// state starts empty after a restart (as the per child state did before).
static apr_status_t createState(apr_pool_t *pconf, server_rec *s) {
    const size_t reqCapacity = shmTableCapacity(repudiator_max_entries);
    const size_t nwCapacity = shmTableCapacity(repudiator_max_entries / NETWORK_ENTRIES_DIVISOR);
    const size_t asnCapacity = shmTableCapacity(repudiator_max_entries / ASN_ENTRIES_DIVISOR);
    const size_t connCapacity = shmTableCapacity(repudiator_max_entries / CONN_ENTRIES_DIVISOR);

    const apr_size_t reqBytes = shmTableBytes(reqCapacity, sizeof(req_node_t));
    const apr_size_t nwBytes = shmTableBytes(nwCapacity, sizeof(nw_count_t));
    const apr_size_t asnBytes = shmTableBytes(asnCapacity, sizeof(asn_count_t));
    const apr_size_t connBytes = shmTableBytes(connCapacity, sizeof(conn_count_t));

    if (reqBytes == 0 || nwBytes == 0 || asnBytes == 0 || connBytes == 0) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, 0, s, "RepudiatorMaxEntries %lu is too large",
                     (unsigned long) repudiator_max_entries);
        return APR_ENOMEM;
    }

    const apr_size_t backendBytes = APR_ALIGN(sizeof(backend_state_t), SHM_TABLE_ALIGN);
    const apr_size_t peerBytes = daemonStateBytes();
    if (daemonEnabled() && peerBytes == 0) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, 0, s, "RepudiatorMaxEntries %lu is too large",
                     (unsigned long) repudiator_max_entries);
        return APR_ENOMEM;
    }
    const apr_size_t tokenBytes = tokenStateBytes();
    if (tokensEnabled() && tokenBytes == 0) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, 0, s, "Couldn't size the token table");
        return APR_ENOMEM;
    }
    const apr_size_t size = reqBytes + nwBytes + asnBytes + connBytes + backendBytes + peerBytes + tokenBytes;

    memset(&repudiator_state, 0, sizeof(repudiator_state));

    // Anonymous shared memory is inherited by the children; fall back to a name based segment where unsupported.
    apr_status_t rv = apr_shm_create(&repudiator_state.shm, size, NULL, pconf);
    if (rv == APR_ENOTIMPL) {
        const char *fname = ap_runtime_dir_relative(pconf, "repudiator.shm");
        apr_shm_remove(fname, pconf);
        rv = apr_shm_create(&repudiator_state.shm, size, fname, pconf);
    }
    if (rv != APR_SUCCESS) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, rv, s, "Couldn't create shared memory (%lu bytes)", (unsigned long) size);
        return rv;
    }

    char *base = apr_shm_baseaddr_get(repudiator_state.shm);
    shmTableInit(&repudiator_state.requests, base, reqCapacity, sizeof(req_node_t));
    shmTableInit(&repudiator_state.networks, base + reqBytes, nwCapacity, sizeof(nw_count_t));
    shmTableInit(&repudiator_state.asns, base + reqBytes + nwBytes, asnCapacity, sizeof(asn_count_t));
    shmTableInit(&repudiator_state.conns, base + reqBytes + nwBytes + asnBytes, connCapacity, sizeof(conn_count_t));
    repudiator_state.backend = (backend_state_t *) (base + reqBytes + nwBytes + asnBytes + connBytes);
    memset(repudiator_state.backend, 0, sizeof(backend_state_t));
    if (peerBytes > 0) {
        daemonStateInit(base + reqBytes + nwBytes + asnBytes + connBytes + backendBytes);
    }
    if (tokenBytes > 0) {
        tokenStateInit(base + reqBytes + nwBytes + asnBytes + connBytes + backendBytes + peerBytes);
    }

    if ((rv = createStateMutex(&repudiator_state.requests, "requests", pconf, s)) != APR_SUCCESS
        || (rv = createStateMutex(&repudiator_state.networks, "networks", pconf, s)) != APR_SUCCESS
        || (rv = createStateMutex(&repudiator_state.asns, "asns", pconf, s)) != APR_SUCCESS
        || (rv = createStateMutex(&repudiator_state.conns, "conns", pconf, s)) != APR_SUCCESS
        || (peersEnabled()
            && (rv = createStateMutex(&repudiator_state.peers, "peers", pconf, s)) != APR_SUCCESS)
        || (tokenBytes > 0
            && (rv = createStateMutex(&repudiator_state.tokens, "tokens", pconf, s)) != APR_SUCCESS)) {
        return rv;
    }

    ap_log_error(APLOG_MARK, APLOG_INFO, 0, s,
                 "Shared memory: %lu bytes (requests: %lu, networks: %lu, ASNs: %lu, connections: %lu slots)",
                 (unsigned long) size, (unsigned long) reqCapacity, (unsigned long) nwCapacity,
                 (unsigned long) asnCapacity, (unsigned long) connCapacity);

    return APR_SUCCESS;
}

static void childInitStateMutex(const shm_table_t *t, const char *instance, apr_pool_t *p, server_rec *s) {
    if (t->mutex == NULL) {
        return;
    }

    apr_global_mutex_t *mutex = t->mutex;
    const apr_status_t rv = apr_global_mutex_child_init(&mutex, apr_global_mutex_lockfile(mutex), p);
    if (rv != APR_SUCCESS) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, rv, s, "Couldn't reinitialize %s mutex for %s in child",
                     REP_SHM_MUTEX, instance);
    }
}

static void childInitState(apr_pool_t *p, server_rec *s) {
    childInitStateMutex(&repudiator_state.requests, "requests", p, s);
    childInitStateMutex(&repudiator_state.networks, "networks", p, s);
    childInitStateMutex(&repudiator_state.asns, "asns", p, s);
    childInitStateMutex(&repudiator_state.conns, "conns", p, s);
    childInitStateMutex(&repudiator_state.peers, "peers", p, s);
    childInitStateMutex(&repudiator_state.tokens, "tokens", p, s);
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

// Is the reputation in the range in which a client is sent to the POW challenge? The range lies between the two POW
// boundaries; its open end is the one closer to the OK state, so it follows the direction of the thresholds (falling
// reputation if the block threshold is lower than the warning threshold, rising reputation otherwise).
// In the emergency mode RepudiatorEmergencyPOWAbove replaces RepudiatorPOWAboveReputation, if it is set.
static int inPOWRange(const repudiator_config_t *cfg, const double reputation) {
    const double above = (cfg->set & REP_SET_EMERGENCY_POW_ABOVE) && emergencyActive()
                             ? cfg->emergencyPOWAbove
                             : cfg->powAboveReputation;
    const double lower = above < cfg->powBelowReputation ? above : cfg->powBelowReputation;
    const double upper = above < cfg->powBelowReputation ? cfg->powBelowReputation : above;

    if (cfg->blockReputation < cfg->warnReputation) {
        return reputation < upper && reputation >= lower;
    }
    return reputation > lower && reputation <= upper;
}

double calcReputation(const repudiator_config_t *cfg, const req_node_t *reqNode, const int type) {
    switch (type) {
        case 1:
            return cfg->perIPReputation * (double) reqNode->count;
        case 2:
            return cfg->perNetworkReputation * (double) getNetworkCount(&reqNode->addr);
        case 3:
            return reqNode->asn != 0 ? cfg->perASNReputation * (double) getASNCount(reqNode->asn) : 0.0;
        case 4:
            return cfg->perBackendSecondReputation * reqNode->backendSeconds;
        default:
            return (reqNode->ipReputation + reqNode->uaReputation + reqNode->uriReputation + reqNode->asnReputation +
                    reqNode->countryReputation) / (double) reqNode->count;
    }
}

#include "token.c"
#include "stats_export.c"

// The reputation of a client including what the peers reported: in verdict mode the worse of the own reputation and
// the weighted worst one of the peers, in counters mode computed from the own and the peers' counters together.
// req->ownReputation must be set.
static double reputationWithPeers(const repudiator_config_t *cfg, const ip_node_t *ip, const req_node_t *req,
                                  const double damp, const double statusDamp, const int powPassed) {
    if (peerCountersMode()) {
        int peers;
        const double rep = peerCountersReputation(cfg, ip, req, damp, statusDamp, powPassed, &peers);
        return peers ? rep : req->ownReputation;
    }
    return peerReputation(cfg, ip, req->ownReputation, powPassed);
}

static int accessChecker(request_rec *r) {
    repudiator_config_t *cfg = (repudiator_config_t *) ap_get_module_config(
        r->server->module_config, &repudiator_module);

    int ret = OK;

    if (r->prev == NULL && r->main == NULL && cfg->enabled <= 0) {
        stripToken(r);
    }

    if (cfg->enabled > 0 && r->prev == NULL && r->main == NULL) {
        incNumRequests();
        countEmergencyRequest();

        apr_time_t t = r->request_time / 1000 / 1000;

        ip_node_t addr;
        if (convertAddress(getClientIp(r), &addr) != 0) {
            stripToken(r);
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "Couldn't parse ip address");
            return OK;
        }

        // A valid token dampens the content and frequency based reputation; abuse penalties are never dampened
        token_t *tok = NULL;
        if (tokensEnabled()) {
            checkToken(r, cfg, &addr, &tok);
        }

        // The agreed limits of the token; exceeding them is no abuse, so the reputation stays untouched
        if (tok != NULL) {
            const char *which = NULL;
            const long retryAfter = checkTokenLimits(r, tok, &which);
            if (retryAfter > 0) {
                ap_log_rerror(APLOG_MARK, APLOG_INFO, 0, r, "%s - token %s %s limit exceeded, 429", getClientIp(r),
                              tok->id, which);
                apr_table_setn(r->err_headers_out, "Retry-After", apr_psprintf(r->pool, "%ld", retryAfter));
                statsDecide(r, STATS_STATE_LIMIT, STATS_FLAG_TOKEN, NULL, 0, 0, NULL);
                return HTTP_TOO_MANY_REQUESTS;
            }
        }
        const double damp = tok != NULL ? tok->damp : 1.0;
        const double statusDamp = tok != NULL ? cfg->tokenStatusDamp : 1.0;
        unsigned int statsFlags = tok != NULL ? STATS_FLAG_TOKEN : 0;

        const uint32_t asn = lookupIPInfo(cfg->mmdbASN, &addr);
        const char *countryCode = lookupCountryInfo(r->pool, cfg->mmdbCountry, &addr);
        const char *userAgent = apr_table_get(r->headers_in, "user-agent");

        incASNCount(asn, t, cfg->scanTime);
        incNetworkCount(&addr, t, cfg->scanTime);

        // Local snapshot of the shared entry; the state store never hands out pointers into its tables.
        req_node_t reqSnapshot;
        req_node_t *req = &reqSnapshot;
        if (addRequest(cfg, &addr, asn, countryCode, userAgent, r->unparsed_uri, t, req) != 0) {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "Couldn't update request state");
            return OK;
        }

        double basicRep = calcReputation(cfg, req, 0);
        double perIPRep = calcReputation(cfg, req, 1);
        double perNetRep = calcReputation(cfg, req, 2);
        double perASNRep = calcReputation(cfg, req, 3);
        double perBackendRep = calcReputation(cfg, req, 4);

        req->ownReputation = damp * (basicRep + perIPRep + perNetRep + perASNRep + perBackendRep) +
                             statusDamp * req->statusReputation + req->abuseReputation;
        req->reputation = reputationWithPeers(cfg, &addr, req, damp, statusDamp, 0);
        storeRequestReputation(&addr, req->reputation, req->ownReputation, 0);

        int repState = reputationState(cfg, req->reputation);

        // A partner's service can't solve the POW challenge: it gets 429 until its reputation recovered
        if (tok != NULL && inPOWRange(cfg, req->reputation)) {
            ap_log_rerror(APLOG_MARK, APLOG_INFO, 0, r, "%s - token %s in the POW range (%4.2f), 429",
                          getClientIp(r), tok->id, req->reputation);
            apr_table_setn(r->err_headers_out, "Retry-After", apr_psprintf(r->pool, "%ld", cfg->scanTime));
            statsDecide(r, STATS_STATE_LIMIT, STATS_FLAG_TOKEN, req, 1, asn, countryCode);
            return HTTP_TOO_MANY_REQUESTS;
        }

        const int powRange = inPOWRange(cfg, req->reputation);
        const int powPassed = powRange && powCookieHandler(r) == OK;
        const int powUnable = powRange && !powPassed && !powCapable(r);

        // Neither can a WebDAV client: 429 as well, but from the block threshold on it is blocked as without the POW
        if (powUnable && repState != REP_BLOCK) {
            ap_log_rerror(APLOG_MARK, APLOG_INFO, 0, r, "%s - %s can't solve the POW challenge (%4.2f), 429",
                          getClientIp(r), r->method, req->reputation);
            apr_table_setn(r->err_headers_out, "Retry-After", apr_psprintf(r->pool, "%ld", cfg->scanTime));
            apr_table_setn(r->notes, NOTE_REJECTED, "1");
            statsDecide(r, STATS_STATE_LIMIT, 0, req, 1, asn, countryCode);
            return HTTP_TOO_MANY_REQUESTS;
        }

        if (powRange && !powUnable) {
            if (!powPassed) {
                ap_cookie_remove(r, POW_PASSED_COOKIE, NULL, r->headers_out, r->err_headers_out, NULL);

                // apr_table_set() copies the value; the header must not reference a stack buffer
                apr_table_set(r->headers_out, "Location",
                              apr_psprintf(r->pool, "%s?%s=%s", cfg->powURI, POW_REDIRECT_URI,
                                           apr_pescape_urlencoded(r->pool, r->unparsed_uri)));
                statsDecide(r, STATS_STATE_POW, 0, req, 1, asn, countryCode);
                return r->method_number == M_POST ? HTTP_SEE_OTHER : HTTP_MOVED_TEMPORARILY;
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
            perBackendRep = calcReputation(cfg, req, 4);

            req->ownReputation = damp * (basicRep + perIPRep + perNetRep + perASNRep + perBackendRep) +
                                 statusDamp * req->statusReputation + req->abuseReputation;
            req->reputation = reputationWithPeers(cfg, &addr, req, damp, statusDamp, 1);
            storeRequestReputation(&addr, req->reputation, req->ownReputation, 1);

            repState = reputationState(cfg, req->reputation);
            statsFlags |= STATS_FLAG_POW_PASSED;
        }

        const int statsState = repState == REP_WARN
                                   ? STATS_STATE_WARN
                                   : repState == REP_BLOCK
                                         ? STATS_STATE_BLOCK
                                         : STATS_STATE_OK;
        statsDecide(r, statsState, statsFlags, req, 1, asn, countryCode);

        // Queue the client for the peers if its own reputation is worth sharing, or to clear it at the peers. In counters
        // mode every client: the daemon also sends the counts of its network and ASN, which many clients below
        // RepudiatorPeerMinCount may add up to.
        if (peerCountersMode() || req->peerShared || shareworthy(cfg, req)) {
            markDirty(&addr);
        }

#ifdef REP_DEBUG
        const size_t nwCount = getNetworkCount(&addr);
        const size_t asnCount = getASNCount(req->asn);
#endif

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
                         "%s/%s (%s%s) %s %s \"%s\" - %s (b:%4.2f (%4.2f %4.2f %4.2f %4.2f %4.2f)|ip:%4.2f (%lu)|net:%4.2f (%lu)|asn:%4.2f (%lu)|backend:%4.2f (%4.2fs)|err:%u/%u|abuse:%4.2f %4.2f)",
                         ip, mask, asnStr, countryStr, r->hostname, r->unparsed_uri, userAgent ? userAgent : "-",
                         repState == REP_OK ? "OK" : repState == REP_WARN ? "WARN" : "BLOCK", basicRep,
                         req->ipReputation / req->count, req->uaReputation / req->count,
                         req->uriReputation / req->count, req->countryReputation / req->count, req->statusReputation,
                         perIPRep, req->count, perNetRep,
                         nwCount,
                         perASNRep, asnCount, perBackendRep, req->backendSeconds, req->err4xx, req->err5xx,
                         req->abuseReputation, req->reputation);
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
                    "{\"state\": \"%s\", \"warn\": %4.2f, \"block\": %4.2f, \"ip\": %4.2f, \"asn\": %4.2f, \"ua\": %4.2f, \"uri\": %4.2f, \"country\": %4.2f, \"status\": %4.2f, \"abuse\": %4.2f, \"perIp\": %4.2f, \"perNet\": %4.2f, \"perASN\": %4.2f, \"perBackend\": %4.2f, \"peer\": %4.2f}",
                    repState == REP_WARN ? "warn" : "block",
                    cfg->warnReputation,
                    cfg->blockReputation,
                    // The parts as they entered the reputation, i.e. dampened by a token
                    damp * req->ipReputation / req->count,
                    damp * req->asnReputation / req->count,
                    damp * req->uaReputation / req->count,
                    damp * req->uriReputation / req->count,
                    damp * req->countryReputation / req->count,
                    statusDamp * req->statusReputation,
                    req->abuseReputation,
                    damp * perIPRep,
                    damp * perNetRep,
                    damp * perASNRep,
                    damp * perBackendRep,
                    // The reputation with the peers' reports or counters, if it differs from the own one
                    req->reputation != req->ownReputation ? req->reputation : 0.0
                );

                // Before the body: a page larger than the output buffer sends the headers while it is written
                r->status = repState == REP_WARN ? cfg->warnHttpReply : cfg->blockHttpReply;
                ap_set_content_type(r, "text/html");
                writeTemplate(r, cfg->stateTemplate, json);

                apr_table_setn(r->notes, NOTE_REJECTED, "1");

                updateStats();

                return DONE;
            }

            updateStats();

            apr_table_setn(r->notes, NOTE_REJECTED, "1");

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

// Is the request itself (not its internal redirects) handled by mod_proxy as a reverse proxy?
static int isProxiedRequest(const request_rec *r) {
    return r->proxyreq == PROXYREQ_REVERSE
           || (r->filename != NULL && strncmp(r->filename, "proxy:", 6) == 0)
           || (r->handler != NULL && strncmp(r->handler, "proxy:", 6) == 0);
}

// Was the request (or one of its internal redirects) handled by mod_proxy as a reverse proxy, including handlers
// like SetHandler "proxy:fcgi://..."?
static int isProxied(const request_rec *r) {
    for (const request_rec *x = r; x != NULL; x = x->next) {
        if (isProxiedRequest(x)) {
            return 1;
        }
    }
    return 0;
}

// Starts the backend timing of a proxied request. Runs last in the fixups, right before the handler, when the proxy
// decision (filename or handler "proxy:...") is made.
static int backendTimingFixup(request_rec *r) {
    const repudiator_config_t *cfg = ap_get_module_config(r->server->module_config, &repudiator_module);
    if (cfg->enabled > 0 && cfg->perBackendSecondReputation != 0.0 && isProxiedRequest(r)) {
        backend_timing_t *timing = apr_pcalloc(r->pool, sizeof(*timing));
        timing->start = apr_time_now();
        ap_set_module_config(r->request_config, &repudiator_module, timing);
    }
    return DECLINED;
}

// Notes when the first response data of a timed request passes the output filters, i.e. the backend answered.
static void backendTimingFirstByte(const request_rec *r) {
    backend_timing_t *timing = ap_get_module_config(r->request_config, &repudiator_module);
    if (timing != NULL && timing->firstByte == 0) {
        timing->firstByte = apr_time_now();
    }
}

// Seconds the backend took to answer the timed request in the chain of r (0 if none was timed). Without response data
// (e.g. the backend failed and an error document was served instead) the time up to now counts.
static double backendSeconds(const request_rec *r) {
    for (const request_rec *x = r; x != NULL; x = x->next) {
        const backend_timing_t *timing = ap_get_module_config(x->request_config, &repudiator_module);
        if (timing != NULL) {
            const apr_time_t end = timing->firstByte != 0 ? timing->firstByte : apr_time_now();
            return end > timing->start ? (double) (end - timing->start) / (double) APR_USEC_PER_SEC : 0.0;
        }
    }
    return 0.0;
}

// Counts the response of a proxied request in the bucket of now. Lock-free: the bucket is reset by the thread that
// moves it to a new time slot; increments racing with that reset may get lost, which the ratio tolerates.
static void recordBackendResponse(const int failed, const time_t now) {
    backend_state_t *b = repudiator_state.backend;
    if (b == NULL) {
        return;
    }

    const int64_t epoch = (int64_t) now / OUTAGE_BUCKET_SECONDS;
    outage_bucket_t *bucket = &b->buckets[epoch % OUTAGE_BUCKETS];

    int64_t seen = __atomic_load_n(&bucket->epoch, __ATOMIC_ACQUIRE);
    if (seen > epoch) {
        return; // the clock went back; the bucket belongs to a later slot
    }
    if (seen < epoch
        && __atomic_compare_exchange_n(&bucket->epoch, &seen, epoch, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&bucket->total, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&bucket->failed, 0, __ATOMIC_RELAXED);
    }

    __atomic_fetch_add(&bucket->total, 1, __ATOMIC_RELAXED);
    if (failed) {
        __atomic_fetch_add(&bucket->failed, 1, __ATOMIC_RELAXED);
    }
}

// Is a backend outage going on, i.e. do more than RepudiatorBackendOutageRatio of the proxied requests of all clients
// fail with 502/503/504 within the last OUTAGE_BUCKETS buckets? Changes of the state are logged.
static int backendOutage(const time_t now) {
    backend_state_t *b = repudiator_state.backend;
    if (b == NULL || repudiator_outage_ratio <= 0.0) {
        return 0;
    }

    const int64_t epoch = (int64_t) now / OUTAGE_BUCKET_SECONDS;
    unsigned long total = 0;
    unsigned long failed = 0;
    for (int i = 0; i < OUTAGE_BUCKETS; ++i) {
        const outage_bucket_t *bucket = &b->buckets[i];
        const int64_t age = epoch - __atomic_load_n(&bucket->epoch, __ATOMIC_ACQUIRE);
        if (age >= 0 && age < OUTAGE_BUCKETS) {
            total += __atomic_load_n(&bucket->total, __ATOMIC_RELAXED);
            failed += __atomic_load_n(&bucket->failed, __ATOMIC_RELAXED);
        }
    }

    const int outage = total >= (unsigned long) repudiator_outage_min_responses
                       && (double) failed > repudiator_outage_ratio * (double) total;

    if (__atomic_exchange_n(&b->outage, outage, __ATOMIC_RELAXED) != outage) {
        ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, ap_server_conf,
                     outage
                         ? "backend outage detected (%lu/%lu proxied responses failed), 5xx penalties suspended"
                         : "backend outage over (%lu/%lu proxied responses failed), 5xx penalties resumed",
                     failed, total);
    }

    return outage;
}

// Evaluates the status of a finished request: status code based reputation and error ratio. r is the initial request
// of the transaction; the final status is the one of the last internal redirect (as logged by %>s).
static void handleStatusCode(const repudiator_config_t *cfg, const request_rec *r) {
    if (cfg->enabled <= 0) {
        return;
    }

    const request_rec *last = r;
    while (last->next != NULL) {
        last = last->next;
    }

    const int status = last->status;
    const int backendFailed = status == HTTP_BAD_GATEWAY || status == HTTP_SERVICE_UNAVAILABLE
                              || status == HTTP_GATEWAY_TIME_OUT;

    // During a backend outage the clients are not to blame for 5xx responses, so neither the status code based
    // reputation nor the error ratio count them.
    int outage = 0;
    if (repudiator_outage_ratio > 0.0) {
        const time_t now = stateNow();
        const int proxied = isProxied(r);
        if (proxied) {
            recordBackendResponse(backendFailed, now);
        }
        if (proxied || status >= 500) {
            outage = backendOutage(now);
        }
    }
    const int suspended = outage && status >= 500;

    const char *tokenId = apr_table_get(r->notes, NOTE_TOKEN);
    if (tokenId != NULL) {
        recordTokenResponse(r, tokenId, status, outage, cfg->scanTime);
    }

    const double reputation = suspended ? 0.0 : calcStatusReputation(&cfg->statusReputation, status);
    // The module's own warn/block replies are no errors of the client; counting them would escalate a warning
    const int countError = !suspended && status >= 400 && status < 600
                           && apr_table_get(r->notes, NOTE_REJECTED) == NULL;
    // Waiting for a failed backend during an outage is no load caused by the client either
    const double seconds = outage && backendFailed ? 0.0 : backendSeconds(r);

    if (reputation == 0.0 && !countError && seconds <= 0.0) {
        return;
    }

    ip_node_t addr;
    if (convertAddress(getClientIp(r), &addr) != 0) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "Couldn't parse ip address");
        return;
    }

    req_node_t req;
    const int penalized = addRequestResult(cfg, &addr, reputation, status, countError, seconds, &req);
    if (penalized) {
        markDirty(&addr);
    }
    if (penalized && req.errPenalties == 1) {
        // Logged once per scan window; the following penalties show up in the reputation
        ap_log_rerror(APLOG_MARK, APLOG_NOTICE, 0, r, "%s - error ratio %lu/%lu exceeded (%4.2f)", getClientIp(r),
                      (unsigned long) req.err4xx + req.err5xx, (unsigned long) req.count, cfg->errorReputation);
    }
}

static apr_status_t headersOutputFilter(ap_filter_t *f, apr_bucket_brigade *in) {
    const repudiator_config_t *cfg = (repudiator_config_t *) ap_get_module_config(
        f->r->server->module_config, &repudiator_module);

    backendTimingFirstByte(f->r);
    doHeaders(cfg, f->r, f->r->headers_out);

    ap_remove_output_filter(f);

    return ap_pass_brigade(f->next, in);
}

static apr_status_t headersErrorFilter(ap_filter_t *f, apr_bucket_brigade *in) {
    const repudiator_config_t *cfg = (repudiator_config_t *) ap_get_module_config(
        f->r->server->module_config, &repudiator_module);

    backendTimingFirstByte(f->r);
    doHeaders(cfg, f->r, f->r->err_headers_out);

    ap_remove_output_filter(f);

    return ap_pass_brigade(f->next, in);
}

#include "repudiatord.c"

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

// Can the client of this request follow the redirect to the challenge and solve it? Only a browser can, and it navigates
// with GET (HEAD) and POST only. All other methods come from WebDAV clients (PROPFIND, LOCK, PUT, ...) or scripts. The
// GET requests of WebDAV clients are recognized by their headers and User-Agent. These can be forged, but nothing is
// gained by it: the client gets 429 or is blocked instead of being redirected.
static int powCapable(const request_rec *r) {
    static const char *const agents[] = {
        "webdav", "davfs", "davx5", "gvfs/", "cyberduck", "mirall", "rclone", NULL
    };

    if (r->method_number != M_GET && r->method_number != M_POST) {
        return 0;
    }

    // Translate is sent by the WebDAV clients of Microsoft
    if (apr_table_get(r->headers_in, "Translate") != NULL || apr_table_get(r->headers_in, "Depth") != NULL) {
        return 0;
    }

    const char *userAgent = apr_table_get(r->headers_in, "User-Agent");
    for (int i = 0; userAgent != NULL && agents[i] != NULL; i++) {
        if (ap_strcasestr(userAgent, agents[i]) != NULL) {
            return 0;
        }
    }

    return 1;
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
            statsDecide(r, STATS_STATE_POW, 0, NULL, 0, 0, NULL);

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
                    statsDecide(r, STATS_STATE_POW, STATS_FLAG_POW_FAILED, NULL, 0, 0, NULL);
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
                        statsDecide(r, STATS_STATE_POW, solved ? STATS_FLAG_POW_SOLVED : 0, NULL, 0, 0, NULL);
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
    const char *peers = peerStatsJson(r->pool);
    const char *export = statsExportJson(r->pool);
    const char *emergency = emergencyJson(r->pool);

    ap_rprintf(r,
               "{\"version\": \"%s\", \"requests\": %lu, \"blocked\": %lu, \"warned\": %lu, \"powRequests\": %lu, \"powCIFailed\": %lu, \"powCompleted\": %lu, \"updated\": %lu%s%s%s%s%s%s}\n",
               version != NULL ? version : "", counters->requests, counters->blocked, counters->warned,
               counters->powRequests, counters->powCIFailed, counters->powCompleted, (unsigned long) counters->updated,
               peers != NULL ? ", \"peers\": " : "", peers != NULL ? peers : "",
               export != NULL ? ", \"export\": " : "", export != NULL ? export : "",
               emergency != NULL ? ", \"emergency\": " : "", emergency != NULL ? emergency : ""
    );

    free(version);

    return DONE;
}

// --------------------------------------------------------------------------------------------------------------------
// Module
// --------------------------------------------------------------------------------------------------------------------

static int preConfigHook(apr_pool_t *mp, apr_pool_t *mp_log, apr_pool_t *mp_temp) {
    repudiator_max_entries = DEFAULT_MAX_ENTRIES;
    repudiator_outage_ratio = 0.0;
    repudiator_outage_min_responses = DEFAULT_OUTAGE_MIN_RESPONSES;
    resetPeerConfig();
    resetStatsConfig();
    resetTokenConfig();

    // Must be registered in pre_config, so the "Mutex" directive accepts the type
    const apr_status_t rv = ap_mutex_register(mp, REP_SHM_MUTEX, NULL, APR_LOCK_DEFAULT, 0);
    if (rv != APR_SUCCESS) {
        return rv;
    }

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

    const char *rc = "repudiator_counters";

    apr_pool_t *pproc = s->process->pool;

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
        // Without this mutex the counters would be modified concurrently, so a failure aborts the startup instead of
        // silently running unprotected.
        if (createThreadMutex(&repudiator_counters->mutex, "counters", pproc, s) != APR_SUCCESS) {
            return HTTP_INTERNAL_SERVER_ERROR;
        }
    } else
#endif
    {
        repudiator_counters->mutex.type = apr_anylock_none;
    }

    // Runtime tables in shared memory, protected by global mutexes (shared by all children and threads). Without
    // them the module can't work, so a failure aborts the startup.
    if (createState(pconf, s) != APR_SUCCESS) {
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    if (initTokens(s) != OK) {
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    // Peer exchange and statistics export: binds the peer socket and starts repudiatord, if either is configured
    return initDaemon(pconf, s);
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
        free(cfg->connExempt.data);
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
        .powBelowReputation = DEFAULT_POW_BELOW_REPUTATION,
        .earlyReject = 0,
        .maxConnsPerIP = 0,
        .connLimitReputation = 0.0,
        .slowReputation = 0.0,
        .errorRatio = 0.0,
        .errorMinRequests = DEFAULT_ERROR_MIN_REQUESTS,
        .errorReputation = 0.0,
        .perBackendSecondReputation = 0.0,
        .tokenInvalidReputation = 0.0,
        .tokenStatusDamp = 1.0,
        .connExempt = (ip_vector_t){.data = NULL, .size = 0}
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
    mergeIPVector(p, &cfg->connExempt, &base->connExempt, &overrides->connExempt);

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
    MERGE_IF_SET(REP_SET_EMERGENCY_POW_ABOVE, emergencyPOWAbove);
    MERGE_IF_SET(REP_SET_EARLY_REJECT, earlyReject);
    MERGE_IF_SET(REP_SET_MAX_CONNS_PER_IP, maxConnsPerIP);
    MERGE_IF_SET(REP_SET_CONN_LIMIT_REPUTATION, connLimitReputation);
    MERGE_IF_SET(REP_SET_SLOW_REPUTATION, slowReputation);
    MERGE_IF_SET(REP_SET_ERROR_RATIO, errorRatio);
    MERGE_IF_SET(REP_SET_ERROR_RATIO, errorMinRequests);
    MERGE_IF_SET(REP_SET_ERROR_REPUTATION, errorReputation);
    MERGE_IF_SET(REP_SET_PER_BACKEND_SECOND_REPUTATION, perBackendSecondReputation);
    MERGE_IF_SET(REP_SET_TOKEN_INVALID_REPUTATION, tokenInvalidReputation);
    MERGE_IF_SET(REP_SET_TOKEN_STATUS_DAMP, tokenStatusDamp);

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

static const char *setMaxEntries(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    // The tables are shared by all virtual hosts
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }

    char *endptr;
    long n;

    errno = 0;
    n = strtol(value, &endptr, 0);
    if (errno || *endptr != '\0' || n < MIN_MAX_ENTRIES || n > MAX_MAX_ENTRIES) {
        return apr_psprintf(cmd->pool, "Invalid RepudiatorMaxEntries value '%s', expected %d to %d.",
                            value, MIN_MAX_ENTRIES, MAX_MAX_ENTRIES);
    }

    repudiator_max_entries = (size_t) n;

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

static const char *setEmergencyPOWAbove(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    char *endptr;
    errno = 0;
    const double n = strtod(value, &endptr);
    if (errno || *endptr != '\0') {
        return apr_psprintf(cmd->pool, "RepudiatorEmergencyPOWAbove: invalid value '%s'", value);
    }
    cfg->emergencyPOWAbove = n;
    cfg->set |= REP_SET_EMERGENCY_POW_ABOVE;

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

// Logs once that the connection level checks are not available with this httpd version
static void connChecksSupported(const char *directive) {
#if !REP_CONN_CHECKS
    static int warned = 0;
    if (!warned) {
        warned = 1;
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "%s: module was built against httpd headers older than 2.4.49, "
                     "connection level checks are disabled", directive);
    }
#else
    (void) directive;
#endif
}

static const char *setEarlyReject(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_EARLY_REJECT;
    connChecksSupported("RepudiatorEarlyReject");

    if (strcmp("true", value) == 0) {
        cfg->earlyReject = 1;
    } else if (strcmp("false", value) == 0) {
        cfg->earlyReject = 0;
    } else {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorEarlyReject value '%s', early reject disabled.", value);
        cfg->earlyReject = 0;
    }

    return NULL;
}

static const char *setMaxConnsPerIP(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_MAX_CONNS_PER_IP;
    connChecksSupported("RepudiatorMaxConnsPerIP");
    char *endptr;
    long n;

    errno = 0;
    n = strtol(value, &endptr, 0);
    if (errno || *endptr != '\0' || n < 0) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorMaxConnsPerIP value '%s', connection limit disabled.", value);
        cfg->maxConnsPerIP = 0;
    } else {
        cfg->maxConnsPerIP = n;
    }

    return NULL;
}

static const char *setPenalty(cmd_parms *cmd, const char *value, double *field, const unsigned int flag) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= flag;
    char *endptr;
    double n;

    errno = 0;
    n = strtod(value, &endptr);
    if (errno || *endptr != '\0') {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid %s value '%s', penalty disabled.", cmd->cmd->name, value);
        *field = 0.0;
    } else {
        *field = n;
    }

    return NULL;
}

static const char *setConnLimitReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    connChecksSupported(cmd->cmd->name);
    return setPenalty(cmd, value, &cfg->connLimitReputation, REP_SET_CONN_LIMIT_REPUTATION);
}

static const char *setSlowReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    connChecksSupported(cmd->cmd->name);
    return setPenalty(cmd, value, &cfg->slowReputation, REP_SET_SLOW_REPUTATION);
}

static const char *setErrorRatio(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *ratio,
                                 const char *minRequests) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    cfg->set |= REP_SET_ERROR_RATIO;
    char *endptr;

    errno = 0;
    const double r = strtod(ratio, &endptr);
    if (errno || *endptr != '\0' || !(r > 0.0 && r <= 1.0)) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorErrorRatio value '%s', error ratio disabled.", ratio);
        cfg->errorRatio = 0.0;
    } else {
        cfg->errorRatio = r;
    }

    cfg->errorMinRequests = DEFAULT_ERROR_MIN_REQUESTS;
    if (minRequests != NULL) {
        errno = 0;
        const long n = strtol(minRequests, &endptr, 0);
        if (errno || *endptr != '\0' || n < 1) {
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                         "Invalid RepudiatorErrorRatio minimum requests '%s', using default %d.", minRequests,
                         DEFAULT_ERROR_MIN_REQUESTS);
        } else {
            cfg->errorMinRequests = n;
        }
    }

    return NULL;
}

static const char *setBackendOutageRatio(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *ratio,
                                        const char *minResponses) {
    // The backend counters are shared by all virtual hosts
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }

    char *endptr;

    errno = 0;
    const double r = strtod(ratio, &endptr);
    if (errno || *endptr != '\0' || !(r > 0.0 && r <= 1.0)) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                     "Invalid RepudiatorBackendOutageRatio value '%s', outage detection disabled.", ratio);
        repudiator_outage_ratio = 0.0;
    } else {
        repudiator_outage_ratio = r;
    }

    repudiator_outage_min_responses = DEFAULT_OUTAGE_MIN_RESPONSES;
    if (minResponses != NULL) {
        errno = 0;
        const long n = strtol(minResponses, &endptr, 0);
        if (errno || *endptr != '\0' || n < 1) {
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf,
                         "Invalid RepudiatorBackendOutageRatio minimum responses '%s', using default %d.",
                         minResponses, DEFAULT_OUTAGE_MIN_RESPONSES);
        } else {
            repudiator_outage_min_responses = n;
        }
    }

    return NULL;
}

static const char *setPerBackendSecondReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig,
                                                 const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    return setPenalty(cmd, value, &cfg->perBackendSecondReputation, REP_SET_PER_BACKEND_SECOND_REPUTATION);
}

static const char *setErrorReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    return setPenalty(cmd, value, &cfg->errorReputation, REP_SET_ERROR_REPUTATION);
}

static const char *setConnExempt(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    const int rc = parseIPReputation(&cfg->connExempt, value, "0");

    if (rc == -1) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, ap_server_conf, "ConnExempt: OOM");
    } else if (rc != 0) {
        ap_log_error(APLOG_MARK, APLOG_WARNING, 0, ap_server_conf, "Invalid RepudiatorConnExempt value '%s'", value);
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

    AP_INIT_TAKE1("RepudiatorMaxEntries", setMaxEntries, NULL, RSRC_CONF,
                  "Number of client IPs kept in shared memory (global only)"),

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

    AP_INIT_TAKE1("RepudiatorEarlyReject", setEarlyReject, NULL, RSRC_CONF,
                  "Close connections of blocked IPs before reading a request"),

    AP_INIT_TAKE1("RepudiatorEmergencyRate", setEmergencyRate, NULL, RSRC_CONF,
                  "Requests per second of all nodes from which on the emergency mode starts (default 0, off)"),

    AP_INIT_TAKE1("RepudiatorEmergencyPOWAbove", setEmergencyPOWAbove, NULL, RSRC_CONF,
                  "POW challenge above reputation while the emergency mode is active"),

    AP_INIT_TAKE1("RepudiatorMaxConnsPerIP", setMaxConnsPerIP, NULL, RSRC_CONF,
                  "Maximum number of open connections per client IP (0 = unlimited)"),

    AP_INIT_TAKE1("RepudiatorConnLimitReputation", setConnLimitReputation, NULL, RSRC_CONF,
                  "Reputation added for each connection above RepudiatorMaxConnsPerIP"),

    AP_INIT_TAKE1("RepudiatorSlowReputation", setSlowReputation, NULL, RSRC_CONF,
                  "Reputation added for a request whose header or body timed out"),

    AP_INIT_ITERATE("RepudiatorConnExempt", setConnExempt, NULL, RSRC_CONF,
                    "IP addresses/networks excluded from the connection level checks"),

    AP_INIT_TAKE12("RepudiatorErrorRatio", setErrorRatio, NULL, RSRC_CONF,
                   "Error response ratio per IP above which RepudiatorErrorReputation applies, and the minimum number "
                   "of requests"),

    AP_INIT_TAKE1("RepudiatorErrorReputation", setErrorReputation, NULL, RSRC_CONF,
                  "Reputation added for each error response while the error ratio is exceeded"),

    AP_INIT_TAKE1("RepudiatorPerBackendSecondReputation", setPerBackendSecondReputation, NULL, RSRC_CONF,
                  "Reputation per second the backends took to answer the proxied requests of an IP"),

    AP_INIT_TAKE12("RepudiatorBackendOutageRatio", setBackendOutageRatio, NULL, RSRC_CONF,
                   "Share of failed (502/503/504) proxied responses of all clients above which 5xx penalties are "
                   "suspended, and the minimum number of responses"),

    AP_INIT_TAKE2("RepudiatorTokenSecret", setTokenSecret, NULL, RSRC_CONF,
                  "Key id and secret (at least 32 characters) to verify the tokens of external services with"),

    AP_INIT_TAKE1("RepudiatorTokenHeader", setTokenHeader, NULL, RSRC_CONF,
                  "Request header that carries the token (default X-Repudiator-Token)"),

    AP_INIT_TAKE1("RepudiatorTokenRevokeFile", setTokenRevokeFile, NULL, RSRC_CONF,
                  "File with the ids of revoked tokens, one per line; reread when it changes"),

    AP_INIT_TAKE1("RepudiatorTokenRevokeURL", setTokenRevokeUrl, NULL, RSRC_CONF,
                  "http:// URL of the signed revocation list of repudiator-tokend; repudiatord fetches it every minute"),

    AP_INIT_TAKE1("RepudiatorTokenRevokeCache", setTokenRevokeCache, NULL, RSRC_CONF,
                  "File repudiatord keeps the revocation list of RepudiatorTokenRevokeURL in (default "
                  DEFAULT_TOKEN_REVOKE_CACHE ")"),

    AP_INIT_TAKE123("RepudiatorTokenSuspend", setTokenSuspend, NULL, RSRC_CONF,
                    "Minutes a token is suspended when the share of its responses with a status of "
                    "RepudiatorTokenSuspendStatus exceeds the ratio (default 0.5), from a minimum of responses "
                    "(default 100)"),

    AP_INIT_ITERATE("RepudiatorTokenSuspendStatus", setTokenSuspendStatus, NULL, RSRC_CONF,
                    "Status codes that count for the suspension of a token (default 401 403 429)"),

    AP_INIT_TAKE1("RepudiatorTokenInvalidReputation", setTokenInvalidReputation, NULL, RSRC_CONF,
                  "Penalty for a request with an invalid token"),

    AP_INIT_TAKE1("RepudiatorTokenStatusDamp", setTokenStatusDamp, NULL, RSRC_CONF,
                  "Factor (0 to 1) for the status reputation of requests with a valid token (default 1.0)"),

    AP_INIT_TAKE1("RepudiatorPeerListen", setPeerListen, NULL, RSRC_CONF,
                  "Local UDP address (host:port) to receive the reputation of the peers on"),

    AP_INIT_ITERATE("RepudiatorPeer", setPeer, NULL, RSRC_CONF,
                    "UDP address (host:port) of a peer to exchange the reputation with"),

    AP_INIT_TAKE1("RepudiatorPeerSecret", setPeerSecret, NULL, RSRC_CONF,
                  "Shared secret (at least 32 characters) to sign the packets of the peer exchange with"),

    AP_INIT_TAKE1("RepudiatorPeerInterval", setPeerInterval, NULL, RSRC_CONF,
                  "Milliseconds between two sends to the peers (default 500)"),

    AP_INIT_TAKE1("RepudiatorPeerMode", setPeerMode, NULL, RSRC_CONF,
                  "verdict (share the own reputation of conspicuous clients, default) or counters (share the counters "
                  "of all clients, judged as if one node had seen all requests)"),

    AP_INIT_TAKE1("RepudiatorPeerWeight", setPeerWeight, NULL, RSRC_CONF,
                  "Factor for the reputation reported by the peers (default 1.0)"),

    AP_INIT_TAKE1("RepudiatorPeerMinCount", setPeerMinCount, NULL, RSRC_CONF,
                  "Minimum requests of a client before its reputation is shared (default 5)"),

    AP_INIT_TAKE1("RepudiatorPeerMaxPackets", setPeerMaxPackets, NULL, RSRC_CONF,
                  "Maximum packets per send to each peer (default 64)"),

    AP_INIT_TAKE1("RepudiatorStatsServer", setStatsServer, NULL, RSRC_CONF,
                  "host:port of the statistics server the events are sent to (JSON lines over TCP)"),

    AP_INIT_TAKE1("RepudiatorStatsSample", setStatsSample, NULL, RSRC_CONF,
                  "Share of the OK requests that are exported, 0 to 1 (default 1)"),

    AP_INIT_TAKE1("RepudiatorStatsSamplePOW", setStatsSamplePOW, NULL, RSRC_CONF,
                  "Share of the POW requests that are exported, 0 to 1 (default 1)"),

    AP_INIT_TAKE1("RepudiatorStatsBuffer", setStatsBuffer, NULL, RSRC_CONF,
                  "Events the shared memory holds until the daemon sends them (default 16384)"),

    AP_INIT_FLAG("RepudiatorStatsQuery", setStatsQuery, NULL, RSRC_CONF,
                 "Export the query string of the URI (default Off)"),

    AP_INIT_TAKE1("RepudiatorStatsAnonymize", setStatsAnonymize, NULL, RSRC_CONF,
                  "Export the client IP as is (Off), truncated to /24 or /48 (truncate) or as HMAC (hmac)"),

    AP_INIT_TAKE1("RepudiatorStatsSecret", setStatsSecret, NULL, RSRC_CONF,
                  "Key of this node at repudiator-statd, at least 32 characters: events are sent as signed batches"),

    AP_INIT_TAKE1("RepudiatorStatsAnonymizeSecret", setStatsAnonymizeSecret, NULL, RSRC_CONF,
                  "Key of RepudiatorStatsAnonymize hmac, at least 32 characters"),

    {NULL, {NULL}, NULL, 0, RAW_ARGS, NULL}
};

// Seeds rand() for the POW challenges once per child process. Time in microseconds and the process id make sure that
// children started in the same second get different sequences. Also attaches the child to the shared state mutexes.
static void childInitHook(apr_pool_t *p, server_rec *s) {
    const apr_time_t now = apr_time_now();
    srand((unsigned int) (now ^ (now >> 32) ^ ((apr_time_t) getpid() << 16)));

    childInitState(p, s);
    childInitPeers();
    childInitTokens(p);
}

// --------------------------------------------------------------------------------------------------------------------
// Connection level checks
// --------------------------------------------------------------------------------------------------------------------

#if REP_CONN_CHECKS

static apr_status_t connCleanup(void *data) {
    conn_ctx_t *ctx = data;
    if (ctx->counted) {
        ctx->counted = 0;
        releaseConn(&ctx->addr);
    }
    return APR_SUCCESS;
}

// Closes the connection before anything is read from it. OK lets the remaining pre_connection hooks run (the core
// sets up the socket the MPM closes); the MPM skips processing an aborted connection, the shutdown makes any read
// that still happens return EOF.
static int rejectConnection(conn_rec *c, void *csd) {
    c->aborted = 1;
    c->keepalive = AP_CONN_CLOSE;
    if (csd != NULL) {
        apr_socket_shutdown((apr_socket_t *) csd, APR_SHUTDOWN_READWRITE);
    }
    return OK;
}

// Uses c->client_ip, the peer of the TCP connection: requests may come from another IP (mod_remoteip), so a load
// balancer or reverse proxy in front of this server must be listed in RepudiatorConnExempt. The configuration is the
// one of the connection's base server (main server or the first virtual host of the address), as the name based
// virtual host is only known once a request has been read.
static int preConnectionHook(conn_rec *c, void *csd) {
    // HTTP/2 streams (secondary connections) and mod_proxy's backend connections
    if (c->master != NULL || c->outgoing) {
        return OK;
    }

    const repudiator_config_t *cfg = ap_get_module_config(c->base_server->module_config, &repudiator_module);
    if (cfg == NULL || cfg->enabled <= 0
        || (cfg->earlyReject <= 0 && cfg->maxConnsPerIP <= 0 && cfg->slowReputation == 0.0)) {
        return OK;
    }

    ip_node_t addr;
    if (convertAddress(c->client_ip, &addr) != 0 || ipInList(&cfg->connExempt, &addr)) {
        return OK;
    }

    const time_t now = stateNow();

    if (cfg->earlyReject > 0 && isRejectedEarly(cfg, &addr, now)) {
        ap_log_cerror(APLOG_MARK, APLOG_INFO, 0, c, "%s - connection rejected (%s)", c->client_ip,
                      emergencyActive() ? "emergency mode" : "BLOCK");
        countEmergencyRequest();
        statsConnectionEvent(c, STATS_STATE_REJECT, 0.0);
        return rejectConnection(c, csd);
    }

    conn_ctx_t *ctx = apr_pcalloc(c->pool, sizeof(*ctx));
    ctx->cfg = cfg;
    ctx->addr = addr;
    ctx->phase = CONN_PHASE_HEADER;

    if (cfg->maxConnsPerIP > 0) {
        const size_t conns = acquireConn(&addr, now);
        if (conns > 0) {
            ctx->counted = 1;
            apr_pool_cleanup_register(c->pool, ctx, connCleanup, apr_pool_cleanup_null);
        }

        // Only this connection is closed: the other connections of the IP, e.g. other users behind the same NAT,
        // are not affected unless RepudiatorConnLimitReputation is set.
        if (conns > (size_t) cfg->maxConnsPerIP) {
            ap_log_cerror(APLOG_MARK, APLOG_INFO, 0, c, "%s - too many connections (%lu, limit %ld)",
                          c->client_ip, (unsigned long) conns, cfg->maxConnsPerIP);
            if (cfg->connLimitReputation != 0.0) {
                addAbuseReputation(&addr, cfg->connLimitReputation, now, cfg->scanTime);
                markDirty(&addr);
            }
            statsConnectionEvent(c, STATS_STATE_CONNLIMIT, cfg->connLimitReputation);
            return rejectConnection(c, csd);
        }
    }

    if (cfg->slowReputation != 0.0) {
        ap_set_module_config(c->conn_config, &repudiator_module, ctx);
        ap_add_input_filter(CONN_INPUT_FILTER, ctx, NULL, c);
    }

    return OK;
}

// Detects timed out reads of a request header or body and penalizes the client. The timeouts themselves are enforced
// by mod_reqtimeout (RequestReadTimeout) or the core (Timeout); this filter sits above them and sees their
// APR_TIMEUP. A connection that has not sent any data of the request (idle keep-alive, browser preconnect, stalled
// TLS handshake) is not penalized.
static apr_status_t connInputFilter(ap_filter_t *f, apr_bucket_brigade *bb, const ap_input_mode_t mode,
                                    const apr_read_type_e block, const apr_off_t readbytes) {
    conn_ctx_t *ctx = f->ctx;

    // HTTP/2 and other protocols handle their own timeouts, the request phases only exist for HTTP/1.x
    if (strcmp(ap_get_protocol(f->c), AP_PROTOCOL_HTTP1) != 0) {
        ctx->phase = CONN_PHASE_NONE;
        ap_filter_t *next = f->next;
        ap_remove_input_filter(f);
        return ap_get_brigade(next, bb, mode, block, readbytes);
    }

    const apr_status_t rv = ap_get_brigade(f->next, bb, mode, block, readbytes);

    if (ctx->phase == CONN_PHASE_NONE || ctx->penalized) {
        return rv;
    }

    if (rv == APR_SUCCESS) {
        if (ctx->phase == CONN_PHASE_HEADER && !ctx->dataSeen) {
            apr_off_t len = 0;
            apr_brigade_length(bb, 0, &len);
            ctx->dataSeen = len != 0;
        }
    } else if (APR_STATUS_IS_TIMEUP(rv) && (ctx->phase == CONN_PHASE_BODY || ctx->dataSeen)) {
        ctx->penalized = 1;
        addAbuseReputation(&ctx->addr, ctx->cfg->slowReputation, stateNow(), ctx->cfg->scanTime);
        markDirty(&ctx->addr);
        ap_log_cerror(APLOG_MARK, APLOG_NOTICE, 0, f->c, "%s - slow request %s (%4.2f)", f->c->client_ip,
                      ctx->phase == CONN_PHASE_HEADER ? "header" : "body", ctx->cfg->slowReputation);
        statsConnectionEvent(f->c, STATS_STATE_SLOW, ctx->cfg->slowReputation);
    }

    return rv;
}

static void preReadRequestHook(__attribute__((unused)) request_rec *r, conn_rec *c) {
    conn_ctx_t *ctx = ap_get_module_config(c->conn_config, &repudiator_module);
    if (ctx != NULL) {
        ctx->phase = CONN_PHASE_HEADER;
        ctx->dataSeen = 0;
    }
}

static int postReadRequestHook(request_rec *r) {
    conn_ctx_t *ctx = ap_get_module_config(r->connection->conn_config, &repudiator_module);
    if (ctx != NULL) {
        // Tunnels (WebSocket upgrades, CONNECT) may be idle for a long time, their reads are no request body
        ctx->phase = r->method_number == M_CONNECT || apr_table_get(r->headers_in, "Upgrade") != NULL
                         ? CONN_PHASE_NONE
                         : CONN_PHASE_BODY;
    }
    return DECLINED;
}

// The request was read completely; later reads of this connection belong to the next request or are idle.
static void connRequestDone(const request_rec *r) {
    conn_ctx_t *ctx = ap_get_module_config(r->connection->conn_config, &repudiator_module);
    if (ctx != NULL) {
        ctx->phase = CONN_PHASE_NONE;
    }
}

#endif

// --------------------------------------------------------------------------------------------------------------------
// Request completion
// --------------------------------------------------------------------------------------------------------------------

// Runs once per transaction, after the response was sent: the final status is known here, unlike in the output
// filters, which also see responses that are replaced by an error response later.
static int logTransactionHook(request_rec *r) {
    const repudiator_config_t *cfg = ap_get_module_config(r->server->module_config, &repudiator_module);

    handleStatusCode(cfg, r);

#if REP_CONN_CHECKS
    connRequestDone(r);
#endif

    return DECLINED;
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

#if REP_CONN_CHECKS
    ap_hook_pre_connection(preConnectionHook, NULL, NULL, APR_HOOK_FIRST);
    ap_register_input_filter(CONN_INPUT_FILTER, connInputFilter, NULL, AP_FTYPE_CONNECTION);
    ap_hook_pre_read_request(preReadRequestHook, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_post_read_request(postReadRequestHook, NULL, NULL, APR_HOOK_MIDDLE);
#endif

    ap_hook_fixups(backendTimingFixup, NULL, NULL, APR_HOOK_REALLY_LAST);
    ap_hook_log_transaction(logTransactionHook, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_log_transaction(statsLogTransaction, NULL, NULL, APR_HOOK_LAST);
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
