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

// Tokens for external services (partners). A partner sends its token in a request header; a valid token dampens the
// content and frequency based reputation of the request, so the partner's traffic is not blocked as quickly.
//
// Format (stateless, every node with the same secret accepts the token):
//
//   v1.<kid>.<base64url(json)>.<hex HMAC-SHA256(secret of kid, "token|v1.<kid>.<base64url(json)>")>
//
//   json: {"id": "partnerA", "exp": 1767225600, "nets": ["203.0.113.0/24"], "damp": 0.1}
//
// "id" and "exp" are required, "nets" (the client IP must be in one of them), "damp" and the limits "rate" (requests
// per second), "burst" and "conc" (concurrent requests) are optional. Tokens are revoked by listing their id in
// RepudiatorTokenRevokeFile, which is reread when it changes, or in the revocation list of repudiator-tokend: with
// RepudiatorTokenRevokeURL, repudiatord fetches it every minute, checks its signature and keeps it in
// RepudiatorTokenRevokeCache, which the children read like the revoke file. Both lists apply.
//
// Included by mod_repudiator.c; uses its types and functions.

#include "apr_lib.h"

#define TOKEN_VERSION               "v1"
#define TOKEN_MAX_SECRETS           16
#define TOKEN_MIN_SECRET            32
#define TOKEN_MAX_KID               32
#define TOKEN_MAX_ID                64
#define TOKEN_MAX_LENGTH            4096
#define TOKEN_MAX_NETS              32
#define TOKEN_DEFAULT_DAMP          0.1
#define TOKEN_DEFAULT_HEADER        "X-Repudiator-Token"
#define TOKEN_ENV_ID                "REPUDIATOR_TOKEN_ID"
// Seconds between two checks of the modification time of the revoke file (per process)
#define TOKEN_REVOKE_CHECK_INTERVAL 10
// RepudiatorTokenRevokeURL: seconds between two fetches, timeout of each network operation, the largest list accepted
// and the seconds a list may be ahead of the local clock
#define TOKEN_REVOKE_URL_INTERVAL   60
#define TOKEN_REVOKE_URL_TIMEOUT    5
#define TOKEN_REVOKE_URL_MAX_SIZE   (4 * 1024 * 1024)
#define TOKEN_REVOKE_URL_MAX_SKEW   300
#define DEFAULT_TOKEN_REVOKE_CACHE  "/var/lib/mod_repudiator/revoked-url.txt"
#define TOKEN_MAX_LIMIT             1000000
// Slots of the shared table with the limit counters of the tokens, and the seconds an unused entry is kept
#define TOKEN_TABLE_ENTRIES         4096
#define TOKEN_TABLE_TTL             3600
#define TOKEN_MAX_SUSPEND_STATUS    16
#define DEFAULT_TOKEN_SUSPEND_RATIO 0.5
#define DEFAULT_TOKEN_SUSPEND_MIN   100
// Id of the valid token of a request, for the evaluation of the response status
#define NOTE_TOKEN                  "repudiator-token"

// --------------------------------------------------------------------------------------------------------------------
// Configuration (global only, reset in pre_config)
// --------------------------------------------------------------------------------------------------------------------

typedef struct {
    const char *kid;
    const char *secret;
} token_secret_t;

typedef struct {
    token_secret_t secrets[TOKEN_MAX_SECRETS];
    int numSecrets;
    const char *header;
    const char *revokeFile;
    const char *revokeUrl;     // RepudiatorTokenRevokeURL as configured, NULL = off
    const char *revokeHost;    // its parts: host (without brackets), port, path and the Host header
    apr_port_t revokePort;
    const char *revokePath;
    const char *revokeHostHeader;
    const char *revokeCache;   // RepudiatorTokenRevokeCache
    // Automatic suspension: minutes (0 = off), error ratio, minimum responses and the status codes that count
    long suspendMinutes;
    double suspendRatio;
    long suspendMinRequests;
    int suspendStatus[TOKEN_MAX_SUSPEND_STATUS];
    int numSuspendStatus;
    int suspendStatusSet; // RepudiatorTokenSuspendStatus replaced the defaults
} token_config_t;

static token_config_t repudiator_token;

static void resetTokenConfig(void) {
    memset(&repudiator_token, 0, sizeof(repudiator_token));
    repudiator_token.header = TOKEN_DEFAULT_HEADER;
    repudiator_token.revokeCache = DEFAULT_TOKEN_REVOKE_CACHE;
    repudiator_token.suspendRatio = DEFAULT_TOKEN_SUSPEND_RATIO;
    repudiator_token.suspendMinRequests = DEFAULT_TOKEN_SUSPEND_MIN;
    repudiator_token.suspendStatus[0] = HTTP_UNAUTHORIZED;
    repudiator_token.suspendStatus[1] = HTTP_FORBIDDEN;
    repudiator_token.suspendStatus[2] = HTTP_TOO_MANY_REQUESTS;
    repudiator_token.numSuspendStatus = 3;
}

static int tokensEnabled(void) {
    return repudiator_token.numSecrets > 0;
}

static int tokenRevokeUrlEnabled(void) {
    return tokensEnabled() && repudiator_token.revokeUrl != NULL;
}

// A verified token, kept in the request config for the later phases of the request
typedef struct {
    const char *id;
    double damp;
    double rate;  // requests per second, 0 = unlimited
    double burst; // capacity of the bucket
    long conc;    // concurrent requests, 0 = unlimited
} token_t;

typedef enum {
    TOKEN_NONE,     // no token header
    TOKEN_VALID,
    TOKEN_INVALID,  // malformed, unknown key, wrong signature or client not in its networks: penalized
    TOKEN_EXPIRED,  // correctly signed, but expired: treated as no token
    TOKEN_REVOKED,  // correctly signed, but revoked: treated as no token
    TOKEN_SUSPENDED // valid, but suspended for its error ratio: treated as no token
} token_result_t;

static int tokenSuspended(const char *id);

// --------------------------------------------------------------------------------------------------------------------
// Revoke lists (per process, reread when the file changes): RepudiatorTokenRevokeFile and the cache of the revocation
// list fetched from RepudiatorTokenRevokeURL
// --------------------------------------------------------------------------------------------------------------------

typedef struct {
    const char *path;      // NULL: not configured
    const char *directive; // for the log
    int optional;          // a missing file is no error until it was read once (the cache before the first fetch)
    apr_pool_t *parent;
    apr_pool_t *pool; // holds ids; replaced on every reload
    apr_hash_t *ids;
    apr_time_t mtime;
    apr_off_t size;
    time_t checked;
    int failed; // the last reload failed (logged once)
#if APR_HAS_THREADS
    apr_thread_mutex_t *mutex;
#endif
} revoke_list_t;

static revoke_list_t repudiator_revoked;
static revoke_list_t repudiator_revoked_url;

// Reads the revoke file into a new pool; on success the previous list is replaced. Returns APR_SUCCESS or the error.
static apr_status_t loadRevokeFile(revoke_list_t *list, const apr_finfo_t *finfo) {
    apr_pool_t *pool;
    apr_status_t rv = apr_pool_create(&pool, list->parent);
    if (rv != APR_SUCCESS) {
        return rv;
    }

    apr_file_t *f;
    rv = apr_file_open(&f, list->path, APR_FOPEN_READ | APR_FOPEN_BUFFERED, APR_OS_DEFAULT, pool);
    if (rv != APR_SUCCESS) {
        apr_pool_destroy(pool);
        return rv;
    }

    apr_hash_t *ids = apr_hash_make(pool);
    char line[256];
    while ((rv = apr_file_gets(line, sizeof(line), f)) == APR_SUCCESS) {
        // One id per line; blank lines and comments starting with '#' are ignored
        char *start = line;
        while (apr_isspace(*start)) {
            ++start;
        }
        if (*start == '\0' || *start == '#') {
            continue;
        }
        char *end = start + strlen(start);
        while (end > start && apr_isspace(end[-1])) {
            --end;
        }
        *end = '\0';
        const char *id = apr_pstrdup(pool, start);
        apr_hash_set(ids, id, APR_HASH_KEY_STRING, id);
    }
    apr_file_close(f);

    if (rv != APR_EOF) {
        apr_pool_destroy(pool);
        return rv;
    }

    if (list->pool != NULL) {
        apr_pool_destroy(list->pool);
    }
    list->pool = pool;
    list->ids = ids;
    list->mtime = finfo->mtime;
    list->size = finfo->size;

    return APR_SUCCESS;
}

// Rereads the revoke file if it changed; at most every TOKEN_REVOKE_CHECK_INTERVAL seconds. Caller holds the mutex.
static void refreshRevokeList(revoke_list_t *list, const time_t now) {
    if (list->ids != NULL && now - list->checked < TOKEN_REVOKE_CHECK_INTERVAL) {
        return;
    }
    list->checked = now;

    apr_finfo_t finfo;
    apr_status_t rv = apr_stat(&finfo, list->path, APR_FINFO_MTIME | APR_FINFO_SIZE, list->parent);
    if (rv == APR_SUCCESS) {
        if (list->ids != NULL && finfo.mtime == list->mtime && finfo.size == list->size) {
            return;
        }
        rv = loadRevokeFile(list, &finfo);
    }

    // On an error the previous list stays in force: a missing file must not make revoked tokens valid again
    if (rv != APR_SUCCESS) {
        if (list->optional && list->ids == NULL && APR_STATUS_IS_ENOENT(rv)) {
            return;
        }
        if (!list->failed) {
            list->failed = 1;
            ap_log_error(APLOG_MARK, APLOG_ERR, rv, ap_server_conf, "Couldn't read %s %s, keeping the previous list",
                         list->directive, list->path);
        }
        return;
    }

    if (list->failed) {
        list->failed = 0;
    }
    ap_log_error(APLOG_MARK, APLOG_INFO, 0, ap_server_conf, "Loaded %u revoked token ids from %s",
                 apr_hash_count(list->ids), list->path);
}

static int listRevoked(revoke_list_t *list, const char *id) {
    if (list->path == NULL) {
        return 0;
    }
#if APR_HAS_THREADS
    if (list->mutex != NULL) {
        apr_thread_mutex_lock(list->mutex);
    }
#endif

    refreshRevokeList(list, stateNow());
    const int revoked = list->ids != NULL && apr_hash_get(list->ids, id, APR_HASH_KEY_STRING) != NULL;

#if APR_HAS_THREADS
    if (list->mutex != NULL) {
        apr_thread_mutex_unlock(list->mutex);
    }
#endif

    return revoked;
}

static int tokenRevoked(const char *id) {
    return listRevoked(&repudiator_revoked, id) || listRevoked(&repudiator_revoked_url, id);
}

// Validates the token configuration; the revoke file must exist at startup. Returns OK or an HTTP error that aborts
// the startup.
static int initTokens(server_rec *s) {
    if (!tokensEnabled()) {
        if (repudiator_token.revokeUrl != NULL) {
            ap_log_error(APLOG_MARK, APLOG_EMERG, 0, s, "RepudiatorTokenRevokeURL needs RepudiatorTokenSecret");
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        return OK;
    }

    // The directory of the cache must exist; the file itself is written by repudiatord (as the httpd user)
    if (repudiator_token.revokeUrl != NULL) {
        apr_pool_t *p;
        apr_pool_create(&p, NULL);
        const char *dir = ap_make_dirstr_parent(p, repudiator_token.revokeCache);
        apr_finfo_t finfo;
        const apr_status_t rv = apr_stat(&finfo, dir, APR_FINFO_TYPE, p);
        if (rv != APR_SUCCESS || finfo.filetype != APR_DIR) {
            ap_log_error(APLOG_MARK, APLOG_EMERG, rv, s,
                         "RepudiatorTokenRevokeCache: directory %s not found (writable for the httpd user)", dir);
            apr_pool_destroy(p);
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        apr_pool_destroy(p);
    }

    if (repudiator_token.revokeFile != NULL) {
        apr_pool_t *p;
        apr_pool_create(&p, NULL);
        apr_finfo_t finfo;
        const apr_status_t rv = apr_stat(&finfo, repudiator_token.revokeFile, APR_FINFO_TYPE, p);
        apr_pool_destroy(p);
        if (rv != APR_SUCCESS) {
            ap_log_error(APLOG_MARK, APLOG_EMERG, rv, s,
                         "RepudiatorTokenRevokeFile %s not found (create an empty file if no token is revoked)",
                         repudiator_token.revokeFile);
            return HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    return OK;
}

static void childInitList(revoke_list_t *list, apr_pool_t *p, const char *path, const char *directive,
                          const int optional) {
    memset(list, 0, sizeof(*list));
    list->path = path;
    list->directive = directive;
    list->optional = optional;
    list->parent = p;
#if APR_HAS_THREADS
    if (path != NULL && apr_thread_mutex_create(&list->mutex, APR_THREAD_MUTEX_DEFAULT, p) != APR_SUCCESS) {
        list->mutex = NULL;
    }
#endif
}

static void childInitTokens(apr_pool_t *p) {
    childInitList(&repudiator_revoked, p, repudiator_token.revokeFile, "RepudiatorTokenRevokeFile", 0);
    childInitList(&repudiator_revoked_url, p, tokenRevokeUrlEnabled() ? repudiator_token.revokeCache : NULL,
                  "RepudiatorTokenRevokeCache", 1);
}

// --------------------------------------------------------------------------------------------------------------------
// Verification
// --------------------------------------------------------------------------------------------------------------------

static const char *tokenSecret(const char *kid) {
    for (int i = 0; i < repudiator_token.numSecrets; ++i) {
        if (strcmp(repudiator_token.secrets[i].kid, kid) == 0) {
            return repudiator_token.secrets[i].secret;
        }
    }
    return NULL;
}

// Decodes base64url (without padding) into a NUL terminated string; NULL if invalid
static char *decodeBase64Url(apr_pool_t *p, const char *in) {
    const size_t len = strlen(in);
    char *std = apr_palloc(p, len + 4);
    for (size_t i = 0; i < len; ++i) {
        const char c = in[i];
        if (c == '-') {
            std[i] = '+';
        } else if (c == '_') {
            std[i] = '/';
        } else if (apr_isalnum(c)) {
            std[i] = c;
        } else {
            return NULL;
        }
    }
    size_t n = len;
    while (n % 4 != 0) {
        std[n++] = '=';
    }
    std[n] = '\0';

    char *out = apr_palloc(p, apr_base64_decode_len(std) + 1);
    const int outLen = apr_base64_decode_binary((unsigned char *) out, std);
    if (outLen <= 0) {
        return NULL;
    }
    out[outLen] = '\0';
    return out;
}

static int validTokenChars(const char *s, const size_t max) {
    const size_t len = strlen(s);
    if (len == 0 || len > max) {
        return 0;
    }
    for (size_t i = 0; i < len; ++i) {
        if (!apr_isalnum(s[i]) && s[i] != '-' && s[i] != '_' && s[i] != '.') {
            return 0;
        }
    }
    return 1;
}

// Parses "addr[/prefix]" into node; returns 0 on success
static int parseTokenNet(const char *value, ip_node_t *node) {
    char addr[INET6_ADDRSTRLEN + 1];
    const char *slash = strchr(value, '/');
    const size_t addrLen = slash != NULL ? (size_t) (slash - value) : strlen(value);
    if (addrLen == 0 || addrLen >= sizeof(addr)) {
        return -1;
    }
    memcpy(addr, value, addrLen);
    addr[addrLen] = '\0';

    if (convertAddress(addr, node) != 0) {
        return -1;
    }

    const long max = node->family == AF_INET ? 32 : 128;
    long prefix = max;
    if (slash != NULL) {
        char *endptr;
        errno = 0;
        prefix = strtol(slash + 1, &endptr, 10);
        if (errno || endptr == slash + 1 || *endptr != '\0' || prefix < 0 || prefix > max) {
            return -1;
        }
    }

    if (node->family == AF_INET) {
        node->mask.v4.s_addr = prefix2mask((int) prefix);
    } else {
        ipv6PrefixToMask((unsigned) prefix, &node->mask.v6);
    }

    return 0;
}

// Is addr in one of the networks of the token (an array of CIDR strings)? Invalid entries never match.
static int tokenNetsMatch(const JsonValue *nets, const ip_node_t *addr) {
    for (size_t i = 0; i < nets->arrayValue.count && i < TOKEN_MAX_NETS; ++i) {
        const JsonValue *net = nets->arrayValue.items[i];
        ip_node_t node;
        if (net->type == TYPE_STRING && parseTokenNet(net->stringValue, &node) == 0 && ipMatches(&node, addr)) {
            return 1;
        }
    }
    return 0;
}

static void hexEncode(const unsigned char *in, const size_t len, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = digits[in[i] >> 4];
        out[i * 2 + 1] = digits[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

// Is the optional limit missing or a number in [0, TOKEN_MAX_LIMIT]?
static int validLimit(const JsonValue *v) {
    return v == NULL || (v->type == TYPE_NUMBER && v->numberValue >= 0.0 && v->numberValue <= TOKEN_MAX_LIMIT);
}

// Verifies value for the client addr. On TOKEN_VALID, *out holds the token; *reason names the failed check otherwise.
static token_result_t verifyToken(apr_pool_t *p, const char *value, const ip_node_t *addr, const time_t now,
                                  token_t *out, const char **reason) {
    *reason = NULL;

    if (strlen(value) > TOKEN_MAX_LENGTH) {
        *reason = "too long";
        return TOKEN_INVALID;
    }

    // v1 . kid . payload . signature
    char *copy = apr_pstrdup(p, value);
    char *sig = strrchr(copy, '.');
    if (sig == NULL) {
        *reason = "malformed";
        return TOKEN_INVALID;
    }
    *sig++ = '\0';
    const char *signedPart = apr_pstrdup(p, copy);

    char *last;
    const char *version = apr_strtok(copy, ".", &last);
    const char *kid = apr_strtok(NULL, ".", &last);
    const char *payload = apr_strtok(NULL, ".", &last);
    if (version == NULL || kid == NULL || payload == NULL || apr_strtok(NULL, ".", &last) != NULL
        || strcmp(version, TOKEN_VERSION) != 0 || strlen(sig) != SHA256_HEX_SIZE - 1) {
        *reason = "malformed";
        return TOKEN_INVALID;
    }

    const char *secret = tokenSecret(kid);
    if (secret == NULL) {
        *reason = "unknown key";
        return TOKEN_INVALID;
    }

    const char *msg = apr_pstrcat(p, "token|", signedPart, NULL);
    unsigned char mac[32];
    char hex[SHA256_HEX_SIZE];
    hmacSha256((const unsigned char *) secret, strlen(secret), (const unsigned char *) msg, strlen(msg), mac);
    hexEncode(mac, sizeof(mac), hex);
    if (!constTimeEquals(hex, sig, SHA256_HEX_SIZE - 1)) {
        *reason = "wrong signature";
        return TOKEN_INVALID;
    }

    const char *json = decodeBase64Url(p, payload);
    if (json == NULL) {
        *reason = "malformed payload";
        return TOKEN_INVALID;
    }

    token_result_t result = TOKEN_INVALID;
    const char *cursor = json;
    JsonValue *tjson = readValue(&cursor);
    if (tjson == NULL || tjson->type != TYPE_OBJECT) {
        *reason = "malformed payload";
        freeJsonValue(tjson);
        return TOKEN_INVALID;
    }

    const JsonValue *id = getValue(tjson, "id");
    const JsonValue *exp = getValue(tjson, "exp");
    const JsonValue *nets = getValue(tjson, "nets");
    const JsonValue *damp = getValue(tjson, "damp");
    const JsonValue *rate = getValue(tjson, "rate");
    const JsonValue *burst = getValue(tjson, "burst");
    const JsonValue *conc = getValue(tjson, "conc");

    if (id == NULL || id->type != TYPE_STRING || !validTokenChars(id->stringValue, TOKEN_MAX_ID)
        || exp == NULL || exp->type != TYPE_NUMBER
        || (nets != NULL && nets->type != TYPE_ARRAY)
        || (damp != NULL && (damp->type != TYPE_NUMBER || !(damp->numberValue >= 0.0 && damp->numberValue <= 1.0)))
        || !validLimit(rate) || !validLimit(burst) || !validLimit(conc)) {
        *reason = "malformed payload";
    } else {
        out->id = apr_pstrdup(p, id->stringValue);
        out->damp = damp != NULL ? damp->numberValue : TOKEN_DEFAULT_DAMP;
        out->rate = rate != NULL ? rate->numberValue : 0.0;
        out->burst = burst != NULL && burst->numberValue > 0.0 ? burst->numberValue : out->rate;
        // At least one request must fit into the bucket
        if (out->rate > 0.0 && out->burst < 1.0) {
            out->burst = 1.0;
        }
        out->conc = conc != NULL ? (long) conc->numberValue : 0;

        if (nets != NULL && !tokenNetsMatch(nets, addr)) {
            *reason = "client not in the networks of the token";
        } else if (exp->numberValue <= (double) now) {
            *reason = "expired";
            result = TOKEN_EXPIRED;
        } else if (tokenRevoked(out->id)) {
            *reason = "revoked";
            result = TOKEN_REVOKED;
        } else {
            result = TOKEN_VALID;
        }
    }

    freeJsonValue(tjson);

    return result;
}

// Reads and removes the token header (it must never reach the backend) and verifies it. Called for the initial request
// only; *tok is set for a valid token. For an invalid one the client is penalized with RepudiatorTokenInvalidReputation.
static token_result_t checkToken(request_rec *r, const repudiator_config_t *cfg, const ip_node_t *addr,
                                 token_t **tok) {
    *tok = NULL;

    const char *value = apr_table_get(r->headers_in, repudiator_token.header);
    if (value == NULL) {
        return TOKEN_NONE;
    }
    value = apr_pstrdup(r->pool, value);
    apr_table_unset(r->headers_in, repudiator_token.header);

    token_t *t = apr_pcalloc(r->pool, sizeof(token_t));
    const char *reason;
    const token_result_t result = verifyToken(r->pool, value, addr, stateNow(), t, &reason);

    token_result_t final = result;
    if (result == TOKEN_VALID && tokenSuspended(t->id)) {
        final = TOKEN_SUSPENDED;
        reason = "suspended";
    }

    switch (final) {
        case TOKEN_VALID:
            *tok = t;
            apr_table_set(r->subprocess_env, TOKEN_ENV_ID, t->id);
            apr_table_set(r->notes, NOTE_TOKEN, t->id);
            break;
        case TOKEN_INVALID:
            ap_log_rerror(APLOG_MARK, APLOG_NOTICE, 0, r, "%s - invalid token (%s)", getClientIp(r), reason);
            if (cfg->tokenInvalidReputation != 0.0) {
                addAbuseReputation(addr, cfg->tokenInvalidReputation, stateNow(), cfg->scanTime);
                markDirty(addr);
            }
            break;
        default:
            ap_log_rerror(APLOG_MARK, APLOG_INFO, 0, r, "%s - token %s %s, ignored", getClientIp(r), t->id, reason);
            break;
    }

    return final;
}

// Only removes the token header, for requests the module doesn't evaluate
static void stripToken(request_rec *r) {
    if (tokensEnabled()) {
        apr_table_unset(r->headers_in, repudiator_token.header);
    }
}

// --------------------------------------------------------------------------------------------------------------------
// Limits per token (shared by the processes of this node; in RepudiatorPeerMode counters with the peers as well)
// --------------------------------------------------------------------------------------------------------------------

#define TOKEN_HASH_SIZE             16

typedef struct {
    shm_entry_t e;
    // Key: the first bytes of SHA-256 of the id, the same on all nodes (the peers send it instead of the id)
    unsigned char idHash[TOKEN_HASH_SIZE];
    char id[TOKEN_MAX_ID + 1]; // empty while only the peers reported the token
    int limited;         // a request with limits was seen here: the bucket is set up, rate and burst are known
    double rate;         // limits of the last request
    double burst;
    double tokens;       // fill level of the bucket
    apr_time_t refilled; // last refill of the bucket
    uint32_t active;     // requests in progress
    // Peer exchange (counters mode): requests admitted here (sent to the peers as the difference to sentRequests),
    // requests of the peers not yet taken from the bucket, and the requests in progress on each peer
    uint32_t requests;
    uint32_t sentRequests;
    uint32_t sentActive;
    double peerDebt;
    uint32_t peerActive[PEER_MAX];
    time_t peerActiveExpires[PEER_MAX];
    // Responses within the current window and those with a status of RepudiatorTokenSuspendStatus
    time_t windowStart;
    uint32_t responses;
    uint32_t failed;
    time_t suspendedUntil;
} token_node_t;

static size_t tokenTableCapacity(void) {
    return shmTableCapacity(TOKEN_TABLE_ENTRIES);
}

// Bytes of the shared memory needed for the token limits, 0 if tokens are disabled
static apr_size_t tokenStateBytes(void) {
    return tokensEnabled() ? shmTableBytes(tokenTableCapacity(), sizeof(token_node_t)) : 0;
}

static void tokenStateInit(char *base) {
    shmTableInit(&repudiator_state.tokens, base, tokenTableCapacity(), sizeof(token_node_t));
}

// The key of the token id: the first TOKEN_HASH_SIZE bytes of its SHA-256
static void tokenIdHash(const char *id, unsigned char out[TOKEN_HASH_SIZE]) {
    sha256 sha;
    sha256_init(&sha);
    sha256_append(&sha, id, strlen(id));
    sha256_finalize(&sha);
    for (int i = 0; i < TOKEN_HASH_SIZE; ++i) {
        out[i] = (unsigned char) (sha.state[i / 4] >> (24 - 8 * (i % 4)));
    }
}

static uint64_t hashTokenKey(const unsigned char *idHash) {
    return hashKey(idHash, TOKEN_HASH_SIZE);
}

static int matchToken(const void *elem, const void *key) {
    return memcmp(((const token_node_t *) elem)->idHash, key, TOKEN_HASH_SIZE) == 0;
}

// Finds or creates the entry of the token id; t must be locked
static token_node_t *upsertToken(const shm_table_t *t, const char *id, const time_t now) {
    unsigned char h[TOKEN_HASH_SIZE];
    tokenIdHash(id, h);
    int created;
    token_node_t *node = shmTableUpsert(t, hashTokenKey(h), h, matchToken, now, &created);
    if (created) {
        memcpy(node->idHash, h, TOKEN_HASH_SIZE);
    }
    if (node->id[0] == '\0') {
        apr_cpystrn(node->id, id, sizeof(node->id));
    }
    return node;
}

// Refills the bucket with rate per second up to burst, then takes the requests the peers reported since; never below
// -burst, so a burst of the peers doesn't lock the token out for long
static void refillToken(token_node_t *node, const apr_time_t nowUsec) {
    const double elapsed = (double) (nowUsec - node->refilled) / (double) APR_USEC_PER_SEC;
    node->tokens += elapsed > 0.0 ? elapsed * node->rate : 0.0;
    if (node->tokens > node->burst) {
        node->tokens = node->burst;
    }
    node->refilled = nowUsec;

    node->tokens -= node->peerDebt;
    node->peerDebt = 0.0;
    if (node->tokens < -node->burst) {
        node->tokens = -node->burst;
    }
}

// Requests in progress on the peers (counters mode)
static uint32_t peerActiveRequests(const token_node_t *node, const time_t now) {
    uint32_t active = 0;
    for (int i = 0; i < PEER_MAX; ++i) {
        if (node->peerActiveExpires[i] >= now) {
            active += node->peerActive[i];
        }
    }
    return active;
}

typedef struct {
    const char *id;
} token_release_t;

// Cleanup of the request pool: the request of a token with a concurrency limit is done
static apr_status_t releaseToken(void *data) {
    const token_release_t *rel = data;
    const shm_table_t *t = &repudiator_state.tokens;
    if (shmTableLock(t) != APR_SUCCESS) {
        return APR_SUCCESS;
    }

    unsigned char h[TOKEN_HASH_SIZE];
    tokenIdHash(rel->id, h);
    token_node_t *node = shmTableFind(t, hashTokenKey(h), h, matchToken, stateNow());
    if (node != NULL && node->active > 0) {
        node->active--;
    }

    shmTableUnlock(t);
    return APR_SUCCESS;
}

// Applies the rate and concurrency limits of tok. Returns 0 if the request may pass, otherwise the seconds for
// Retry-After; *which names the exceeded limit.
static long checkTokenLimits(request_rec *r, const token_t *tok, const char **which) {
    if (tok->rate <= 0.0 && tok->conc <= 0) {
        return 0;
    }

    const shm_table_t *t = &repudiator_state.tokens;
    if (t->hdr == NULL || shmTableLock(t) != APR_SUCCESS) {
        return 0;
    }

    const apr_time_t nowUsec = apr_time_now();
    const time_t now = (time_t) apr_time_sec(nowUsec);
    long retryAfter = 0;

    token_node_t *node = upsertToken(t, tok->id, now);
    if (!node->limited) {
        // First request with limits here (the entry may exist already: suspension; a token the peers reported with
        // a rate limit has its bucket already)
        node->limited = 1;
        node->tokens = tok->burst;
        node->refilled = nowUsec;
    }
    node->rate = tok->rate;
    node->burst = tok->burst;
    node->e.lastSeen = now;
    node->e.expires = now + TOKEN_TABLE_TTL > node->e.expires ? now + TOKEN_TABLE_TTL : node->e.expires;

    if (tok->rate > 0.0) {
        // Token bucket: refills with rate per second up to burst; each request takes one, the requests the peers
        // reported as well
        refillToken(node, nowUsec);

        if (node->tokens < 1.0) {
            const double wait = (1.0 - node->tokens) / tok->rate;
            retryAfter = wait < 1.0 ? 1 : (long) (wait + 0.999);
            *which = "rate";
        }
    }

    if (retryAfter == 0 && tok->conc > 0 && node->active + peerActiveRequests(node, now) >= (uint32_t) tok->conc) {
        retryAfter = 1;
        *which = "concurrency";
    }

    if (retryAfter == 0) {
        if (tok->rate > 0.0) {
            node->tokens -= 1.0;
        }
        if (tok->conc > 0) {
            node->active++;
        }
        node->requests++;
    }

    shmTableUnlock(t);

    if (retryAfter == 0 && tok->conc > 0) {
        token_release_t *rel = apr_palloc(r->pool, sizeof(*rel));
        rel->id = tok->id;
        apr_pool_cleanup_register(r->pool, rel, releaseToken, apr_pool_cleanup_null);
    }

    return retryAfter;
}

// --------------------------------------------------------------------------------------------------------------------
// Automatic suspension
// --------------------------------------------------------------------------------------------------------------------

static int suspendStatusCounts(const int status) {
    for (int i = 0; i < repudiator_token.numSuspendStatus; ++i) {
        if (repudiator_token.suspendStatus[i] == status) {
            return 1;
        }
    }
    return 0;
}

// Is the token suspended on this node?
static int tokenSuspended(const char *id) {
    if (repudiator_token.suspendMinutes <= 0) {
        return 0;
    }

    const shm_table_t *t = &repudiator_state.tokens;
    if (t->hdr == NULL || shmTableLock(t) != APR_SUCCESS) {
        return 0;
    }

    const time_t now = stateNow();
    unsigned char h[TOKEN_HASH_SIZE];
    tokenIdHash(id, h);
    const token_node_t *node = shmTableFind(t, hashTokenKey(h), h, matchToken, now);
    const int suspended = node != NULL && node->suspendedUntil > now;

    shmTableUnlock(t);

    return suspended;
}

// Counts the response of a request with a valid token; suspends the token when the share of responses with a status
// of RepudiatorTokenSuspendStatus within the scan window exceeds the ratio. 5xx responses don't count during a backend
// outage.
static void recordTokenResponse(const request_rec *r, const char *id, const int status, const int outage,
                                const time_t scanTime) {
    if (repudiator_token.suspendMinutes <= 0) {
        return;
    }

    const shm_table_t *t = &repudiator_state.tokens;
    if (t->hdr == NULL || shmTableLock(t) != APR_SUCCESS) {
        return;
    }

    const time_t now = stateNow();
    token_node_t *node = upsertToken(t, id, now);

    if (now - node->windowStart >= scanTime) {
        node->windowStart = now;
        node->responses = 0;
        node->failed = 0;
    }

    node->responses++;
    if (suspendStatusCounts(status) && !(outage && status >= 500)) {
        node->failed++;
    }

    int suspended = 0;
    uint32_t failed = 0;
    uint32_t responses = 0;
    if (node->suspendedUntil <= now && node->responses >= (uint32_t) repudiator_token.suspendMinRequests
        && (double) node->failed > repudiator_token.suspendRatio * (double) node->responses) {
        node->suspendedUntil = now + repudiator_token.suspendMinutes * 60;
        failed = node->failed;
        responses = node->responses;
        node->windowStart = now;
        node->responses = 0;
        node->failed = 0;
        suspended = 1;
    }

    node->e.lastSeen = now;
    node->e.expires = now + TOKEN_TABLE_TTL > node->suspendedUntil ? now + TOKEN_TABLE_TTL : node->suspendedUntil;

    shmTableUnlock(t);

    if (suspended) {
        ap_log_rerror(APLOG_MARK, APLOG_NOTICE, 0, r, "token %s suspended for %ld minutes (%lu/%lu responses failed)",
                      id, repudiator_token.suspendMinutes, (unsigned long) failed, (unsigned long) responses);
    }
}

// --------------------------------------------------------------------------------------------------------------------
// Revocation list of repudiator-tokend (fetched by repudiatord in a thread of its own)
// --------------------------------------------------------------------------------------------------------------------

typedef struct {
    apr_time_t time;  // #time of the newest list accepted: an older one is refused (no rollback)
    const char *ids;  // the id lines of the cache file, to write it only when they change
    apr_pool_t *pool; // holds ids
    int failing;      // the last fetch failed (logged once until it works again)
} revoke_fetch_t;

static int constantTimeEqual(const char *a, const char *b, const size_t len) {
    unsigned char diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= (unsigned char) (a[i] ^ b[i]);
    }
    return diff == 0;
}

// Checks a revocation list (NUL terminated). Returns NULL and sets *time and *ids (the id lines) if it is valid, the
// reason otherwise.
static const char *verifyRevokeList(apr_pool_t *p, const char *list, apr_time_t *time, const char **ids) {
    // The last line is "#mac <hex>", signed is everything before it
    const size_t len = strlen(list);
    if (len == 0 || list[len - 1] != '\n') {
        return "incomplete";
    }
    const char *macLine = list + len - 1;
    while (macLine > list && macLine[-1] != '\n') {
        --macLine;
    }
    const size_t hexLen = SHA256_BYTES_SIZE * 2;
    if (strncmp(macLine, "#mac ", 5) != 0 || (size_t) (list + len - 1 - (macLine + 5)) != hexLen) {
        return "no signature";
    }
    const char *signedPart = apr_pstrmemdup(p, list, (apr_size_t) (macLine - list));

    long long t = -1;
    const char *kid = NULL;
    char *idLines = apr_palloc(p, strlen(signedPart) + 1);
    size_t idLen = 0;
    for (const char *line = signedPart; *line != '\0';) {
        const char *end = strchr(line, '\n');
        if (end == NULL) {
            return "incomplete";
        }
        const char *value = apr_pstrmemdup(p, line, (apr_size_t) (end - line));
        if (strncmp(value, "#time ", 6) == 0 && t < 0) {
            char *e;
            t = strtoll(value + 6, &e, 10);
            if (*e != '\0' || t <= 0) {
                return "invalid #time";
            }
        } else if (strncmp(value, "#kid ", 5) == 0 && kid == NULL) {
            kid = value + 5;
        } else if (*value != '#' && *value != '\0') {
            if (!validTokenChars(value, TOKEN_MAX_ID)) {
                return "invalid token id";
            }
            memcpy(idLines + idLen, line, (size_t) (end - line) + 1);
            idLen += (size_t) (end - line) + 1;
        }
        line = end + 1;
    }
    idLines[idLen] = '\0';
    if (t < 0 || kid == NULL) {
        return "no #time or #kid";
    }
    const char *secret = tokenSecret(kid);
    if (secret == NULL) {
        return apr_psprintf(p, "signed with key id '%s', which is not a RepudiatorTokenSecret", kid);
    }

    const char *msg = apr_pstrcat(p, "revoke|", signedPart, NULL);
    unsigned char mac[SHA256_BYTES_SIZE];
    hmacSha256((const unsigned char *) secret, strlen(secret), (const unsigned char *) msg, strlen(msg), mac);
    char hex[SHA256_BYTES_SIZE * 2 + 1];
    hexEncode(mac, sizeof(mac), hex);
    if (!constantTimeEqual(hex, macLine + 5, hexLen)) {
        return "wrong signature";
    }

    *time = apr_time_from_sec(t);
    *ids = idLines;
    return NULL;
}

// GETs the list; returns NULL and sets *body, or the reason
static const char *fetchRevokeList(apr_pool_t *p, const char **body) {
    apr_sockaddr_t *sa;
    apr_status_t rv = apr_sockaddr_info_get(&sa, repudiator_token.revokeHost, APR_UNSPEC, repudiator_token.revokePort,
                                            0, p);
    if (rv != APR_SUCCESS) {
        return apr_psprintf(p, "can't resolve %s: %pm", repudiator_token.revokeHost, &rv);
    }
    apr_socket_t *sock;
    rv = apr_socket_create(&sock, sa->family, SOCK_STREAM, APR_PROTO_TCP, p);
    if (rv == APR_SUCCESS) {
        apr_socket_timeout_set(sock, apr_time_from_sec(TOKEN_REVOKE_URL_TIMEOUT));
        rv = apr_socket_connect(sock, sa);
    }
    if (rv != APR_SUCCESS) {
        return apr_psprintf(p, "can't connect: %pm", &rv);
    }

    const char *req = apr_psprintf(p, "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: repudiatord\r\n"
                                      "Connection: close\r\n\r\n", repudiator_token.revokePath,
                                   repudiator_token.revokeHostHeader);
    apr_size_t n = strlen(req);
    rv = apr_socket_send(sock, req, &n);
    if (rv != APR_SUCCESS) {
        apr_socket_close(sock);
        return apr_psprintf(p, "can't send the request: %pm", &rv);
    }

    // The whole answer up to the end of the connection
    apr_size_t cap = 16384;
    apr_size_t len = 0;
    char *buf = malloc(cap + 1);
    if (buf == NULL) {
        apr_socket_close(sock);
        return "out of memory";
    }
    for (;;) {
        if (len == cap) {
            if (cap >= TOKEN_REVOKE_URL_MAX_SIZE) {
                free(buf);
                apr_socket_close(sock);
                return "the list is too large";
            }
            cap *= 2;
            char *grown = realloc(buf, cap + 1);
            if (grown == NULL) {
                free(buf);
                apr_socket_close(sock);
                return "out of memory";
            }
            buf = grown;
        }
        n = cap - len;
        rv = apr_socket_recv(sock, buf + len, &n);
        len += n;
        if (rv != APR_SUCCESS) {
            break;
        }
    }
    apr_socket_close(sock);
    if (!APR_STATUS_IS_EOF(rv)) {
        free(buf);
        return apr_psprintf(p, "can't read the answer: %pm", &rv);
    }
    buf[len] = '\0';
    const char *answer = apr_pstrmemdup(p, buf, len);
    const int hasNul = strlen(buf) != len;
    free(buf);
    if (hasNul) {
        return "invalid answer";
    }

    int status = 0;
    if (sscanf(answer, "HTTP/1.%*d %d", &status) != 1) {
        return "invalid answer";
    }
    if (status != 200) {
        return apr_psprintf(p, "status %d", status);
    }
    const char *start = strstr(answer, "\r\n\r\n");
    if (start == NULL) {
        return "invalid answer";
    }
    *body = start + 4;
    return NULL;
}

// Writes the cache atomically: a temporary file in the same directory, renamed over the old one
static apr_status_t writeRevokeCache(apr_pool_t *p, const char *list) {
    const char *tmp = apr_pstrcat(p, repudiator_token.revokeCache, ".tmp", NULL);
    apr_file_t *f;
    apr_status_t rv = apr_file_open(&f, tmp, APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
                                    APR_FPROT_UREAD | APR_FPROT_UWRITE | APR_FPROT_GREAD | APR_FPROT_WREAD, p);
    if (rv != APR_SUCCESS) {
        return rv;
    }
    apr_size_t n = strlen(list);
    rv = apr_file_write_full(f, list, n, NULL);
    if (rv == APR_SUCCESS) {
        rv = apr_file_sync(f);
    }
    const apr_status_t closed = apr_file_close(f);
    if (rv == APR_SUCCESS) {
        rv = closed;
    }
    if (rv == APR_SUCCESS) {
        rv = apr_file_rename(tmp, repudiator_token.revokeCache, p);
    }
    if (rv != APR_SUCCESS) {
        apr_file_remove(tmp, p);
    }
    return rv;
}

// Initializes the state from the cache file of a previous run, so an older list is refused after a restart too
static void initRevokeFetch(revoke_fetch_t *st, apr_pool_t *parent) {
    memset(st, 0, sizeof(*st));
    apr_pool_create(&st->pool, parent);
    apr_pool_t *p;
    apr_pool_create(&p, parent);
    apr_file_t *f;
    char *data = NULL;
    apr_finfo_t finfo;
    if (apr_file_open(&f, repudiator_token.revokeCache, APR_FOPEN_READ, APR_OS_DEFAULT, p) == APR_SUCCESS) {
        if (apr_file_info_get(&finfo, APR_FINFO_SIZE, f) == APR_SUCCESS && finfo.size < TOKEN_REVOKE_URL_MAX_SIZE) {
            data = apr_palloc(p, (apr_size_t) finfo.size + 1);
            apr_size_t n = (apr_size_t) finfo.size;
            if (apr_file_read_full(f, data, n, &n) == APR_SUCCESS) {
                data[n] = '\0';
            } else {
                data = NULL;
            }
        }
        apr_file_close(f);
    }
    apr_time_t t;
    const char *ids;
    if (data != NULL && strlen(data) > 0 && verifyRevokeList(p, data, &t, &ids) == NULL) {
        st->time = t;
        st->ids = apr_pstrdup(st->pool, ids);
    }
    apr_pool_destroy(p);
}

// One fetch: verifies the list and writes the cache if its ids changed. Called every TOKEN_REVOKE_URL_INTERVAL.
static void revokeFetchOnce(revoke_fetch_t *st, apr_pool_t *parent, server_rec *s) {
    apr_pool_t *p;
    apr_pool_create(&p, parent);
    const char *body = NULL;
    const char *err = fetchRevokeList(p, &body);
    apr_time_t t = 0;
    const char *ids = NULL;
    if (err == NULL) {
        err = verifyRevokeList(p, body, &t, &ids);
    }
    if (err == NULL && t < st->time) {
        err = "older than the list in the cache (refused)";
    }
    if (err == NULL && t > apr_time_now() + apr_time_from_sec(TOKEN_REVOKE_URL_MAX_SKEW)) {
        err = "dated in the future (check the clocks)";
    }

    if (err == NULL && (st->ids == NULL || strcmp(st->ids, ids) != 0)) {
        const apr_status_t rv = writeRevokeCache(p, body);
        if (rv != APR_SUCCESS) {
            err = apr_psprintf(p, "can't write %s: %pm", repudiator_token.revokeCache, &rv);
        } else {
            unsigned count = 0;
            for (const char *c = ids; *c != '\0'; ++c) {
                count += *c == '\n';
            }
            apr_pool_clear(st->pool);
            st->ids = apr_pstrdup(st->pool, ids);
            ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, s, "repudiatord: revocation list from %s updated, %u token ids",
                         repudiator_token.revokeUrl, count);
        }
    }

    if (err != NULL) {
        // The last list stays in force; logged once until a fetch works again
        if (!st->failing) {
            st->failing = 1;
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, s,
                         "repudiatord: revocation list from %s: %s; keeping the last list (retried every %d s)",
                         repudiator_token.revokeUrl, err, TOKEN_REVOKE_URL_INTERVAL);
        }
    } else {
        st->time = t;
        if (st->failing) {
            st->failing = 0;
            ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, s, "repudiatord: revocation list from %s fetched again",
                         repudiator_token.revokeUrl);
        }
    }
    apr_pool_destroy(p);
}

// --------------------------------------------------------------------------------------------------------------------
// Directives
// --------------------------------------------------------------------------------------------------------------------

static const char *setTokenSecret(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *kid,
                                  const char *secret) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }

    if (!validTokenChars(kid, TOKEN_MAX_KID) || strchr(kid, '.') != NULL) {
        return apr_psprintf(cmd->pool, "RepudiatorTokenSecret: invalid key id '%s' (letters, digits, '-' and '_', "
                            "at most %d characters)", kid, TOKEN_MAX_KID);
    }
    if (strlen(secret) < TOKEN_MIN_SECRET) {
        return apr_psprintf(cmd->pool, "RepudiatorTokenSecret: the secret of '%s' needs at least %d characters", kid,
                            TOKEN_MIN_SECRET);
    }
    if (tokenSecret(kid) != NULL) {
        return apr_psprintf(cmd->pool, "RepudiatorTokenSecret: key id '%s' configured twice", kid);
    }
    if (repudiator_token.numSecrets >= TOKEN_MAX_SECRETS) {
        return apr_psprintf(cmd->pool, "RepudiatorTokenSecret: at most %d keys", TOKEN_MAX_SECRETS);
    }

    repudiator_token.secrets[repudiator_token.numSecrets++] = (token_secret_t){.kid = kid, .secret = secret};

    return NULL;
}

static const char *setTokenHeader(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }
    repudiator_token.header = value;
    return NULL;
}

static const char *setTokenRevokeFile(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }
    repudiator_token.revokeFile = ap_server_root_relative(cmd->pool, value);
    if (repudiator_token.revokeFile == NULL) {
        return apr_psprintf(cmd->pool, "RepudiatorTokenRevokeFile: invalid path '%s'", value);
    }
    return NULL;
}

// RepudiatorTokenRevokeURL http://host[:port]/path (plain HTTP: the list is signed)
static const char *setTokenRevokeUrl(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }
    if (strncasecmp(value, "http://", 7) != 0) {
        return apr_psprintf(cmd->pool, "RepudiatorTokenRevokeURL: '%s' must start with http://", value);
    }
    const char *authority = value + 7;
    const char *slash = strchr(authority, '/');
    const char *hostport = slash != NULL ? apr_pstrmemdup(cmd->pool, authority, (apr_size_t) (slash - authority))
                                         : authority;
    char *host;
    char *scope;
    apr_port_t port;
    if (*hostport == '\0' || strchr(hostport, '@') != NULL
        || apr_parse_addr_port(&host, &scope, &port, hostport, cmd->pool) != APR_SUCCESS || host == NULL
        || scope != NULL) {
        return apr_psprintf(cmd->pool, "RepudiatorTokenRevokeURL: invalid host in '%s'", value);
    }
    const char *path = slash != NULL ? slash : "/";
    for (const char *c = path; *c != '\0'; ++c) {
        if (apr_iscntrl(*c) || *c == ' ') {
            return apr_psprintf(cmd->pool, "RepudiatorTokenRevokeURL: invalid path in '%s'", value);
        }
    }
    repudiator_token.revokeUrl = value;
    repudiator_token.revokeHost = host;
    repudiator_token.revokePort = port != 0 ? port : 80;
    repudiator_token.revokePath = path;
    repudiator_token.revokeHostHeader = hostport;
    return NULL;
}

static const char *setTokenRevokeCache(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }
    repudiator_token.revokeCache = ap_server_root_relative(cmd->pool, value);
    if (repudiator_token.revokeCache == NULL) {
        return apr_psprintf(cmd->pool, "RepudiatorTokenRevokeCache: invalid path '%s'", value);
    }
    return NULL;
}

static const char *setTokenSuspend(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *minutes,
                                   const char *ratio, const char *minRequests) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }

    char *endptr;
    errno = 0;
    const long m = strtol(minutes, &endptr, 10);
    if (errno || *endptr != '\0' || m < 0 || m > 525600) {
        return apr_psprintf(cmd->pool, "RepudiatorTokenSuspend: invalid minutes '%s'", minutes);
    }
    repudiator_token.suspendMinutes = m;

    if (ratio != NULL) {
        errno = 0;
        const double r = strtod(ratio, &endptr);
        if (errno || *endptr != '\0' || !(r > 0.0 && r <= 1.0)) {
            return apr_psprintf(cmd->pool, "RepudiatorTokenSuspend: invalid ratio '%s', expected more than 0 up to 1",
                                ratio);
        }
        repudiator_token.suspendRatio = r;
    }

    if (minRequests != NULL) {
        errno = 0;
        const long n = strtol(minRequests, &endptr, 10);
        if (errno || *endptr != '\0' || n < 1 || n > 1000000) {
            return apr_psprintf(cmd->pool, "RepudiatorTokenSuspend: invalid minimum responses '%s'", minRequests);
        }
        repudiator_token.suspendMinRequests = n;
    }

    return NULL;
}

static const char *setTokenSuspendStatus(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }

    // The first configured code replaces the defaults
    if (!repudiator_token.suspendStatusSet) {
        repudiator_token.suspendStatusSet = 1;
        repudiator_token.numSuspendStatus = 0;
    }

    char *endptr;
    errno = 0;
    const long status = strtol(value, &endptr, 10);
    if (errno || *endptr != '\0' || status < 100 || status > 599) {
        return apr_psprintf(cmd->pool, "RepudiatorTokenSuspendStatus: invalid status code '%s'", value);
    }
    if (repudiator_token.numSuspendStatus >= TOKEN_MAX_SUSPEND_STATUS) {
        return apr_psprintf(cmd->pool, "RepudiatorTokenSuspendStatus: at most %d status codes",
                            TOKEN_MAX_SUSPEND_STATUS);
    }
    if (!suspendStatusCounts((int) status)) {
        repudiator_token.suspendStatus[repudiator_token.numSuspendStatus++] = (int) status;
    }

    return NULL;
}

static const char *setTokenInvalidReputation(cmd_parms *cmd, __attribute__((unused)) void *dconfig,
                                             const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);
    return setPenalty(cmd, value, &cfg->tokenInvalidReputation, REP_SET_TOKEN_INVALID_REPUTATION);
}

static const char *setTokenStatusDamp(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    repudiator_config_t *cfg = ap_get_module_config(cmd->server->module_config, &repudiator_module);

    char *endptr;
    errno = 0;
    const double d = strtod(value, &endptr);
    if (errno || *endptr != '\0' || !(d >= 0.0 && d <= 1.0)) {
        return apr_psprintf(cmd->pool, "RepudiatorTokenStatusDamp: invalid value '%s', expected 0 to 1", value);
    }
    cfg->tokenStatusDamp = d;
    cfg->set |= REP_SET_TOKEN_STATUS_DAMP;

    return NULL;
}
