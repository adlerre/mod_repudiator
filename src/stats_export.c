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

// Export of request and connection events to a statistics server (RepudiatorStatsServer).
//
// The request path never does network I/O: after a response was sent (log_transaction), the children put one event per
// request into a lock-free ring in shared memory (the event ring); the connection level checks add an event per
// rejected or penalized connection. repudiatord drains the ring, formats the events as JSON lines (ndjson) and sends
// them over a non-blocking TCP connection. If the server is slow or gone, the events wait in a bounded send buffer; once
// it is three quarters full, OK and POW events are discarded first, and once it is full the ring fills up and the
// children drop new events. Every loss is counted.
//
// Included by mod_repudiator.c before repudiatord.c; uses the types and functions of both.

#include <sys/socket.h>

// repudiatord.c
static int daemonAlive(time_t now);

static const char *parsePeerAddress(cmd_parms *cmd, const char *value, apr_sockaddr_t **out);

static const char *parsePeerLong(cmd_parms *cmd, const char *value, long min, long max, long *out);

#define STATS_DEFAULT_BUFFER        16384             // events in the ring
#define STATS_MIN_BUFFER            1024
#define STATS_MAX_BUFFER            1048576
#define STATS_SEND_BUFFER           (4 * 1024 * 1024) // bytes of formatted events waiting to be sent
#define STATS_HIGH_WATER            (STATS_SEND_BUFFER / 4 * 3)
#define STATS_LINE_MAX              8192              // longest formatted event, escaping included
#define STATS_DRAIN_INTERVAL        100               // milliseconds between two drains of the ring
#define STATS_BACKOFF_MIN           1                 // seconds before reconnecting, doubled up to the maximum
#define STATS_BACKOFF_MAX           60
#define STATS_CONNECT_TIMEOUT       5                 // seconds
#define STATS_STUCK_TIMEOUT         2                 // seconds before an unpublished slot is skipped
#define STATS_STABLE_AFTER          30                // seconds a connection must last to reset the backoff
#define STATS_HEARTBEAT             30                // seconds without a batch before an empty one is sent

#define STATS_IP_SIZE               48
#define STATS_LOCAL_SIZE            56
#define STATS_METHOD_SIZE           16
#define STATS_HOST_SIZE             64
#define STATS_BACKEND_SIZE          96
#define STATS_URI_SIZE              256
#define STATS_UA_SIZE               256

#define STATS_DECISION_KEY          "repudiator-stats-decision"

// Kind of an event
enum {
    STATS_KIND_REQUEST = 1,
    STATS_KIND_CONNECTION,
};

// What the module did with a request or connection
enum {
    STATS_STATE_OK = 0,
    STATS_STATE_WARN,
    STATS_STATE_BLOCK,
    STATS_STATE_POW,       // sent to the POW challenge, or a request of the challenge itself
    STATS_STATE_LIMIT,     // 429: token limit exceeded, or a token or WebDAV client in the POW range
    STATS_STATE_REJECT,    // connection: closed early (RepudiatorEarlyReject)
    STATS_STATE_CONNLIMIT, // connection: too many connections of the IP (RepudiatorMaxConnsPerIP)
    STATS_STATE_SLOW,      // connection: request header or body timed out (RepudiatorSlowReputation)
};

static const char *const stats_state_names[] = {"OK", "WARN", "BLOCK", "POW", "429", "REJECT", "CONNLIMIT", "SLOW"};

#define STATS_FLAG_TOKEN            0x01 // valid token
#define STATS_FLAG_POW_PASSED       0x02 // reputation in the POW range, but the client passed the challenge
#define STATS_FLAG_POW_SOLVED       0x04 // the challenge was solved with this request
#define STATS_FLAG_POW_FAILED       0x08 // a solution was sent, but the client information was rejected
#define STATS_FLAG_EMERGENCY        0x10 // the emergency mode was active

// How the client IP is exported
enum {
    STATS_ANONYMIZE_OFF = 0,
    STATS_ANONYMIZE_TRUNCATE, // IPv4 to /24, IPv6 to /48
    STATS_ANONYMIZE_HMAC,     // HMAC-SHA256 of the address, the first 16 bytes as hex
};

#define STATS_MIN_SECRET            32
#define STATS_HMAC_BYTES            16

// --------------------------------------------------------------------------------------------------------------------
// Configuration (global only, reset in pre_config)
// --------------------------------------------------------------------------------------------------------------------

typedef struct {
    apr_sockaddr_t *server;
    const char *serverName;
    double sample;    // share of OK requests that are exported
    double samplePOW; // share of POW requests that are exported
    long buffer;      // events in the ring
    int query;        // export the query string of the URI
    int anonymize;    // STATS_ANONYMIZE_*
    const char *anonymizeSecret;
    const char *secret; // key of the node at repudiator-statd: signed batches instead of plain JSON lines
} stats_config_t;

static stats_config_t repudiator_stats;

static void resetStatsConfig(void) {
    memset(&repudiator_stats, 0, sizeof(repudiator_stats));
    repudiator_stats.sample = 1.0;
    repudiator_stats.samplePOW = 1.0;
    repudiator_stats.buffer = STATS_DEFAULT_BUFFER;
}

static int exportEnabled(void) {
    return repudiator_stats.server != NULL;
}

// --------------------------------------------------------------------------------------------------------------------
// Shared state: counters and event ring
// --------------------------------------------------------------------------------------------------------------------

// One event; the strings are truncated and NUL terminated
typedef struct {
    apr_time_t time;     // start of the request or connection
    apr_time_t duration; // microseconds until the response was sent
    double reputation;
    double abuse;
    double sample;          // share of the events of this kind that were exported (0: not sampled)
    uint64_t bytesSent;
    uint64_t requestLength; // Content-Length of the request
    uint32_t asn;
    uint16_t status;
    uint8_t kind;
    uint8_t state;
    uint8_t flags;
    uint8_t hasReputation;
    char country[COUNTRY_CODE_SIZE];
    char ip[STATS_IP_SIZE];
    char local[STATS_LOCAL_SIZE];
    char method[STATS_METHOD_SIZE];
    char token[TOKEN_MAX_ID + 1];
    char vhost[STATS_HOST_SIZE];
    char host[STATS_HOST_SIZE];
    char backend[STATS_BACKEND_SIZE];
    char uri[STATS_URI_SIZE];
    char ua[STATS_UA_SIZE];
} stats_event_t;

// Written by the daemon, read by the statistics handler
typedef struct {
    uint32_t connected;
    uint64_t eventsSent;
    uint64_t eventsDiscarded; // dropped from the send buffer (it was full, or a line was cut by a lost connection)
    uint64_t connects;
    uint64_t connectErrors;
    uint64_t sendErrors;
} stats_hdr_t;

static stats_hdr_t *repudiator_stats_hdr = NULL;

static apr_size_t statsHdrBytes(void) {
    return APR_ALIGN(sizeof(stats_hdr_t), SHM_TABLE_ALIGN);
}

static size_t statsRingCapacity(void) {
    return shmRingCapacity((size_t) repudiator_stats.buffer);
}

// Bytes of the shared memory needed for the export, 0 if it is disabled or on overflow
static apr_size_t statsStateBytes(void) {
    if (!exportEnabled()) {
        return 0;
    }

    const apr_size_t ring = shmRingBytes(statsRingCapacity(), sizeof(stats_event_t));
    return ring == 0 ? 0 : statsHdrBytes() + ring;
}

// Lays out the counters and the event ring at base (statsStateBytes() bytes)
static void statsStateInit(char *base) {
    repudiator_stats_hdr = (stats_hdr_t *) base;
    memset(repudiator_stats_hdr, 0, sizeof(stats_hdr_t));
    shmRingInit(&repudiator_state.events, base + statsHdrBytes(), statsRingCapacity(), sizeof(stats_event_t));
}

// --------------------------------------------------------------------------------------------------------------------
// Capture (children)
// --------------------------------------------------------------------------------------------------------------------

// What the access checker or the POW challenge decided about a request; kept in the request pool until
// log_transaction
typedef struct {
    int state;
    unsigned int flags;
    int hasReputation;
    double reputation;
    double abuse;
    int located; // asn and country are set
    uint32_t asn;
    char country[COUNTRY_CODE_SIZE];
} stats_decision_t;

// Copies src into dst (size bytes), truncated without cutting a UTF-8 sequence; stops at stop if it is not '\0'
static void statsCopy(char *dst, const size_t size, const char *src, const char stop) {
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }

    size_t n = 0;
    while (n < size - 1 && src[n] != '\0' && src[n] != stop) {
        n++;
    }
    // Truncated in the middle of a sequence: drop its lead and continuation bytes
    if (n == size - 1 && src[n] != '\0' && src[n] != stop) {
        while (n > 0 && ((unsigned char) src[n] & 0xc0) == 0x80) {
            n--;
        }
    }

    memcpy(dst, src, n);
    dst[n] = '\0';
}

// Notes the decision about the request r for its event. req is the snapshot of the client (NULL if the request was not
// evaluated); asn and country are taken if located.
static void statsDecide(request_rec *r, const int state, const unsigned int flags, const req_node_t *req,
                        const int located, const uint32_t asn, const char *country) {
    if (!exportEnabled()) {
        return;
    }

    stats_decision_t *d = apr_pcalloc(r->pool, sizeof(*d));
    d->state = state;
    d->flags = flags | (emergencyActive() ? STATS_FLAG_EMERGENCY : 0);
    if (req != NULL) {
        d->hasReputation = 1;
        d->reputation = req->reputation;
        d->abuse = req->abuseReputation;
    }
    d->located = located;
    d->asn = asn;
    statsCopy(d->country, sizeof(d->country), country, '\0');

    apr_pool_userdata_setn(d, STATS_DECISION_KEY, NULL, r->pool);
}

// Share of the requests of this state that are exported: OK and POW requests are sampled, all others are always
// exported
static double statsSampleRate(const int state, const double abuse) {
    if (state == STATS_STATE_OK && abuse == 0.0) {
        return repudiator_stats.sample;
    }
    if (state == STATS_STATE_POW) {
        return repudiator_stats.samplePOW;
    }
    return 1.0;
}

// "addr:port" of the local end of c, IPv6 in brackets
static void statsLocal(const conn_rec *c, char *dst, const size_t size) {
    const unsigned int port = c->local_addr != NULL ? c->local_addr->port : 0;
    if (c->local_ip == NULL) {
        dst[0] = '\0';
    } else if (strchr(c->local_ip, ':') != NULL) {
        snprintf(dst, size, "[%s]:%u", c->local_ip, port);
    } else {
        snprintf(dst, size, "%s:%u", c->local_ip, port);
    }
}

// The backend of a proxied request: the balancer member that served it, or "scheme://host:port" of the proxy target
static void statsBackend(const request_rec *r, char *dst, const size_t size) {
    dst[0] = '\0';

    for (const request_rec *x = r; x != NULL; x = x->next) {
        const char *worker = apr_table_get(x->subprocess_env, "BALANCER_WORKER_NAME");
        if (worker != NULL) {
            statsCopy(dst, size, worker, '\0');
            return;
        }
    }

    for (const request_rec *x = r; x != NULL; x = x->next) {
        const char *target = NULL;
        if (x->filename != NULL && strncmp(x->filename, "proxy:", 6) == 0) {
            target = x->filename + 6;
        } else if (x->handler != NULL && strncmp(x->handler, "proxy:", 6) == 0) {
            target = x->handler + 6;
        }
        if (target == NULL) {
            continue;
        }

        // Up to the path: "scheme://host:port"
        const char *authority = strstr(target, "://");
        const char *end = authority != NULL ? strchr(authority + 3, '/') : NULL;
        const size_t len = end != NULL ? (size_t) (end - target) : strlen(target);
        statsCopy(dst, len + 1 < size ? len + 1 : size, target, '\0');
        return;
    }
}

// Fills asn and country of ev for the client address ip, with the databases of cfg
static void statsLocate(apr_pool_t *p, const repudiator_config_t *cfg, const char *ip, stats_event_t *ev) {
    ip_node_t addr;
    if (cfg == NULL || convertAddress(ip, &addr) != 0) {
        return;
    }
    ev->asn = lookupIPInfo(cfg->mmdbASN, &addr);
    statsCopy(ev->country, sizeof(ev->country), lookupCountryInfo(p, cfg->mmdbCountry, &addr), '\0');
}

static void statsPush(const stats_event_t *ev) {
    if (repudiator_state.events.hdr != NULL) {
        shmRingPush(&repudiator_state.events, ev, sizeof(*ev));
    }
}

// log_transaction: exports the event of a request the module evaluated (or that was part of the POW challenge)
static int statsLogTransaction(request_rec *r) {
    if (!exportEnabled() || r->main != NULL) {
        return DECLINED;
    }

    const stats_decision_t *d = NULL;
    apr_pool_userdata_get((void **) &d, STATS_DECISION_KEY, r->pool);
    if (d == NULL) {
        return DECLINED;
    }
    const double rate = statsSampleRate(d->state, d->abuse);
    if (rate <= 0.0 || (rate < 1.0 && (double) rand() >= rate * ((double) RAND_MAX + 1.0))) {
        return DECLINED;
    }

    const request_rec *last = r;
    while (last->next != NULL) {
        last = last->next;
    }

    stats_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = STATS_KIND_REQUEST;
    ev.state = (uint8_t) d->state;
    ev.flags = (uint8_t) d->flags;
    ev.time = r->request_time;
    const apr_time_t now = apr_time_now();
    ev.duration = now > r->request_time ? now - r->request_time : 0;
    ev.hasReputation = (uint8_t) d->hasReputation;
    ev.reputation = d->reputation;
    ev.abuse = d->abuse;
    ev.sample = rate;
    ev.status = (uint16_t) (last->status > 0 && last->status <= UINT16_MAX ? last->status : 0);
    ev.bytesSent = last->bytes_sent > 0 ? (uint64_t) last->bytes_sent : 0;

    const char *length = apr_table_get(r->headers_in, "Content-Length");
    apr_off_t requestLength;
    if (length != NULL && apr_strtoff(&requestLength, length, NULL, 10) == APR_SUCCESS && requestLength > 0) {
        ev.requestLength = (uint64_t) requestLength;
    }

    const char *ip = getClientIp(r);
    statsCopy(ev.ip, sizeof(ev.ip), ip, '\0');
    if (d->located) {
        ev.asn = d->asn;
        memcpy(ev.country, d->country, sizeof(ev.country));
    } else {
        statsLocate(r->pool, ap_get_module_config(r->server->module_config, &repudiator_module), ip, &ev);
    }

    statsCopy(ev.token, sizeof(ev.token), apr_table_get(r->notes, NOTE_TOKEN), '\0');
    statsCopy(ev.vhost, sizeof(ev.vhost), r->server->server_hostname, '\0');
    statsCopy(ev.host, sizeof(ev.host), apr_table_get(r->headers_in, "Host"), '\0');
    statsLocal(r->connection, ev.local, sizeof(ev.local));
    // mod_proxy picks the target before the access checker runs: a rejected request never reached it
    if (d->state == STATS_STATE_OK) {
        statsBackend(r, ev.backend, sizeof(ev.backend));
    }
    statsCopy(ev.method, sizeof(ev.method), r->method, '\0');
    // The path as the client sent it, the query string only with RepudiatorStatsQuery On
    statsCopy(ev.uri, sizeof(ev.uri), r->unparsed_uri, repudiator_stats.query ? '\0' : '?');
    statsCopy(ev.ua, sizeof(ev.ua), apr_table_get(r->headers_in, "User-Agent"), '\0');

    statsPush(&ev);

    return DECLINED;
}

// Exports an event of the connection level checks (always, not sampled). abuse is the penalty it caused.
static void statsConnectionEvent(const conn_rec *c, const int state, const double abuse) {
    if (!exportEnabled()) {
        return;
    }

    stats_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = STATS_KIND_CONNECTION;
    ev.state = (uint8_t) state;
    ev.flags = emergencyActive() ? STATS_FLAG_EMERGENCY : 0;
    ev.time = apr_time_now();
    ev.abuse = abuse;

    statsCopy(ev.ip, sizeof(ev.ip), c->client_ip, '\0');
    statsLocate(c->pool, ap_get_module_config(c->base_server->module_config, &repudiator_module), c->client_ip, &ev);
    statsCopy(ev.vhost, sizeof(ev.vhost), c->base_server->server_hostname, '\0');
    statsLocal(c, ev.local, sizeof(ev.local));

    statsPush(&ev);
}

// --------------------------------------------------------------------------------------------------------------------
// Formatting (daemon)
// --------------------------------------------------------------------------------------------------------------------

typedef struct {
    char *p;
    size_t left;
    int overflow;
} stats_writer_t;

static void statsPut(stats_writer_t *w, const char *s, const size_t len) {
    if (w->overflow || len > w->left) {
        w->overflow = 1;
        return;
    }
    memcpy(w->p, s, len);
    w->p += len;
    w->left -= len;
}

static void statsPrintf(stats_writer_t *w, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void statsPrintf(stats_writer_t *w, const char *fmt, ...) {
    if (w->overflow) {
        return;
    }

    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(w->p, w->left, fmt, ap);
    va_end(ap);

    if (n < 0 || (size_t) n >= w->left) {
        w->overflow = 1;
        return;
    }
    w->p += n;
    w->left -= (size_t) n;
}

// Length of the valid UTF-8 sequence at s, 0 if it is invalid (overlong forms and surrogates included)
static size_t statsUtf8Length(const unsigned char *s) {
    if (s[0] >= 0xc2 && s[0] <= 0xdf) {
        return (s[1] & 0xc0) == 0x80 ? 2 : 0;
    }
    if (s[0] >= 0xe0 && s[0] <= 0xef) {
        if ((s[1] & 0xc0) != 0x80 || (s[2] & 0xc0) != 0x80
            || (s[0] == 0xe0 && s[1] < 0xa0) || (s[0] == 0xed && s[1] >= 0xa0)) {
            return 0;
        }
        return 3;
    }
    if (s[0] >= 0xf0 && s[0] <= 0xf4) {
        if ((s[1] & 0xc0) != 0x80 || (s[2] & 0xc0) != 0x80 || (s[3] & 0xc0) != 0x80
            || (s[0] == 0xf0 && s[1] < 0x90) || (s[0] == 0xf4 && s[1] >= 0x90)) {
            return 0;
        }
        return 4;
    }
    return 0;
}

// Writes str as a JSON string; invalid UTF-8 becomes U+FFFD, so the line stays valid JSON for every collector
static void statsPutString(stats_writer_t *w, const char *str) {
    static const char hex[] = "0123456789abcdef";

    statsPut(w, "\"", 1);
    for (const unsigned char *c = (const unsigned char *) str; *c != '\0';) {
        if (*c >= 0x80) {
            const size_t len = statsUtf8Length(c);
            if (len == 0) {
                statsPut(w, "\\ufffd", 6);
                c++;
            } else {
                statsPut(w, (const char *) c, len);
                c += len;
            }
            continue;
        }

        switch (*c) {
            case '"': statsPut(w, "\\\"", 2); break;
            case '\\': statsPut(w, "\\\\", 2); break;
            case '\n': statsPut(w, "\\n", 2); break;
            case '\r': statsPut(w, "\\r", 2); break;
            case '\t': statsPut(w, "\\t", 2); break;
            default:
                if (*c < 0x20 || *c == 0x7f) {
                    const char esc[6] = {'\\', 'u', '0', '0', hex[*c >> 4], hex[*c & 0x0f]};
                    statsPut(w, esc, sizeof(esc));
                } else {
                    statsPut(w, (const char *) c, 1);
                }
        }
        c++;
    }
    statsPut(w, "\"", 1);
}

// Writes ", "name": "value"", or null for an empty value
static void statsPutField(stats_writer_t *w, const char *name, const char *value) {
    statsPrintf(w, ", \"%s\": ", name);
    if (value[0] == '\0') {
        statsPut(w, "null", 4);
    } else {
        statsPutString(w, value);
    }
}

// Formats ev as one JSON line into buf; returns its length, 0 if it doesn't fit
// Writes the client IP as configured by RepudiatorStatsAnonymize. An address that can't be parsed is left empty when
// anonymizing, so it is exported as null.
static void statsAnonymizeIp(const char *ip, char *out, const size_t size) {
    if (repudiator_stats.anonymize == STATS_ANONYMIZE_OFF) {
        statsCopy(out, size, ip, '\0');
        return;
    }

    out[0] = '\0';
    unsigned char addr[16];
    int family;
    size_t len;
    if (inet_pton(AF_INET, ip, addr) == 1) {
        family = AF_INET;
        len = 4;
    } else if (inet_pton(AF_INET6, ip, addr) == 1) {
        static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (memcmp(addr, mapped, sizeof(mapped)) == 0) {
            // IPv4-mapped: treated like the IPv4 address
            memmove(addr, addr + 12, 4);
            family = AF_INET;
            len = 4;
        } else {
            family = AF_INET6;
            len = 16;
        }
    } else {
        return;
    }

    if (repudiator_stats.anonymize == STATS_ANONYMIZE_TRUNCATE) {
        memset(addr + (family == AF_INET ? 3 : 6), 0, family == AF_INET ? 1 : 10);
        if (inet_ntop(family, addr, out, (socklen_t) size) == NULL) {
            out[0] = '\0';
        }
        return;
    }

    unsigned char mac[32];
    hmacSha256((const unsigned char *) repudiator_stats.anonymizeSecret, strlen(repudiator_stats.anonymizeSecret),
               addr, len, mac);
    if (size > STATS_HMAC_BYTES * 2) {
        hexEncode(mac, STATS_HMAC_BYTES, out);
    }
}

static size_t statsFormat(const stats_event_t *ev, const char *node, char *buf, const size_t size) {
    stats_writer_t w = {buf, size, 0};
    char ip[INET6_ADDRSTRLEN > STATS_HMAC_BYTES * 2 + 1 ? INET6_ADDRSTRLEN : STATS_HMAC_BYTES * 2 + 1];
    statsAnonymizeIp(ev->ip, ip, sizeof(ip));

    apr_time_exp_t tm;
    apr_time_exp_gmt(&tm, ev->time);
    statsPrintf(&w, "{\"time\": \"%04d-%02d-%02dT%02d:%02d:%02d.%06dZ\"", tm.tm_year + 1900, tm.tm_mon + 1,
                tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, tm.tm_usec);
    statsPutField(&w, "node", node);
    statsPutField(&w, "kind", ev->kind == STATS_KIND_CONNECTION ? "connection" : "request");
    statsPutField(&w, "state", ev->state < sizeof(stats_state_names) / sizeof(stats_state_names[0])
                                   ? stats_state_names[ev->state]
                                   : "");
    statsPutField(&w, "ip", ip);
    statsPrintf(&w, ", \"asn\": %u", (unsigned int) ev->asn);
    statsPutField(&w, "country", ev->country);
    statsPutField(&w, "vhost", ev->vhost);
    statsPutField(&w, "local", ev->local);

    if (ev->kind == STATS_KIND_REQUEST) {
        statsPutField(&w, "host", ev->host);
        statsPutField(&w, "token", ev->token);
        statsPutField(&w, "backend", ev->backend);
        statsPutField(&w, "method", ev->method);
        statsPutField(&w, "uri", ev->uri);
        statsPutField(&w, "ua", ev->ua);
        statsPrintf(&w, ", \"status\": %u, \"duration\": %.6f, \"bytesSent\": %lu, \"requestLength\": %lu",
                    (unsigned int) ev->status, (double) ev->duration / (double) APR_USEC_PER_SEC,
                    (unsigned long) ev->bytesSent, (unsigned long) ev->requestLength);
        if (ev->hasReputation) {
            statsPrintf(&w, ", \"reputation\": %.2f", ev->reputation);
        } else {
            statsPut(&w, ", \"reputation\": null", 20);
        }
    }

    statsPrintf(&w, ", \"abuse\": %.2f", ev->abuse);
    // Lets the receiver scale the sampled requests up
    if (ev->sample > 0.0 && ev->sample < 1.0) {
        statsPrintf(&w, ", \"sample\": %.6g", ev->sample);
    }

    if (ev->flags != 0) {
        statsPut(&w, ", \"flags\": [", 12);
        const char *sep = "";
        static const struct {
            uint8_t flag;
            const char *name;
        } names[] = {
            {STATS_FLAG_TOKEN, "token"}, {STATS_FLAG_POW_PASSED, "powPassed"}, {STATS_FLAG_POW_SOLVED, "powSolved"},
            {STATS_FLAG_POW_FAILED, "powFailed"}, {STATS_FLAG_EMERGENCY, "emergency"},
        };
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
            if (ev->flags & names[i].flag) {
                statsPrintf(&w, "%s\"%s\"", sep, names[i].name);
                sep = ", ";
            }
        }
        statsPut(&w, "]", 1);
    }

    statsPut(&w, "}\n", 2);

    return w.overflow ? 0 : size - w.left;
}

// --------------------------------------------------------------------------------------------------------------------
// Sending (daemon)
// --------------------------------------------------------------------------------------------------------------------

typedef struct {
    apr_pool_t *pool;
    server_rec *server;
    const char *node;
    apr_socket_t *sock;
    int connecting;
    int connected;
    apr_time_t connectStarted;
    apr_time_t connectedSince;
    int stable; // the connection lasted STATS_STABLE_AFTER: the server accepts it
    apr_time_t lastBatch; // signed batches: when the last one was sealed (0: send a heartbeat now)
    apr_time_t nextConnect;
    apr_interval_time_t backoff;
    int failureLogged;
    // Formatted events: buf[off, len) waits to be sent
    char *buf;
    size_t off;
    size_t len;
    // Signed batches: buf[batchStart, ...) is the first batch not sent completely
    size_t batchStart;
    size_t nodeLen;
    uint64_t epoch;
    uint64_t seq;
    // Ring slot claimed but not published
    uint64_t stuckPos;
    time_t stuckSince;
} stats_daemon_t;

static stats_daemon_t repudiator_statsd;

static void statsDaemonInit(apr_pool_t *pool, server_rec *s) {
    memset(&repudiator_statsd, 0, sizeof(repudiator_statsd));
    repudiator_statsd.pool = pool;
    repudiator_statsd.server = s;
    repudiator_statsd.buf = apr_palloc(pool, STATS_SEND_BUFFER);
    repudiator_statsd.backoff = apr_time_from_sec(STATS_BACKOFF_MIN);

    char hostname[APRMAXHOSTLEN + 1];
    repudiator_statsd.node = apr_gethostname(hostname, sizeof(hostname), pool) == APR_SUCCESS && hostname[0] != '\0'
                                 ? apr_pstrndup(pool, hostname, STATS_BATCH_MAX_NODE)
                                 : "unknown";
    repudiator_statsd.nodeLen = strlen(repudiator_statsd.node);
    repudiator_statsd.epoch = (uint64_t) apr_time_now();
}

// Events that are discarded first when the send buffer fills up
static int statsDiscardable(const stats_event_t *ev) {
    return ev->kind == STATS_KIND_REQUEST && ev->abuse == 0.0
           && (ev->state == STATS_STATE_OK || ev->state == STATS_STATE_POW);
}

// Formats events of the ring into buf[len, limit). Returns the last result of shmRingPop: 1 if it stopped because the
// space ran out, 0 if the ring is empty, -1 if the next slot is not published yet.
static int statsFill(stats_daemon_t *d, const size_t limit, uint32_t *count) {
    stats_event_t ev;
    int rc = 1;
    while (limit - d->len >= STATS_LINE_MAX) {
        if ((rc = shmRingPop(&repudiator_state.events, &ev)) != 1) {
            break;
        }
        if (d->len >= STATS_HIGH_WATER && statsDiscardable(&ev)) {
            repudiator_stats_hdr->eventsDiscarded++;
            continue;
        }
        const size_t n = statsFormat(&ev, d->node, d->buf + d->len, limit - d->len);
        if (n == 0) {
            repudiator_stats_hdr->eventsDiscarded++;
            continue;
        }
        d->len += n;
        ++*count;
    }
    return rc;
}

// Writes header and node of the batch at buf[start] whose payload ends at len, and signs it
static void statsSealBatch(stats_daemon_t *d, const size_t start, const uint32_t count) {
    const size_t payload = start + STATS_BATCH_HEADER + d->nodeLen;
    const stats_batch_t b = {d->epoch, ++d->seq, count, (uint32_t) (d->len - payload), (uint16_t) d->nodeLen};
    unsigned char *p = (unsigned char *) d->buf + start;
    batchWriteHeader(p, &b);
    memcpy(p + STATS_BATCH_HEADER, d->node, d->nodeLen);
    batchSign(p, &b, repudiator_stats.secret);
    d->len += STATS_BATCH_MAC;
    d->lastBatch = apr_time_now();
}

// An empty batch right after connecting and after STATS_HEARTBEAT without one: it authenticates the connection at once
// and shows the server that the node is alive
static void statsHeartbeat(stats_daemon_t *d, const apr_time_t now) {
    if (repudiator_stats.secret == NULL || !d->connected
        || (d->lastBatch != 0 && now - d->lastBatch < apr_time_from_sec(STATS_HEARTBEAT))
        || STATS_SEND_BUFFER - d->len < STATS_BATCH_HEADER + d->nodeLen + STATS_BATCH_MAC) {
        return;
    }
    const size_t start = d->len;
    d->len += STATS_BATCH_HEADER + d->nodeLen;
    statsSealBatch(d, start, 0);
}

// Fills batches with the events of the ring and signs them
static int statsFillBatches(stats_daemon_t *d) {
    const size_t overhead = STATS_BATCH_HEADER + d->nodeLen + STATS_BATCH_MAC;
    int rc = 1;
    while (STATS_SEND_BUFFER - d->len >= overhead + STATS_LINE_MAX) {
        const size_t start = d->len;
        const size_t payload = start + STATS_BATCH_HEADER + d->nodeLen;
        size_t limit = STATS_SEND_BUFFER - STATS_BATCH_MAC;
        if (limit - payload > STATS_BATCH_MAX_PAYLOAD) {
            limit = payload + STATS_BATCH_MAX_PAYLOAD;
        }

        d->len = payload;
        uint32_t count = 0;
        rc = statsFill(d, limit, &count);
        if (count == 0) {
            d->len = start;
            break;
        }

        statsSealBatch(d, start, count);

        if (rc != 1) {
            break;
        }
    }
    return rc;
}

// Moves the events of the ring into the send buffer
static void statsDrain(stats_daemon_t *d, const time_t now) {
    // Keep the batch that is being sent: its header is needed to skip it on a lost connection
    const size_t keep = repudiator_stats.secret != NULL ? d->batchStart : d->off;
    if (keep > 0) {
        memmove(d->buf, d->buf + keep, d->len - keep);
        d->len -= keep;
        d->off -= keep;
        d->batchStart = 0;
    }

    uint32_t count = 0;
    const int rc = repudiator_stats.secret != NULL ? statsFillBatches(d) : statsFill(d, STATS_SEND_BUFFER, &count);

    // A producer that claimed a slot and never published it (it died) blocks the ring: skip the slot after a while
    if (rc == -1) {
        const uint64_t head = shmRingHead(&repudiator_state.events);
        if (d->stuckSince == 0 || d->stuckPos != head) {
            d->stuckPos = head;
            d->stuckSince = now;
        } else if (now - d->stuckSince >= STATS_STUCK_TIMEOUT) {
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, d->server, "repudiatord: skipping an unpublished event slot");
            shmRingSkip(&repudiator_state.events);
            d->stuckSince = 0;
        }
    } else {
        d->stuckSince = 0;
    }
}

static void statsLogFailure(stats_daemon_t *d, const apr_status_t rv, const char *what) {
    if (!d->failureLogged) {
        d->failureLogged = 1;
        ap_log_error(APLOG_MARK, APLOG_WARNING, rv, d->server, "repudiatord: %s stats server %s", what,
                     repudiator_stats.serverName);
    }
}

// Closes the connection and schedules the next attempt
static void statsDisconnect(stats_daemon_t *d, const apr_time_t now) {
    if (d->sock != NULL) {
        apr_socket_close(d->sock);
        d->sock = NULL;
    }
    d->connecting = 0;
    d->connected = 0;
    d->stable = 0;
    repudiator_stats_hdr->connected = 0;

    d->nextConnect = now + d->backoff;
    d->backoff = d->backoff * 2 > apr_time_from_sec(STATS_BACKOFF_MAX)
                     ? apr_time_from_sec(STATS_BACKOFF_MAX)
                     : d->backoff * 2;

    // A batch or line cut by the lost connection is not sent again: the server would get a broken one
    if (repudiator_stats.secret != NULL) {
        if (d->off > d->batchStart) {
            stats_batch_t b;
            batchReadHeader((const unsigned char *) d->buf + d->batchStart, &b);
            d->batchStart += batchLength(&b);
            d->off = d->batchStart;
            repudiator_stats_hdr->eventsDiscarded += b.count;
        }
    } else if (d->off > 0 && d->buf[d->off - 1] != '\n') {
        const char *nl = memchr(d->buf + d->off, '\n', d->len - d->off);
        d->off = nl != NULL ? (size_t) (nl - d->buf) + 1 : d->len;
        repudiator_stats_hdr->eventsDiscarded++;
    }
}

// The backoff is reset only once the connection lasted a while: a server that accepts the connection and closes it at
// once (it rejects the node) is retried with a growing backoff, and the failure is logged once
static void statsConnected(stats_daemon_t *d, const apr_time_t now) {
    d->connecting = 0;
    d->connected = 1;
    d->connectedSince = now;
    d->lastBatch = 0;
    repudiator_stats_hdr->connected = 1;
    repudiator_stats_hdr->connects++;
}

static void statsCheckStable(stats_daemon_t *d, const apr_time_t now) {
    if (!d->connected || d->stable || now - d->connectedSince < apr_time_from_sec(STATS_STABLE_AFTER)) {
        return;
    }
    d->stable = 1;
    d->backoff = apr_time_from_sec(STATS_BACKOFF_MIN);
    if (d->failureLogged) {
        d->failureLogged = 0;
        ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, d->server, "repudiatord: connected to stats server %s",
                     repudiator_stats.serverName);
    }
}

// Starts a non-blocking connect to the stats server
static void statsConnect(stats_daemon_t *d, const apr_time_t now) {
    const apr_sockaddr_t *sa = repudiator_stats.server;

    apr_status_t rv = apr_socket_create(&d->sock, sa->family, SOCK_STREAM, APR_PROTO_TCP, d->pool);
    if (rv == APR_SUCCESS) {
        apr_socket_timeout_set(d->sock, 0);
        rv = apr_socket_connect(d->sock, (apr_sockaddr_t *) sa);
    }

    if (rv == APR_SUCCESS) {
        statsConnected(d, now);
    } else if (APR_STATUS_IS_EINPROGRESS(rv) || APR_STATUS_IS_EAGAIN(rv)) {
        d->connecting = 1;
        d->connectStarted = now;
    } else {
        repudiator_stats_hdr->connectErrors++;
        statsLogFailure(d, rv, "couldn't connect to");
        statsDisconnect(d, now);
    }
}

// Result of a non-blocking connect once the socket is writable
static void statsFinishConnect(stats_daemon_t *d, const apr_time_t now) {
    apr_os_sock_t fd;
    int err = 0;
    socklen_t len = sizeof(err);
    if (apr_os_sock_get(&fd, d->sock) != APR_SUCCESS || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0) {
        err = errno;
    }

    if (err == 0) {
        statsConnected(d, now);
    } else {
        repudiator_stats_hdr->connectErrors++;
        statsLogFailure(d, APR_FROM_OS_ERROR(err), "couldn't connect to");
        statsDisconnect(d, now);
    }
}

static void statsSend(stats_daemon_t *d, const apr_time_t now) {
    while (d->off < d->len) {
        apr_size_t n = d->len - d->off;
        const apr_status_t rv = apr_socket_send(d->sock, d->buf + d->off, &n);

        if (repudiator_stats.secret != NULL) {
            d->off += n;
            // Batches completed by this chunk
            stats_batch_t b;
            while (d->batchStart < d->off) {
                batchReadHeader((const unsigned char *) d->buf + d->batchStart, &b);
                if (d->batchStart + batchLength(&b) > d->off) {
                    break;
                }
                d->batchStart += batchLength(&b);
                repudiator_stats_hdr->eventsSent += b.count;
            }
        } else {
            // Events completed by this chunk
            for (const char *p = d->buf + d->off, *end = p + n; (p = memchr(p, '\n', (size_t) (end - p))) != NULL;
                 ++p) {
                repudiator_stats_hdr->eventsSent++;
            }
            d->off += n;
        }

        if (rv == APR_SUCCESS) {
            continue;
        }
        if (!APR_STATUS_IS_EAGAIN(rv)) {
            repudiator_stats_hdr->sendErrors++;
            statsLogFailure(d, rv, "lost the connection to");
            statsDisconnect(d, now);
        }
        return;
    }

    d->off = 0;
    d->len = 0;
    d->batchStart = 0;
}

// The server sends nothing: readable means it closed the connection (or reset it)
static void statsCheckClosed(stats_daemon_t *d, const apr_time_t now) {
    char discard[256];
    for (;;) {
        apr_size_t n = sizeof(discard);
        const apr_status_t rv = apr_socket_recv(d->sock, discard, &n);
        if (rv == APR_SUCCESS && n > 0) {
            continue;
        }
        if (APR_STATUS_IS_EAGAIN(rv)) {
            return;
        }
        statsLogFailure(d, rv == APR_SUCCESS ? APR_EOF : rv, "lost the connection to");
        statsDisconnect(d, now);
        return;
    }
}

// Fills pfd with the socket to poll; returns 0 if there is none
static int statsDaemonPollfd(apr_pollfd_t *pfd) {
    const stats_daemon_t *d = &repudiator_statsd;
    if (d->sock == NULL) {
        return 0;
    }

    memset(pfd, 0, sizeof(*pfd));
    pfd->p = d->pool;
    pfd->desc_type = APR_POLL_SOCKET;
    pfd->desc.s = d->sock;
    pfd->reqevents = d->connecting ? APR_POLLOUT : APR_POLLIN | (d->off < d->len ? APR_POLLOUT : 0);

    return 1;
}

// One round of the export: drain the ring, keep the connection up and send what is waiting. events are the returned
// events of the socket's poll (0 if it was not polled).
static void statsDaemonWork(const apr_int16_t events) {
    stats_daemon_t *d = &repudiator_statsd;
    const apr_time_t now = apr_time_now();

    statsDrain(d, (time_t) apr_time_sec(now));

    if (d->sock == NULL) {
        if (now >= d->nextConnect) {
            statsConnect(d, now);
        }
    } else if (d->connecting) {
        if (events & (APR_POLLOUT | APR_POLLERR | APR_POLLHUP)) {
            statsFinishConnect(d, now);
        } else if (now - d->connectStarted >= apr_time_from_sec(STATS_CONNECT_TIMEOUT)) {
            repudiator_stats_hdr->connectErrors++;
            statsLogFailure(d, APR_TIMEUP, "couldn't connect to");
            statsDisconnect(d, now);
        }
    } else if (events & (APR_POLLIN | APR_POLLERR | APR_POLLHUP)) {
        statsCheckClosed(d, now);
    }

    if (d->connected) {
        statsCheckStable(d, now);
        statsHeartbeat(d, now);
        statsSend(d, now);
    }
}

// Live counters of the export for the statistics handler, NULL if it is disabled
static const char *statsExportJson(apr_pool_t *p) {
    const stats_hdr_t *h = repudiator_stats_hdr;
    if (!exportEnabled() || h == NULL) {
        return NULL;
    }

    return apr_psprintf(p,
                        "{\"daemonAlive\": %s, \"connected\": %s, \"eventsSent\": %lu, \"eventsDropped\": %lu, "
                        "\"eventsDiscarded\": %lu, \"connects\": %lu, \"connectErrors\": %lu, \"sendErrors\": %lu}",
                        daemonAlive(stateNow()) ? "true" : "false", h->connected ? "true" : "false",
                        (unsigned long) h->eventsSent, (unsigned long) shmRingDropped(&repudiator_state.events),
                        (unsigned long) h->eventsDiscarded, (unsigned long) h->connects,
                        (unsigned long) h->connectErrors, (unsigned long) h->sendErrors);
}

// --------------------------------------------------------------------------------------------------------------------
// Directives (global only)
// --------------------------------------------------------------------------------------------------------------------

static const char *setStatsServer(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err == NULL && (err = parsePeerAddress(cmd, value, &repudiator_stats.server)) == NULL) {
        repudiator_stats.serverName = value;
    }
    return err;
}

static const char *parseStatsRate(cmd_parms *cmd, const char *value, double *out) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }

    char *endptr;
    errno = 0;
    const double rate = strtod(value, &endptr);
    if (errno || *endptr != '\0' || !(rate >= 0.0 && rate <= 1.0)) {
        return apr_psprintf(cmd->pool, "%s: invalid value '%s', expected 0 to 1", cmd->cmd->name, value);
    }
    *out = rate;

    return NULL;
}

static const char *setStatsSample(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    return parseStatsRate(cmd, value, &repudiator_stats.sample);
}

static const char *setStatsSamplePOW(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    return parseStatsRate(cmd, value, &repudiator_stats.samplePOW);
}

static const char *setStatsBuffer(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    return parsePeerLong(cmd, value, STATS_MIN_BUFFER, STATS_MAX_BUFFER, &repudiator_stats.buffer);
}

static const char *setStatsQuery(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const int flag) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err == NULL) {
        repudiator_stats.query = flag;
    }
    return err;
}

static const char *setStatsAnonymize(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err != NULL) {
        return err;
    }

    if (strcasecmp(value, "off") == 0) {
        repudiator_stats.anonymize = STATS_ANONYMIZE_OFF;
    } else if (strcasecmp(value, "truncate") == 0) {
        repudiator_stats.anonymize = STATS_ANONYMIZE_TRUNCATE;
    } else if (strcasecmp(value, "hmac") == 0) {
        repudiator_stats.anonymize = STATS_ANONYMIZE_HMAC;
    } else {
        return apr_psprintf(cmd->pool, "%s: invalid value '%s', expected Off, truncate or hmac", cmd->cmd->name,
                            value);
    }

    return NULL;
}

static const char *setStatsSecret(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err == NULL) {
        repudiator_stats.secret = value;
    }
    return err;
}

static const char *setStatsAnonymizeSecret(cmd_parms *cmd, __attribute__((unused)) void *dconfig, const char *value) {
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    if (err == NULL) {
        repudiator_stats.anonymizeSecret = value;
    }
    return err;
}

// Checks the export configuration in post_config. Returns OK or an HTTP error that aborts the startup.
static int checkStatsConfig(server_rec *s) {
    if (!exportEnabled()) {
        return OK;
    }

    if (repudiator_stats.anonymize == STATS_ANONYMIZE_HMAC
        && (repudiator_stats.anonymizeSecret == NULL || strlen(repudiator_stats.anonymizeSecret) < STATS_MIN_SECRET)) {
        ap_log_error(APLOG_MARK, APLOG_EMERG, 0, s,
                     "RepudiatorStatsAnonymize hmac needs RepudiatorStatsAnonymizeSecret with at least %d characters",
                     STATS_MIN_SECRET);
        return HTTP_INTERNAL_SERVER_ERROR;
    }
    if (repudiator_stats.secret != NULL && strlen(repudiator_stats.secret) < STATS_MIN_SECRET) {
        ap_log_error(APLOG_MARK, APLOG_EMERG, 0, s, "RepudiatorStatsSecret needs at least %d characters",
                     STATS_MIN_SECRET);
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    return OK;
}
