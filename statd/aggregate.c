// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Aggregation of all events (before the raw events are filtered):
// - counters per minute by node, virtual host, backend, token, kind, state and status; kept in memory and added to
//   counts_minute with every commit
// - top lists per minute of client address, ASN, country, normalized path and User-Agent, as Space-Saving sketches
//   that are written to top_minute once the minute is over; for ASN, path and User-Agent also the requests answered
//   with 2xx/304 (ok) and with 4xx (fail) and the distinct client addresses (see hll.c), for the rule suggestions
//   (suggest.c)
// - events with the flag emergency per minute and node in emergency_minute (the node was in the emergency mode)
// - a job sums the minutes of an hour up into counts_hour, top_hour and emergency_hour, again if late events changed
//   them
// Events of sampled requests (field "sample" < 1) count 1 / sample.
// Needs SQLite 3.25 (window functions); upserts name their conflict target for SQLite before 3.35.

#define AGG_SKETCH_COUNTERS         1000   // counters per dimension and minute
#define AGG_TOP_MINUTE              50     // entries per dimension and minute that are stored
#define AGG_TOP_MINUTE_EXTRA        10     // ASN, path and User-Agent: also the keys with the most fail and acted
#define AGG_TOP_HOUR                100    // entries per dimension and hour
#define AGG_TOP_HOUR_EXTRA          50     // likewise per hour
#define AGG_OPEN_MAX                8      // minutes with a sketch in memory
#define AGG_SETTLE                  apr_time_from_sec(5)    // a minute's sketch is written this long after it ended
                                                            // and after its last event
#define AGG_ROLLUP_DELAY            120    // seconds after the end of an hour until it is summed up
#define AGG_ROLLUP_INTERVAL         apr_time_from_sec(60)
#define AGG_PRUNE_INTERVAL          apr_time_from_sec(3600)

// The fields of an event the aggregation and the raw filter need. The strings point into the JSON value.
typedef struct {
    apr_int64_t time; // microseconds since 1970
    const char *kind;
    const char *state;
    const char *ip;
    const char *country;
    const char *vhost;
    const char *backend;
    const char *token;
    const char *uri;
    const char *ua;
    double asn;
    int hasAsn;
    int status;
    double duration;
    double bytes;
    double abuse;
    double sample;
    int powFailed;
    int emergency;
} statd_event_t;

enum { DIM_IP, DIM_ASN, DIM_COUNTRY, DIM_PATH, DIM_UA, DIM_COUNT };

static const char *const agg_dim_names[DIM_COUNT] = {"ip", "asn", "country", "path", "ua"};

// Dimensions with ok, fail and the spread of addresses
static int aggDimSpread(const int d) {
    return d == DIM_ASN || d == DIM_PATH || d == DIM_UA;
}

// Counters of one key in a minute
typedef struct {
    apr_int64_t minute;
    const char *node;
    const char *vhost;
    const char *backend;
    const char *token;
    const char *kind;
    const char *state;
    int status;
    double count;
    apr_int64_t events;
    double bytes;
    double duration;
} agg_counter_t;

// Events of a node in the emergency mode in a minute
typedef struct {
    apr_int64_t minute;
    const char *node;
    apr_int64_t events;
} agg_emergency_t;

// Top lists of one minute
typedef struct {
    apr_pool_t *pool;
    apr_int64_t minute;
    apr_time_t lastEvent;
    topk_t dims[DIM_COUNT];
} agg_minute_t;

static apr_pool_t *agg_counter_pool = NULL;
static apr_hash_t *agg_counters = NULL;
static apr_hash_t *agg_emergency = NULL;
static agg_minute_t *agg_open[AGG_OPEN_MAX];
static topk_counter_t *agg_sorted[AGG_SKETCH_COUNTERS];
static topk_counter_t *agg_extra[AGG_SKETCH_COUNTERS];
static apr_time_t agg_last_rollup = 0;
static apr_time_t agg_last_prune = 0;

static sqlite3_stmt *agg_counter_stmt = NULL;
static sqlite3_stmt *agg_top_stmt = NULL;
static sqlite3_stmt *agg_pending_stmt = NULL;
static sqlite3_stmt *agg_emergency_stmt = NULL;

static const char *const agg_counter_sql =
    "INSERT INTO counts_minute (time, node, vhost, backend, token, kind, state, status, count, events, bytes, duration)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT (time, node, vhost, backend, token, kind, state, status)"
    " DO UPDATE SET count = count + excluded.count, events = events + excluded.events,"
    " bytes = bytes + excluded.bytes, duration = duration + excluded.duration";

static const char *const agg_emergency_sql =
    "INSERT INTO emergency_minute (time, node, events) VALUES (?, ?, ?)"
    " ON CONFLICT (time, node) DO UPDATE SET events = events + excluded.events";

static const char *const agg_top_sql =
    "INSERT INTO top_minute (time, dim, key, count, acted, error, ok, fail, ips) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT (time, dim, key)"
    " DO UPDATE SET count = count + excluded.count, acted = acted + excluded.acted,"
    " error = error + excluded.error, ok = ok + excluded.ok, fail = fail + excluded.fail,"
    " ips = hll_union(ips, excluded.ips)";

static const char *const agg_rollup_sql =
    "DELETE FROM counts_hour WHERE time = ?1;"
    "INSERT INTO counts_hour (time, node, vhost, backend, token, kind, state, status, count, events, bytes, duration)"
    " SELECT ?1, node, vhost, backend, token, kind, state, status, SUM(count), SUM(events), SUM(bytes), SUM(duration)"
    " FROM counts_minute WHERE time >= ?1 AND time < ?1 + 3600"
    " GROUP BY node, vhost, backend, token, kind, state, status;"
    "DELETE FROM top_hour WHERE time = ?1;"
    "INSERT INTO top_hour (time, dim, key, count, acted, error, ok, fail, ips)"
    " SELECT ?1, dim, key, c, a, e, o, f, i FROM ("
    "  SELECT dim, key, SUM(count) AS c, SUM(acted) AS a, SUM(error) AS e, SUM(ok) AS o, SUM(fail) AS f,"
    "   hll_merge(ips) AS i,"
    "   ROW_NUMBER() OVER (PARTITION BY dim ORDER BY SUM(count) DESC) AS rn,"
    "   ROW_NUMBER() OVER (PARTITION BY dim ORDER BY SUM(fail) DESC) AS rf,"
    "   ROW_NUMBER() OVER (PARTITION BY dim ORDER BY SUM(acted) DESC) AS ra"
    "  FROM top_minute WHERE time >= ?1 AND time < ?1 + 3600 GROUP BY dim, key)"
    " WHERE rn <= ?2 OR (dim IN ('asn', 'path', 'ua') AND ((rf <= ?3 AND f > 0) OR (ra <= ?3 AND a > 0)));"
    "DELETE FROM emergency_hour WHERE time = ?1;"
    "INSERT INTO emergency_hour (time, node, events)"
    " SELECT ?1, node, SUM(events) FROM emergency_minute WHERE time >= ?1 AND time < ?1 + 3600 GROUP BY node;";

static int aggregateOpen(void) {
    apr_pool_create(&agg_counter_pool, statd_pool);
    agg_counters = apr_hash_make(agg_counter_pool);
    agg_emergency = apr_hash_make(agg_counter_pool);
    if (sqlite3_prepare_v2(store_db, agg_counter_sql, -1, &agg_counter_stmt, NULL) != SQLITE_OK
        || sqlite3_prepare_v2(store_db, agg_emergency_sql, -1, &agg_emergency_stmt, NULL) != SQLITE_OK
        || sqlite3_prepare_v2(store_db, agg_top_sql, -1, &agg_top_stmt, NULL) != SQLITE_OK
        || sqlite3_prepare_v2(store_db, "INSERT OR IGNORE INTO rollup_pending (hour) VALUES (?)", -1,
                              &agg_pending_stmt, NULL) != SQLITE_OK) {
        logMsg(LOG_ERR, "database: %s", sqlite3_errmsg(store_db));
        return -1;
    }
    return 0;
}

static void aggregateFinalize(void) {
    sqlite3_finalize(agg_counter_stmt);
    sqlite3_finalize(agg_top_stmt);
    sqlite3_finalize(agg_pending_stmt);
    sqlite3_finalize(agg_emergency_stmt);
    agg_counter_stmt = agg_top_stmt = agg_pending_stmt = agg_emergency_stmt = NULL;
}

// Reads the fields of a JSON event. Returns -1 if it lacks a valid time, kind or state.
static int eventExtract(const JsonValue *ev, statd_event_t *e) {
    memset(e, 0, sizeof(*e));
    e->time = -1;
    for (size_t i = 0; i < ev->objectValue.count; ++i) {
        const char *key = ev->objectValue.pairs[i].key;
        const JsonValue *v = ev->objectValue.pairs[i].value;
        const char *str = v->type == TYPE_STRING ? v->stringValue : NULL;
        const int num = v->type == TYPE_NUMBER;

        if (strcmp(key, "time") == 0) {
            e->time = str != NULL ? storeParseTime(str) : -1;
        } else if (strcmp(key, "kind") == 0) {
            e->kind = str;
        } else if (strcmp(key, "state") == 0) {
            e->state = str;
        } else if (strcmp(key, "ip") == 0) {
            e->ip = str;
        } else if (strcmp(key, "asn") == 0 && num) {
            e->asn = v->numberValue;
            e->hasAsn = 1;
        } else if (strcmp(key, "country") == 0) {
            e->country = str;
        } else if (strcmp(key, "vhost") == 0) {
            e->vhost = str;
        } else if (strcmp(key, "backend") == 0) {
            e->backend = str;
        } else if (strcmp(key, "token") == 0) {
            e->token = str;
        } else if (strcmp(key, "uri") == 0) {
            e->uri = str;
        } else if (strcmp(key, "ua") == 0) {
            e->ua = str;
        } else if (strcmp(key, "status") == 0 && num) {
            e->status = v->numberValue >= 0 && v->numberValue < 1000 ? (int) v->numberValue : 0;
        } else if (strcmp(key, "duration") == 0 && num) {
            e->duration = v->numberValue;
        } else if (strcmp(key, "bytesSent") == 0 && num) {
            e->bytes = v->numberValue;
        } else if (strcmp(key, "abuse") == 0 && num) {
            e->abuse = v->numberValue;
        } else if (strcmp(key, "sample") == 0 && num) {
            e->sample = v->numberValue;
        } else if (strcmp(key, "flags") == 0 && v->type == TYPE_ARRAY) {
            for (size_t f = 0; f < v->arrayValue.count; ++f) {
                const JsonValue *item = v->arrayValue.items[f];
                e->powFailed |= item->type == TYPE_STRING && strcmp(item->stringValue, "powFailed") == 0;
                e->emergency |= item->type == TYPE_STRING && strcmp(item->stringValue, "emergency") == 0;
            }
        }
    }
    return e->time >= 0 && e->kind != NULL && e->state != NULL ? 0 : -1;
}

// Did the module act on the event? Everything but OK requests.
static int eventActed(const statd_event_t *e) {
    return strcmp(e->kind, "request") != 0 || strcmp(e->state, "OK") != 0;
}

// A path segment that is an id: digits only, or at least 16 hex digits and dashes (hashes, UUIDs)
static int aggIsId(const char *s, const size_t len) {
    if (len == 0) {
        return 0;
    }
    int digits = 1;
    int hex = 1;
    int hasDigit = 0;
    for (size_t i = 0; i < len; ++i) {
        const char c = s[i];
        const int isDigit = c >= '0' && c <= '9';
        hasDigit |= isDigit;
        digits &= isDigit;
        hex &= isDigit || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-';
    }
    return digits || (hex && hasDigit && len >= 16);
}

// The path of uri without query string, segments that are ids replaced by {id}: /user/123 -> /user/{id}
static void aggNormalizePath(const char *uri, char *out, const size_t size) {
    size_t o = 0;
    const char *p = uri;
    while (*p != '\0' && *p != '?' && *p != '#' && o + 1 < size) {
        if (*p == '/') {
            out[o++] = *p++;
            continue;
        }
        size_t len = 0;
        while (p[len] != '\0' && p[len] != '/' && p[len] != '?' && p[len] != '#') {
            ++len;
        }
        const char *seg = aggIsId(p, len) ? "{id}" : p;
        const size_t segLen = seg == p ? len : 4;
        const size_t n = segLen < size - 1 - o ? segLen : size - 1 - o;
        memcpy(out + o, seg, n);
        o += n;
        p += len;
    }
    out[o] = '\0';
}

static void aggMarkHour(const apr_int64_t time, apr_int64_t *last) {
    const apr_int64_t hour = time - time % 3600;
    if (hour == *last) {
        return;
    }
    *last = hour;
    sqlite3_bind_int64(agg_pending_stmt, 1, hour);
    if (sqlite3_step(agg_pending_stmt) != SQLITE_DONE) {
        logMsg(LOG_ERR, "database: marking hour: %s", sqlite3_errmsg(store_db));
    }
    sqlite3_reset(agg_pending_stmt);
}

// Adds the counters to counts_minute and emergency_minute. Called by storeCommit inside the transaction.
static void aggregateFlushCounters(void) {
    if (agg_counters == NULL || (apr_hash_count(agg_counters) == 0 && apr_hash_count(agg_emergency) == 0)) {
        return;
    }
    apr_int64_t lastHour = -1;
    for (apr_hash_index_t *hi = apr_hash_first(NULL, agg_emergency); hi != NULL; hi = apr_hash_next(hi)) {
        const agg_emergency_t *x = apr_hash_this_val(hi);
        sqlite3_stmt *s = agg_emergency_stmt;
        sqlite3_bind_int64(s, 1, x->minute);
        sqlite3_bind_text(s, 2, x->node, -1, SQLITE_STATIC);
        sqlite3_bind_int64(s, 3, x->events);
        if (sqlite3_step(s) != SQLITE_DONE) {
            logMsg(LOG_ERR, "database: adding emergency events: %s", sqlite3_errmsg(store_db));
        }
        sqlite3_reset(s);
        aggMarkHour(x->minute, &lastHour);
    }
    sqlite3_stmt *s = agg_counter_stmt;
    for (apr_hash_index_t *hi = apr_hash_first(NULL, agg_counters); hi != NULL; hi = apr_hash_next(hi)) {
        const agg_counter_t *c = apr_hash_this_val(hi);
        sqlite3_bind_int64(s, 1, c->minute);
        sqlite3_bind_text(s, 2, c->node, -1, SQLITE_STATIC);
        sqlite3_bind_text(s, 3, c->vhost, -1, SQLITE_STATIC);
        sqlite3_bind_text(s, 4, c->backend, -1, SQLITE_STATIC);
        sqlite3_bind_text(s, 5, c->token, -1, SQLITE_STATIC);
        sqlite3_bind_text(s, 6, c->kind, -1, SQLITE_STATIC);
        sqlite3_bind_text(s, 7, c->state, -1, SQLITE_STATIC);
        sqlite3_bind_int(s, 8, c->status);
        sqlite3_bind_double(s, 9, c->count);
        sqlite3_bind_int64(s, 10, c->events);
        sqlite3_bind_double(s, 11, c->bytes);
        sqlite3_bind_double(s, 12, c->duration);
        if (sqlite3_step(s) != SQLITE_DONE) {
            logMsg(LOG_ERR, "database: adding counters: %s", sqlite3_errmsg(store_db));
        }
        sqlite3_reset(s);
        aggMarkHour(c->minute, &lastHour);
    }
    apr_pool_clear(agg_counter_pool);
    agg_counters = apr_hash_make(agg_counter_pool);
    agg_emergency = apr_hash_make(agg_counter_pool);
}

// Adds a counter to top_minute
static void aggWriteTop(const apr_int64_t minute, const int d, const topk_counter_t *c) {
    sqlite3_stmt *s = agg_top_stmt;
    sqlite3_bind_int64(s, 1, minute);
    sqlite3_bind_text(s, 2, agg_dim_names[d], -1, SQLITE_STATIC);
    sqlite3_bind_text(s, 3, c->key, -1, SQLITE_STATIC);
    sqlite3_bind_double(s, 4, c->count);
    sqlite3_bind_double(s, 5, c->acted);
    sqlite3_bind_double(s, 6, c->error);
    sqlite3_bind_double(s, 7, c->ok);
    sqlite3_bind_double(s, 8, c->fail);
    if (c->spread) {
        sqlite3_bind_blob(s, 9, c->ips, HLL_REGISTERS, SQLITE_STATIC);
    } else {
        sqlite3_bind_null(s, 9);
    }
    if (sqlite3_step(s) != SQLITE_DONE) {
        logMsg(LOG_ERR, "database: adding top list: %s", sqlite3_errmsg(store_db));
    }
    sqlite3_reset(s);
}

// Writes the top lists of a minute to top_minute and frees them
static void aggFlushMinute(const int slot, const apr_time_t now) {
    agg_minute_t *m = agg_open[slot];
    storeBegin(now);
    for (int d = 0; d < DIM_COUNT; ++d) {
        const int n = topkSorted(&m->dims[d], agg_sorted);
        for (int i = 0; i < n && i < AGG_TOP_MINUTE; ++i) {
            aggWriteTop(m->minute, d, agg_sorted[i]);
        }
        if (!aggDimSpread(d) || n <= AGG_TOP_MINUTE) {
            continue;
        }
        // The rest by fail and by acted: a path that fails for many addresses is rarely among the most frequent
        const int rest = n - AGG_TOP_MINUTE;
        for (int pass = 0; pass < 2; ++pass) {
            memcpy(agg_extra, agg_sorted + AGG_TOP_MINUTE, sizeof(topk_counter_t *) * (size_t) rest);
            qsort(agg_extra, (size_t) rest, sizeof(topk_counter_t *), pass == 0 ? topkCompareFail : topkCompareActed);
            for (int i = 0, written = 0; i < rest && written < AGG_TOP_MINUTE_EXTRA; ++i) {
                topk_counter_t *c = agg_extra[i];
                if ((pass == 0 ? c->fail : c->acted) <= 0.0) {
                    break;
                }
                if (c->heapPos >= 0) { // not written in the first pass
                    aggWriteTop(m->minute, d, c);
                    c->heapPos = -1;
                    ++written;
                }
            }
        }
    }
    apr_int64_t lastHour = -1;
    aggMarkHour(m->minute, &lastHour);
    apr_pool_destroy(m->pool);
    agg_open[slot] = NULL;
}

// The sketches of a minute; opens them, if needed by writing the oldest open minute
static agg_minute_t *aggMinute(const apr_int64_t minute, const apr_time_t now) {
    int slot = -1;
    int oldest = -1;
    for (int i = 0; i < AGG_OPEN_MAX; ++i) {
        if (agg_open[i] == NULL) {
            slot = slot < 0 ? i : slot;
        } else if (agg_open[i]->minute == minute) {
            return agg_open[i];
        } else if (oldest < 0 || agg_open[i]->minute < agg_open[oldest]->minute) {
            oldest = i;
        }
    }
    if (slot < 0) {
        aggFlushMinute(oldest, now);
        slot = oldest;
    }

    apr_pool_t *pool;
    apr_pool_create(&pool, statd_pool);
    agg_minute_t *m = apr_pcalloc(pool, sizeof(*m));
    m->pool = pool;
    m->minute = minute;
    for (int d = 0; d < DIM_COUNT; ++d) {
        topkInit(&m->dims[d], pool, AGG_SKETCH_COUNTERS);
    }
    agg_open[slot] = m;
    return m;
}

static const char *aggKeyPart(const char *s) {
    return s != NULL ? s : "";
}

// Counts an event of node. Must be called inside a transaction (the counters are written with its commit).
static void aggregateEvent(const statd_node_t *node, const statd_event_t *e, const apr_time_t now) {
    const apr_int64_t sec = e->time / APR_USEC_PER_SEC;
    const apr_int64_t minute = sec - sec % 60;
    // Older than the minutes are kept: would only be deleted again
    if (minute < apr_time_sec(now) - (apr_int64_t) statd_cfg.minuteRetention * 86400) {
        return;
    }
    const double weight = e->sample > 0.0 && e->sample < 1.0 ? 1.0 / e->sample : 1.0;
    const int request = strcmp(e->kind, "request") == 0;

    // Counters
    const char *vhost = aggKeyPart(e->vhost);
    const char *backend = aggKeyPart(e->backend);
    const char *token = aggKeyPart(e->token);
    char key[1024];
    const int len = snprintf(key, sizeof(key), "%" APR_INT64_T_FMT "\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%d",
                             minute, node->name, vhost, backend, token, e->kind, e->state, e->status);
    const apr_ssize_t keyLen = len < (int) sizeof(key) ? len : (int) sizeof(key) - 1;
    agg_counter_t *c = apr_hash_get(agg_counters, key, keyLen);
    if (c == NULL) {
        c = apr_pcalloc(agg_counter_pool, sizeof(*c));
        c->minute = minute;
        c->node = node->name;
        c->vhost = apr_pstrdup(agg_counter_pool, vhost);
        c->backend = apr_pstrdup(agg_counter_pool, backend);
        c->token = apr_pstrdup(agg_counter_pool, token);
        c->kind = apr_pstrdup(agg_counter_pool, e->kind);
        c->state = apr_pstrdup(agg_counter_pool, e->state);
        c->status = e->status;
        apr_hash_set(agg_counters, apr_pstrmemdup(agg_counter_pool, key, (apr_size_t) keyLen), keyLen, c);
    }
    c->count += weight;
    c->events++;
    c->bytes += e->bytes * weight;
    c->duration += e->duration * weight;

    if (e->emergency) {
        char ekey[256];
        const int elen = snprintf(ekey, sizeof(ekey), "%" APR_INT64_T_FMT "\x1f%s", minute, node->name);
        const apr_ssize_t ekeyLen = elen < (int) sizeof(ekey) ? elen : (int) sizeof(ekey) - 1;
        agg_emergency_t *x = apr_hash_get(agg_emergency, ekey, ekeyLen);
        if (x == NULL) {
            x = apr_pcalloc(agg_counter_pool, sizeof(*x));
            x->minute = minute;
            x->node = node->name;
            apr_hash_set(agg_emergency, apr_pstrmemdup(agg_counter_pool, ekey, (apr_size_t) ekeyLen), ekeyLen, x);
        }
        x->events++;
    }

    // Top lists
    agg_minute_t *m = aggMinute(minute, now);
    m->lastEvent = now;
    const int passed = request && strcmp(e->state, "OK") == 0;
    const topk_event_t plain = {eventActed(e), 0, 0, NULL};
    const topk_event_t spread = {
        plain.acted, passed && ((e->status >= 200 && e->status < 300) || e->status == 304),
        passed && e->status >= 400 && e->status < 500, e->ip
    };
    if (e->ip != NULL) {
        topkAdd(&m->dims[DIM_IP], e->ip, weight, &plain);
    }
    if (e->hasAsn) {
        char asn[24];
        snprintf(asn, sizeof(asn), "%.0f", e->asn);
        topkAdd(&m->dims[DIM_ASN], asn, weight, &spread);
    }
    if (e->country != NULL) {
        topkAdd(&m->dims[DIM_COUNTRY], e->country, weight, &plain);
    }
    if (request && e->uri != NULL) {
        char path[TOPK_KEY_SIZE];
        aggNormalizePath(e->uri, path, sizeof(path));
        topkAdd(&m->dims[DIM_PATH], path, weight, &spread);
    }
    if (request && e->ua != NULL) {
        topkAdd(&m->dims[DIM_UA], e->ua, weight, &spread);
    }
}

// Sums the minutes of the hours that are over and changed up into counts_hour and top_hour
static void aggRollup(const apr_time_t now) {
    const apr_int64_t nowSec = apr_time_sec(now);
    const apr_int64_t minuteLimit = nowSec - (apr_int64_t) statd_cfg.minuteRetention * 86400;

    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(store_db, "SELECT hour FROM rollup_pending WHERE hour <= ? ORDER BY hour", -1, &stmt,
                           NULL) != SQLITE_OK) {
        logMsg(LOG_ERR, "database: %s", sqlite3_errmsg(store_db));
        return;
    }
    sqlite3_bind_int64(stmt, 1, nowSec - 3600 - AGG_ROLLUP_DELAY);
    apr_pool_t *pool;
    apr_pool_create(&pool, statd_pool);
    apr_array_header_t *hours = apr_array_make(pool, 4, sizeof(apr_int64_t));
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        APR_ARRAY_PUSH(hours, apr_int64_t) = sqlite3_column_int64(stmt, 0);
    }
    sqlite3_finalize(stmt);
    if (hours->nelts == 0) {
        apr_pool_destroy(pool);
        return;
    }

    storeBegin(now);
    int done = 0;
    for (int i = 0; i < hours->nelts; ++i) {
        const apr_int64_t hour = APR_ARRAY_IDX(hours, i, apr_int64_t);
        int failed = 0;
        // An hour whose minutes are partly deleted already keeps its sums
        if (hour >= minuteLimit) {
            const char *sql = agg_rollup_sql;
            while (*sql != '\0' && !failed) {
                const char *tail = NULL;
                if (sqlite3_prepare_v2(store_db, sql, -1, &stmt, &tail) != SQLITE_OK) {
                    logMsg(LOG_ERR, "database: summing up hour %lld: %s", (long long) hour, sqlite3_errmsg(store_db));
                    failed = 1;
                    break;
                }
                if (stmt != NULL) {
                    sqlite3_bind_int64(stmt, 1, hour);
                    if (sqlite3_bind_parameter_count(stmt) >= 3) {
                        sqlite3_bind_int(stmt, 2, AGG_TOP_HOUR);
                        sqlite3_bind_int(stmt, 3, AGG_TOP_HOUR_EXTRA);
                    }
                    if (sqlite3_step(stmt) != SQLITE_DONE) {
                        logMsg(LOG_ERR, "database: summing up hour %lld: %s", (long long) hour,
                               sqlite3_errmsg(store_db));
                        failed = 1;
                    }
                    sqlite3_finalize(stmt);
                }
                sql = tail;
            }
        }
        // A failed hour stays pending (the API takes it from the minutes) and is tried again at the next run. Errors
        // like I/O errors roll the whole transaction back: then stop, the next commit notices it.
        if (failed) {
            if (sqlite3_get_autocommit(store_db)) {
                break;
            }
            continue;
        }
        char sql[64];
        snprintf(sql, sizeof(sql), "DELETE FROM rollup_pending WHERE hour = %lld", (long long) hour);
        storeExec(sql);
        ++done;
    }
    logMsg(LOG_DEBUG, "summed up %d of %d hours", done, hours->nelts);
    apr_pool_destroy(pool);
}

// Deletes aggregates older than MinuteRetention and HourRetention
static void aggPrune(const apr_time_t now) {
    const apr_int64_t nowSec = apr_time_sec(now);
    const long long minuteLimit = (long long) (nowSec - (apr_int64_t) statd_cfg.minuteRetention * 86400);
    const long long hourLimit = (long long) (nowSec - (apr_int64_t) statd_cfg.hourRetention * 86400);
    char sql[512];
    storeBegin(now);
    snprintf(sql, sizeof(sql),
             "DELETE FROM counts_minute WHERE time < %lld; DELETE FROM top_minute WHERE time < %lld;"
             " DELETE FROM emergency_minute WHERE time < %lld;"
             " DELETE FROM counts_hour WHERE time < %lld; DELETE FROM top_hour WHERE time < %lld;"
             " DELETE FROM emergency_hour WHERE time < %lld;",
             minuteLimit, minuteLimit, minuteLimit, hourLimit, hourLimit, hourLimit);
    storeExec(sql);
}

// Writes the top lists of the minutes that are over, sums hours up and prunes
static void aggregateTick(const apr_time_t now) {
    for (int i = 0; i < AGG_OPEN_MAX; ++i) {
        const agg_minute_t *m = agg_open[i];
        if (m != NULL && now >= apr_time_from_sec(m->minute + 60) + AGG_SETTLE && now - m->lastEvent >= AGG_SETTLE) {
            aggFlushMinute(i, now);
        }
    }
    if (now - agg_last_rollup >= AGG_ROLLUP_INTERVAL) {
        agg_last_rollup = now;
        aggRollup(now);
    }
    if (now - agg_last_prune >= AGG_PRUNE_INTERVAL) {
        agg_last_prune = now;
        aggPrune(now);
    }
}

// Writes all open top lists (at shutdown)
static void aggregateShutdown(const apr_time_t now) {
    for (int i = 0; i < AGG_OPEN_MAX; ++i) {
        if (agg_open[i] != NULL) {
            aggFlushMinute(i, now);
        }
    }
}
