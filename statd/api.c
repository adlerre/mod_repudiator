// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// HTTP API (libmicrohttpd): JSON for the dashboard and /metrics for Prometheus. It runs in a thread of its own with a
// read-only connection to the database, so queries don't hold up the receiving; everything it shows comes from the
// database (the counters are committed every second). It has no login: listen on localhost and put a web server with
// TLS and authentication in front of it.

#define API_DEFAULT_RANGE           3600        // seconds, without from
#define API_MINUTE_RANGE_MAX        (6 * 3600)  // longer ranges are answered from the hours
#define API_LIMIT_MAX               1000
#define API_CONNECTED_WITHIN        90          // seconds since the last batch (heartbeat every 30 s)

#if MHD_VERSION >= 0x00097002
typedef enum MHD_Result api_result_t;
#else
typedef int api_result_t;
#endif

static struct MHD_Daemon *api_daemon = NULL;
static sqlite3 *api_db = NULL;
static apr_pool_t *api_pool = NULL; // only used by the API thread (APR pools aren't thread-safe)

// Response body that grows as needed
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} api_buf_t;

static void bufPut(api_buf_t *b, const char *s, const size_t n) {
    if (b->oom) {
        return;
    }
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;
        while (b->len + n + 1 > cap) {
            cap *= 2;
        }
        char *data = realloc(b->data, cap);
        if (data == NULL) {
            b->oom = 1;
            return;
        }
        b->data = data;
        b->cap = cap;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void bufStr(api_buf_t *b, const char *s) {
    bufPut(b, s, strlen(s));
}

static void bufPrintf(api_buf_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void bufPrintf(api_buf_t *b, const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n > 0) {
        bufPut(b, tmp, (size_t) n < sizeof(tmp) ? (size_t) n : sizeof(tmp) - 1);
    }
}

// A JSON string, or null
static void bufJsonString(api_buf_t *b, const char *s) {
    if (s == NULL) {
        bufStr(b, "null");
        return;
    }
    bufPut(b, "\"", 1);
    const char *run = s;
    for (const char *p = s; *p != '\0'; ++p) {
        const unsigned char c = (unsigned char) *p;
        if (c >= 0x20 && c != '"' && c != '\\') {
            continue;
        }
        bufPut(b, run, (size_t) (p - run));
        if (c == '"' || c == '\\') {
            const char esc[2] = {'\\', (char) c};
            bufPut(b, esc, 2);
        } else {
            bufPrintf(b, "\\u%04x", c);
        }
        run = p + 1;
    }
    bufStr(b, run);
    bufPut(b, "\"", 1);
}

// The value of column i as JSON
static void bufJsonColumn(api_buf_t *b, sqlite3_stmt *stmt, const int i) {
    switch (sqlite3_column_type(stmt, i)) {
        case SQLITE_INTEGER:
            bufPrintf(b, "%lld", (long long) sqlite3_column_int64(stmt, i));
            break;
        case SQLITE_FLOAT:
            bufPrintf(b, "%.15g", sqlite3_column_double(stmt, i));
            break;
        case SQLITE_TEXT:
            bufJsonString(b, (const char *) sqlite3_column_text(stmt, i));
            break;
        default:
            bufStr(b, "null");
    }
}

// A Prometheus label value
static void bufLabel(api_buf_t *b, const char *s) {
    bufPut(b, "\"", 1);
    for (const char *p = s != NULL ? s : ""; *p != '\0'; ++p) {
        if (*p == '"' || *p == '\\') {
            const char esc[2] = {'\\', *p};
            bufPut(b, esc, 2);
        } else if (*p == '\n') {
            bufPut(b, "\\n", 2);
        } else {
            bufPut(b, p, 1);
        }
    }
    bufPut(b, "\"", 1);
}

// --------------------------------------------------------------------------------------------------------------------
// Request parameters
// --------------------------------------------------------------------------------------------------------------------

typedef struct {
    struct MHD_Connection *conn;
    apr_pool_t *pool;  // of the request
    const char *error; // set by the parsers
    apr_int64_t now;
    apr_int64_t from;
    apr_int64_t to;
} api_req_t;

static const char *apiArg(const api_req_t *req, const char *name) {
    const char *v = MHD_lookup_connection_value(req->conn, MHD_GET_ARGUMENT_KIND, name);
    return v != NULL && *v != '\0' ? v : NULL;
}

static apr_int64_t apiInt(api_req_t *req, const char *name, const apr_int64_t def, const apr_int64_t min,
                          const apr_int64_t max) {
    const char *v = apiArg(req, name);
    if (v == NULL) {
        return def;
    }
    char *end;
    errno = 0;
    const long long n = strtoll(v, &end, 10);
    if (errno || *end != '\0' || n < min || n > max) {
        if (req->error == NULL) {
            req->error = apr_psprintf(req->pool, "invalid value for %s", name);
        }
        return def;
    }
    return (apr_int64_t) n;
}

// from and to in seconds since 1970; default: the last hour
static void apiRange(api_req_t *req) {
    const apr_int64_t oldest = req->now - (apr_int64_t) statd_cfg.hourRetention * 86400 - 86400;
    req->to = apiInt(req, "to", req->now + 60, oldest, req->now + 86400);
    req->from = apiInt(req, "from", req->to - API_DEFAULT_RANGE, oldest, req->now + 86400);
    if (req->error == NULL && req->from >= req->to) {
        req->error = "from must be before to";
    }
}

// Step of a time series or top list: 60 (minutes) or 3600 (hours); auto by the length of the range
static int apiStep(api_req_t *req) {
    const char *v = apiArg(req, "step");
    if (v == NULL) {
        return req->to - req->from > API_MINUTE_RANGE_MAX ? 3600 : 60;
    }
    if (strcmp(v, "minute") == 0 || strcmp(v, "60") == 0) {
        return 60;
    }
    if (strcmp(v, "hour") == 0 || strcmp(v, "3600") == 0) {
        return 3600;
    }
    req->error = "step must be minute or hour";
    return 60;
}

// Columns of the aggregates that can be grouped by and filtered on
static const char *const api_columns[] = {"node", "vhost", "backend", "token", "kind", "state", "status"};

static int apiIsColumn(const char *name) {
    for (size_t i = 0; i < sizeof(api_columns) / sizeof(api_columns[0]); ++i) {
        if (strcmp(name, api_columns[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

// " AND col = :col" for every column in cols that is a parameter of the request
static const char *apiFilters(const api_req_t *req, const char *const *cols, const size_t n) {
    const char *sql = "";
    for (size_t i = 0; i < n; ++i) {
        if (apiArg(req, cols[i]) != NULL) {
            sql = apr_pstrcat(req->pool, sql, " AND ", cols[i], " = :", cols[i], NULL);
        }
    }
    return sql;
}

static void apiBindFilters(const api_req_t *req, sqlite3_stmt *stmt, const char *const *cols, const size_t n) {
    for (size_t i = 0; i < n; ++i) {
        const char *v = apiArg(req, cols[i]);
        if (v != NULL) {
            char name[32];
            snprintf(name, sizeof(name), ":%s", cols[i]);
            sqlite3_bind_text(stmt, sqlite3_bind_parameter_index(stmt, name), v, -1, SQLITE_TRANSIENT);
        }
    }
}

static void apiBindInt(sqlite3_stmt *stmt, const char *name, const apr_int64_t v) {
    const int i = sqlite3_bind_parameter_index(stmt, name);
    if (i > 0) {
        sqlite3_bind_int64(stmt, i, v);
    }
}

// Hours from here on come from the minutes: the current hour and those whose minutes changed since they were summed
static apr_int64_t apiHourSplit(const apr_int64_t now) {
    apr_int64_t split = now - now % 3600;
    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(api_db, "SELECT min(hour) FROM rollup_pending", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_type(stmt, 0) != SQLITE_NULL) {
            const apr_int64_t pending = sqlite3_column_int64(stmt, 0);
            split = pending < split ? pending : split;
        }
        sqlite3_finalize(stmt);
    }
    return split;
}

static sqlite3_stmt *apiPrepare(api_req_t *req, const char *sql) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(api_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        logMsg(LOG_ERR, "api: %s: %s", sql, sqlite3_errmsg(api_db));
        req->error = "database error";
        return NULL;
    }
    return stmt;
}

// --------------------------------------------------------------------------------------------------------------------
// Endpoints
// --------------------------------------------------------------------------------------------------------------------

// /api/nodes: the configured nodes and the state of their streams
static int apiNodes(api_req_t *req, api_buf_t *b) {
    sqlite3_stmt *stmt = apiPrepare(req, "SELECT address, last_seen / 1000000, epoch, seq, batches, events, rejected"
                                         " FROM nodes WHERE name = ?");
    if (stmt == NULL) {
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    // In the emergency mode: events with the flag in the current or the last complete minute
    sqlite3_stmt *emergency = apiPrepare(req, "SELECT 1 FROM emergency_minute WHERE node = ? AND time >= ? LIMIT 1");
    if (emergency == NULL) {
        sqlite3_finalize(stmt);
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    const apr_int64_t lastMinute = req->now - req->now % 60 - 60;
    bufPrintf(b, "{\"now\": %lld, \"nodes\": [", (long long) req->now);
    for (int i = 0; i < statd_cfg.nodes->nelts; ++i) {
        const statd_node_t *node = &APR_ARRAY_IDX(statd_cfg.nodes, i, statd_node_t);
        bufStr(b, i > 0 ? ", {\"name\": " : "{\"name\": ");
        bufJsonString(b, node->name);
        sqlite3_bind_text(emergency, 1, node->name, -1, SQLITE_STATIC);
        sqlite3_bind_int64(emergency, 2, lastMinute);
        bufPrintf(b, ", \"emergency\": %s", sqlite3_step(emergency) == SQLITE_ROW ? "true" : "false");
        sqlite3_reset(emergency);
        sqlite3_bind_text(stmt, 1, node->name, -1, SQLITE_STATIC);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const apr_int64_t lastSeen = sqlite3_column_int64(stmt, 1);
            static const char *const names[] = {"address", "lastSeen", "epoch", "seq", "batches", "events",
                                                "rejected"};
            for (int c = 0; c < 7; ++c) {
                bufPrintf(b, ", \"%s\": ", names[c]);
                bufJsonColumn(b, stmt, c);
            }
            bufPrintf(b, ", \"connected\": %s}", req->now - lastSeen <= API_CONNECTED_WITHIN ? "true" : "false");
        } else {
            bufStr(b, ", \"address\": null, \"lastSeen\": null, \"epoch\": null, \"seq\": null, \"batches\": 0,"
                      " \"events\": 0, \"rejected\": 0, \"connected\": false}");
        }
        sqlite3_reset(stmt);
    }
    bufStr(b, "]}");
    sqlite3_finalize(stmt);
    sqlite3_finalize(emergency);
    return MHD_HTTP_OK;
}

// The rows of counts_minute, or of counts_hour completed by the minutes of the hours not (or no longer) summed up
static const char *apiCountsSource(const int step) {
    if (step == 60) {
        return "counts_minute";
    }
    return "(SELECT time, node, vhost, backend, token, kind, state, status, count, events, bytes, duration"
           " FROM counts_hour WHERE time < :split"
           " UNION ALL SELECT time - time % 3600, node, vhost, backend, token, kind, state, status, count, events,"
           " bytes, duration FROM counts_minute WHERE time >= :split)";
}

// /api/timeseries: counts per minute or hour, grouped by one column
static int apiTimeseries(api_req_t *req, api_buf_t *b) {
    apiRange(req);
    const int step = apiStep(req);
    const char *by = apiArg(req, "by");
    if (by == NULL) {
        by = "state";
    } else if (strcmp(by, "none") != 0 && !apiIsColumn(by)) {
        req->error = "by must be none, node, vhost, backend, token, kind, state or status";
    }
    if (req->error != NULL) {
        return MHD_HTTP_BAD_REQUEST;
    }
    const apr_int64_t from = req->from - req->from % step;

    const size_t ncols = sizeof(api_columns) / sizeof(api_columns[0]);
    const char *sql = apr_psprintf(req->pool,
                                   "SELECT time, %s, sum(count), sum(events), sum(bytes), sum(duration) FROM %s"
                                   " WHERE time >= :from AND time < :to%s GROUP BY 1, 2 ORDER BY 2, 1",
                                   strcmp(by, "none") == 0 ? "''" : by, apiCountsSource(step),
                                   apiFilters(req, api_columns, ncols));
    sqlite3_stmt *stmt = apiPrepare(req, sql);
    if (stmt == NULL) {
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    apiBindInt(stmt, ":from", from);
    apiBindInt(stmt, ":to", req->to);
    apiBindInt(stmt, ":split", apiHourSplit(req->now));
    apiBindFilters(req, stmt, api_columns, ncols);

    bufPrintf(b, "{\"from\": %lld, \"to\": %lld, \"step\": %d, \"by\": ", (long long) from, (long long) req->to, step);
    bufJsonString(b, by);
    bufStr(b, ", \"series\": [");
    char *last = NULL;
    int series = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *key = (const char *) sqlite3_column_text(stmt, 1);
        key = key != NULL ? key : "";
        if (last == NULL || strcmp(last, key) != 0) {
            bufStr(b, series++ > 0 ? "]}, {\"key\": " : "{\"key\": ");
            bufJsonColumn(b, stmt, 1);
            bufStr(b, ", \"points\": [");
            free(last);
            last = strdup(key);
        } else {
            bufStr(b, ", ");
        }
        bufPrintf(b, "[%lld, %.15g, %lld, %.15g, %.15g]", (long long) sqlite3_column_int64(stmt, 0),
                  sqlite3_column_double(stmt, 2), (long long) sqlite3_column_int64(stmt, 3),
                  sqlite3_column_double(stmt, 4), sqlite3_column_double(stmt, 5));
    }
    free(last);
    bufStr(b, series > 0 ? "]}]}" : "]}");
    sqlite3_finalize(stmt);
    return MHD_HTTP_OK;
}

// /api/emergency: the minutes or hours in which a node sent events with the flag emergency, per node
static int apiEmergency(api_req_t *req, api_buf_t *b) {
    apiRange(req);
    const int step = apiStep(req);
    if (req->error != NULL) {
        return MHD_HTTP_BAD_REQUEST;
    }
    const apr_int64_t from = req->from - req->from % step;

    const char *source = step == 60
                             ? "emergency_minute"
                             : "(SELECT time, node, events FROM emergency_hour WHERE time < :split"
                               " UNION ALL SELECT time - time % 3600, node, events FROM emergency_minute"
                               " WHERE time >= :split)";
    sqlite3_stmt *stmt = apiPrepare(req, apr_psprintf(req->pool,
                                                      "SELECT time, node, sum(events) FROM %s"
                                                      " WHERE time >= :from AND time < :to"
                                                      " GROUP BY 1, 2 ORDER BY 2, 1", source));
    if (stmt == NULL) {
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    apiBindInt(stmt, ":from", from);
    apiBindInt(stmt, ":to", req->to);
    apiBindInt(stmt, ":split", apiHourSplit(req->now));

    bufPrintf(b, "{\"from\": %lld, \"to\": %lld, \"step\": %d, \"nodes\": [", (long long) from, (long long) req->to,
              step);
    char *last = NULL;
    int nodes = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *node = (const char *) sqlite3_column_text(stmt, 1);
        node = node != NULL ? node : "";
        if (last == NULL || strcmp(last, node) != 0) {
            bufStr(b, nodes++ > 0 ? "]}, {\"node\": " : "{\"node\": ");
            bufJsonString(b, node);
            bufStr(b, ", \"points\": [");
            free(last);
            last = strdup(node);
        } else {
            bufStr(b, ", ");
        }
        bufPrintf(b, "[%lld, %lld]", (long long) sqlite3_column_int64(stmt, 0),
                  (long long) sqlite3_column_int64(stmt, 2));
    }
    free(last);
    bufStr(b, nodes > 0 ? "]}]}" : "]}");
    sqlite3_finalize(stmt);
    return MHD_HTTP_OK;
}

// /api/top: the most frequent keys of a dimension in the range
static int apiTop(api_req_t *req, api_buf_t *b) {
    apiRange(req);
    const int step = apiStep(req);
    const apr_int64_t limit = apiInt(req, "limit", 20, 1, API_LIMIT_MAX);
    const char *dim = apiArg(req, "dim");
    int known = 0;
    for (int d = 0; dim != NULL && d < DIM_COUNT; ++d) {
        known |= strcmp(dim, agg_dim_names[d]) == 0;
    }
    if (req->error == NULL && !known) {
        req->error = "dim must be ip, asn, country, path or ua";
    }
    if (req->error != NULL) {
        return MHD_HTTP_BAD_REQUEST;
    }
    const apr_int64_t from = req->from - req->from % step;

    const char *source = step == 60
                             ? "top_minute"
                             : "(SELECT time, dim, key, count, acted, error FROM top_hour WHERE time < :split"
                               " UNION ALL SELECT time - time % 3600, dim, key, count, acted, error FROM top_minute"
                               " WHERE time >= :split)";
    sqlite3_stmt *stmt = apiPrepare(req, apr_psprintf(req->pool,
                                                      "SELECT key, sum(count), sum(acted), sum(error) FROM %s"
                                                      " WHERE dim = :dim AND time >= :from AND time < :to"
                                                      " GROUP BY key ORDER BY 2 DESC, 1 LIMIT :limit", source));
    if (stmt == NULL) {
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    sqlite3_bind_text(stmt, sqlite3_bind_parameter_index(stmt, ":dim"), dim, -1, SQLITE_TRANSIENT);
    apiBindInt(stmt, ":from", from);
    apiBindInt(stmt, ":to", req->to);
    apiBindInt(stmt, ":split", apiHourSplit(req->now));
    apiBindInt(stmt, ":limit", limit);

    bufPrintf(b, "{\"from\": %lld, \"to\": %lld, \"step\": %d, \"dim\": ", (long long) from, (long long) req->to,
              step);
    bufJsonString(b, dim);
    bufStr(b, ", \"entries\": [");
    for (int n = 0; sqlite3_step(stmt) == SQLITE_ROW; ++n) {
        bufStr(b, n > 0 ? ", {\"key\": " : "{\"key\": ");
        bufJsonColumn(b, stmt, 0);
        bufPrintf(b, ", \"count\": %.15g, \"acted\": %.15g, \"error\": %.15g}", sqlite3_column_double(stmt, 1),
                  sqlite3_column_double(stmt, 2), sqlite3_column_double(stmt, 3));
    }
    bufStr(b, "]}");
    sqlite3_finalize(stmt);
    return MHD_HTTP_OK;
}

// /api/events: raw events, newest first
static int apiEvents(api_req_t *req, api_buf_t *b) {
    static const char *const cols[] = {"ip", "node", "kind", "state", "vhost", "status"};
    apiRange(req);
    const apr_int64_t limit = apiInt(req, "limit", 100, 1, API_LIMIT_MAX);
    if (req->error != NULL) {
        return MHD_HTTP_BAD_REQUEST;
    }
    const size_t ncols = sizeof(cols) / sizeof(cols[0]);
    sqlite3_stmt *stmt = apiPrepare(
        req, apr_psprintf(req->pool,
                          "SELECT time / 1e6 AS time, node, kind, state, ip, asn, country, vhost, local, host, token,"
                          " backend, method, uri, ua, status, duration, bytes_sent AS bytesSent,"
                          " request_length AS requestLength, reputation, abuse, flags FROM events"
                          " WHERE events.time >= :from AND events.time < :to%s ORDER BY events.time DESC"
                          " LIMIT :limit",
                          apiFilters(req, cols, ncols)));
    if (stmt == NULL) {
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    apiBindInt(stmt, ":from", req->from * APR_USEC_PER_SEC);
    apiBindInt(stmt, ":to", req->to * APR_USEC_PER_SEC);
    apiBindInt(stmt, ":limit", limit);
    apiBindFilters(req, stmt, cols, ncols);

    bufPrintf(b, "{\"from\": %lld, \"to\": %lld, \"events\": [", (long long) req->from, (long long) req->to);
    const int n = sqlite3_column_count(stmt);
    for (int row = 0; sqlite3_step(stmt) == SQLITE_ROW; ++row) {
        bufStr(b, row > 0 ? ", {" : "{");
        for (int c = 0; c < n; ++c) {
            bufPrintf(b, "%s\"%s\": ", c > 0 ? ", " : "", sqlite3_column_name(stmt, c));
            bufJsonColumn(b, stmt, c);
        }
        bufStr(b, "}");
    }
    bufStr(b, "]}");
    sqlite3_finalize(stmt);
    return MHD_HTTP_OK;
}

// /metrics: Prometheus text format
static int apiMetrics(api_req_t *req, api_buf_t *b) {
    sqlite3_stmt *stmt = apiPrepare(req, "SELECT last_seen / 1000000, batches, events, rejected FROM nodes"
                                         " WHERE name = ?");
    if (stmt == NULL) {
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    static const struct {
        const char *name;
        const char *type;
        const char *help;
    } metrics[] = {
        {"repudiator_statd_node_connected", "gauge", "1 if the node sent a batch within the last 90 seconds"},
        {"repudiator_statd_node_last_seen_seconds", "gauge", "Time of the last batch of the node"},
        {"repudiator_statd_node_batches_total", "counter", "Batches accepted from the node"},
        {"repudiator_statd_node_events_total", "counter", "Events received from the node"},
        {"repudiator_statd_node_rejected_total", "counter", "Streams of the node that were rejected"},
    };
    for (size_t m = 0; m < sizeof(metrics) / sizeof(metrics[0]); ++m) {
        bufPrintf(b, "# HELP %s %s\n# TYPE %s %s\n", metrics[m].name, metrics[m].help, metrics[m].name,
                  metrics[m].type);
        for (int i = 0; i < statd_cfg.nodes->nelts; ++i) {
            const statd_node_t *node = &APR_ARRAY_IDX(statd_cfg.nodes, i, statd_node_t);
            sqlite3_bind_text(stmt, 1, node->name, -1, SQLITE_STATIC);
            long long v[4] = {0, 0, 0, 0};
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                for (int c = 0; c < 4; ++c) {
                    v[c] = (long long) sqlite3_column_int64(stmt, c);
                }
            }
            sqlite3_reset(stmt);
            const long long value = m == 0 ? (v[0] > 0 && req->now - v[0] <= API_CONNECTED_WITHIN) : v[m - 1];
            bufPrintf(b, "%s{node=", metrics[m].name);
            bufLabel(b, node->name);
            bufPrintf(b, "} %lld\n", value);
        }
    }
    sqlite3_finalize(stmt);

    // The last complete minute: late events of a node's backlog may still be added to it
    const apr_int64_t minute = req->now - req->now % 60 - 60;
    stmt = apiPrepare(req, "SELECT kind, state, sum(count) FROM counts_minute WHERE time = ? GROUP BY kind, state");
    if (stmt == NULL) {
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    sqlite3_bind_int64(stmt, 1, minute);
    bufStr(b, "# HELP repudiator_statd_events_last_minute Events of all nodes in the last complete minute (sampled"
              " requests scaled up)\n# TYPE repudiator_statd_events_last_minute gauge\n");
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        bufStr(b, "repudiator_statd_events_last_minute{kind=");
        bufLabel(b, (const char *) sqlite3_column_text(stmt, 0));
        bufStr(b, ",state=");
        bufLabel(b, (const char *) sqlite3_column_text(stmt, 1));
        bufPrintf(b, "} %.15g\n", sqlite3_column_double(stmt, 2));
    }
    sqlite3_finalize(stmt);

    stmt = apiPrepare(req, "SELECT events FROM emergency_minute WHERE time = ? AND node = ?");
    if (stmt == NULL) {
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    bufStr(b, "# HELP repudiator_emergency_events Events of the node in the last complete minute that it sent in the"
              " emergency mode (0: not in the emergency mode)\n# TYPE repudiator_emergency_events gauge\n");
    for (int i = 0; i < statd_cfg.nodes->nelts; ++i) {
        const statd_node_t *node = &APR_ARRAY_IDX(statd_cfg.nodes, i, statd_node_t);
        sqlite3_bind_int64(stmt, 1, minute);
        sqlite3_bind_text(stmt, 2, node->name, -1, SQLITE_STATIC);
        const long long events = sqlite3_step(stmt) == SQLITE_ROW ? (long long) sqlite3_column_int64(stmt, 0) : 0;
        sqlite3_reset(stmt);
        bufStr(b, "repudiator_emergency_events{node=");
        bufLabel(b, node->name);
        bufPrintf(b, "} %lld\n", events);
    }
    sqlite3_finalize(stmt);
    return MHD_HTTP_OK;
}

// --------------------------------------------------------------------------------------------------------------------
// Server
// --------------------------------------------------------------------------------------------------------------------

static api_result_t apiRespond(struct MHD_Connection *conn, const int status, const char *type, api_buf_t *b) {
    struct MHD_Response *res = MHD_create_response_from_buffer(b->len, b->data, MHD_RESPMEM_MUST_FREE);
    if (res == NULL) {
        free(b->data);
        return MHD_NO;
    }
    MHD_add_response_header(res, MHD_HTTP_HEADER_CONTENT_TYPE, type);
    MHD_add_response_header(res, MHD_HTTP_HEADER_CACHE_CONTROL, "no-store");
    const api_result_t rc = MHD_queue_response(conn, (unsigned int) status, res);
    MHD_destroy_response(res);
    return rc;
}

static api_result_t apiHandler(__attribute__((unused)) void *cls, struct MHD_Connection *conn, const char *url,
                               const char *method, __attribute__((unused)) const char *version,
                               __attribute__((unused)) const char *upload, size_t *uploadSize,
                               __attribute__((unused)) void **conCls) {
    api_buf_t b = {NULL, 0, 0, 0};
    if (strcmp(method, MHD_HTTP_METHOD_GET) != 0 || *uploadSize != 0) {
        bufStr(&b, "{\"error\": \"only GET\"}");
        return apiRespond(conn, MHD_HTTP_METHOD_NOT_ALLOWED, "application/json", &b);
    }

    apr_pool_t *pool;
    apr_pool_create(&pool, api_pool);
    api_req_t req = {conn, pool, NULL, apr_time_sec(apr_time_now()), 0, 0};
    int status;
    const char *type = "application/json";
    if (strcmp(url, "/api/nodes") == 0) {
        status = apiNodes(&req, &b);
    } else if (strcmp(url, "/api/timeseries") == 0) {
        status = apiTimeseries(&req, &b);
    } else if (strcmp(url, "/api/top") == 0) {
        status = apiTop(&req, &b);
    } else if (strcmp(url, "/api/emergency") == 0) {
        status = apiEmergency(&req, &b);
    } else if (strcmp(url, "/api/events") == 0) {
        status = apiEvents(&req, &b);
    } else if (strcmp(url, "/metrics") == 0) {
        status = apiMetrics(&req, &b);
        type = "text/plain; version=0.0.4";
    } else {
        status = MHD_HTTP_NOT_FOUND;
        req.error = "unknown endpoint";
    }

    if (b.oom || req.error != NULL) {
        const char *error = b.oom ? "out of memory" : req.error;
        b.len = 0;
        b.oom = 0;
        bufStr(&b, "{\"error\": ");
        bufJsonString(&b, error);
        bufStr(&b, "}");
        type = "application/json";
        if (status == MHD_HTTP_OK) {
            status = MHD_HTTP_INTERNAL_SERVER_ERROR;
        }
    }
    apr_pool_destroy(pool);
    return apiRespond(conn, status, type, &b);
}

// Returns a listening socket or -1 with errno set
static int apiListenSocket(const apr_sockaddr_t *sa) {
    int fd = socket(sa->family == APR_INET6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (sa->family == APR_INET6) {
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on)); // like MHD_USE_IPv6 without dual stack
    }
    if (bind(fd, (const struct sockaddr *) &sa->sa, (socklen_t) sa->salen) != 0 || listen(fd, SOMAXCONN) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static int apiStart(void) {
    // Own allocator: the pools of the API thread share nothing with those of the main thread
    apr_allocator_t *allocator;
    apr_allocator_create(&allocator);
    apr_pool_create_ex(&api_pool, NULL, NULL, allocator);
    apr_allocator_owner_set(allocator, api_pool);
    if (sqlite3_open_v2(statd_cfg.database, &api_db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        logMsg(LOG_ERR, "api: can't open database %s: %s", statd_cfg.database, sqlite3_errmsg(api_db));
        return -1;
    }
    sqlite3_busy_timeout(api_db, 5000);
    // Like the writer: no temporary files for large sorts (private /tmp, not writable for the SELinux domain)
    sqlite3_exec(api_db, "PRAGMA temp_store = MEMORY", NULL, NULL, NULL);

    // The listening socket is ours, so a failed bind is logged with its reason (MHD_start_daemon only returns NULL)
    int fd = apiListenSocket(statd_cfg.apiListen);
    if (fd < 0) {
        logMsg(LOG_ERR, "api: can't listen on %s: %s", statd_cfg.apiListenName, strerror(errno));
        return -1;
    }
    unsigned int flags = MHD_USE_INTERNAL_POLLING_THREAD;
    if (statd_cfg.apiListen->family == APR_INET6) {
        flags |= MHD_USE_IPv6;
    }
    api_daemon = MHD_start_daemon(flags, statd_cfg.apiListen->port, NULL, NULL, apiHandler, NULL,
                                  MHD_OPTION_LISTEN_SOCKET, (MHD_socket) fd,
                                  MHD_OPTION_CONNECTION_LIMIT, (unsigned int) 64,
                                  MHD_OPTION_CONNECTION_TIMEOUT, (unsigned int) 30,
                                  MHD_OPTION_END);
    if (api_daemon == NULL) {
        close(fd); // MHD closes it in MHD_stop_daemon, but not when the start fails
        logMsg(LOG_ERR, "api: can't start the HTTP server on %s", statd_cfg.apiListenName);
        return -1;
    }
    logMsg(LOG_NOTICE, "api listening on %s", statd_cfg.apiListenName);
    return 0;
}

static void apiStop(void) {
    if (api_daemon != NULL) {
        MHD_stop_daemon(api_daemon);
        api_daemon = NULL;
    }
    sqlite3_close(api_db);
    api_db = NULL;
}
