// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// SQLite storage: raw events, aggregates (see aggregate.c) and the state of the nodes. Inserts are collected in a
// transaction that is committed once a second.

#define STORE_SCHEMA_VERSION        2
#define STORE_COMMIT_INTERVAL       apr_time_from_sec(1)
#define STORE_PRUNE_INTERVAL        apr_time_from_sec(3600)

static const char *const store_schema =
    "CREATE TABLE IF NOT EXISTS events ("
    " time INTEGER NOT NULL," // microseconds since 1970 (UTC)
    " node TEXT NOT NULL,"
    " kind TEXT NOT NULL,"
    " state TEXT NOT NULL,"
    " ip TEXT, asn INTEGER, country TEXT, vhost TEXT, local TEXT, host TEXT, token TEXT, backend TEXT,"
    " method TEXT, uri TEXT, ua TEXT, status INTEGER, duration REAL, bytes_sent INTEGER, request_length INTEGER,"
    " reputation REAL, abuse REAL, flags TEXT);"
    "CREATE INDEX IF NOT EXISTS events_time ON events(time);"
    "CREATE INDEX IF NOT EXISTS events_ip ON events(ip, time);"
    "CREATE TABLE IF NOT EXISTS nodes ("
    " name TEXT PRIMARY KEY,"
    " epoch INTEGER NOT NULL, seq INTEGER NOT NULL,"
    " last_seen INTEGER, address TEXT,"
    " batches INTEGER NOT NULL DEFAULT 0, events INTEGER NOT NULL DEFAULT 0, rejected INTEGER NOT NULL DEFAULT 0);"
    // Schema version 2: aggregates. time is the start of the minute or hour in seconds since 1970 (UTC); count, bytes
    // and duration are scaled up by the sample rate of the module, events is the number of events received.
    "CREATE TABLE IF NOT EXISTS counts_minute ("
    " time INTEGER NOT NULL, node TEXT NOT NULL, vhost TEXT NOT NULL, backend TEXT NOT NULL, token TEXT NOT NULL,"
    " kind TEXT NOT NULL, state TEXT NOT NULL, status INTEGER NOT NULL,"
    " count REAL NOT NULL, events INTEGER NOT NULL, bytes REAL NOT NULL, duration REAL NOT NULL,"
    " PRIMARY KEY (time, node, vhost, backend, token, kind, state, status)) WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS counts_hour ("
    " time INTEGER NOT NULL, node TEXT NOT NULL, vhost TEXT NOT NULL, backend TEXT NOT NULL, token TEXT NOT NULL,"
    " kind TEXT NOT NULL, state TEXT NOT NULL, status INTEGER NOT NULL,"
    " count REAL NOT NULL, events INTEGER NOT NULL, bytes REAL NOT NULL, duration REAL NOT NULL,"
    " PRIMARY KEY (time, node, vhost, backend, token, kind, state, status)) WITHOUT ROWID;"
    // Top lists: dim is ip, asn, country, path or ua. ok, fail and ips (see hll.c) only for asn, path and ua; added
    // without a new schema version (storeAddColumns), older versions leave them at their defaults.
    "CREATE TABLE IF NOT EXISTS top_minute ("
    " time INTEGER NOT NULL, dim TEXT NOT NULL, key TEXT NOT NULL,"
    " count REAL NOT NULL, acted REAL NOT NULL, error REAL NOT NULL,"
    " ok REAL NOT NULL DEFAULT 0, fail REAL NOT NULL DEFAULT 0, ips BLOB,"
    " PRIMARY KEY (time, dim, key)) WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS top_hour ("
    " time INTEGER NOT NULL, dim TEXT NOT NULL, key TEXT NOT NULL,"
    " count REAL NOT NULL, acted REAL NOT NULL, error REAL NOT NULL,"
    " ok REAL NOT NULL DEFAULT 0, fail REAL NOT NULL DEFAULT 0, ips BLOB,"
    " PRIMARY KEY (time, dim, key)) WITHOUT ROWID;"
    // Hours whose minutes changed and that have to be summed up (again)
    "CREATE TABLE IF NOT EXISTS rollup_pending (hour INTEGER PRIMARY KEY);"
    // Events with the flag emergency (the node was in the emergency mode) per minute or hour and node. Added without a
    // new schema version: older versions ignore the tables.
    "CREATE TABLE IF NOT EXISTS emergency_minute ("
    " time INTEGER NOT NULL, node TEXT NOT NULL, events INTEGER NOT NULL,"
    " PRIMARY KEY (time, node)) WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS emergency_hour ("
    " time INTEGER NOT NULL, node TEXT NOT NULL, events INTEGER NOT NULL,"
    " PRIMARY KEY (time, node)) WITHOUT ROWID;";

// Columns of the events table in the order of the insert statement
enum {
    COL_TIME = 1, COL_NODE, COL_KIND, COL_STATE, COL_IP, COL_ASN, COL_COUNTRY, COL_VHOST, COL_LOCAL, COL_HOST,
    COL_TOKEN, COL_BACKEND, COL_METHOD, COL_URI, COL_UA, COL_STATUS, COL_DURATION, COL_BYTES_SENT,
    COL_REQUEST_LENGTH, COL_REPUTATION, COL_ABUSE, COL_FLAGS, COL_COUNT = COL_FLAGS
};

static const char *const store_insert =
    "INSERT INTO events (time, node, kind, state, ip, asn, country, vhost, local, host, token, backend, method, uri,"
    " ua, status, duration, bytes_sent, request_length, reputation, abuse, flags)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

static const char *const store_node =
    "INSERT INTO nodes (name, epoch, seq, last_seen, address, batches, events, rejected)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT(name) DO UPDATE SET epoch = excluded.epoch, seq = excluded.seq, last_seen = excluded.last_seen,"
    " address = excluded.address, batches = excluded.batches, events = excluded.events,"
    " rejected = excluded.rejected";

// JSON field of an event and the column it goes to
typedef enum { FIELD_TEXT, FIELD_INT, FIELD_REAL } field_type_t;

static const struct {
    const char *name;
    int column;
    field_type_t type;
} store_fields[] = {
    {"kind", COL_KIND, FIELD_TEXT}, {"state", COL_STATE, FIELD_TEXT}, {"ip", COL_IP, FIELD_TEXT},
    {"asn", COL_ASN, FIELD_INT}, {"country", COL_COUNTRY, FIELD_TEXT}, {"vhost", COL_VHOST, FIELD_TEXT},
    {"local", COL_LOCAL, FIELD_TEXT}, {"host", COL_HOST, FIELD_TEXT}, {"token", COL_TOKEN, FIELD_TEXT},
    {"backend", COL_BACKEND, FIELD_TEXT}, {"method", COL_METHOD, FIELD_TEXT}, {"uri", COL_URI, FIELD_TEXT},
    {"ua", COL_UA, FIELD_TEXT}, {"status", COL_STATUS, FIELD_INT}, {"duration", COL_DURATION, FIELD_REAL},
    {"bytesSent", COL_BYTES_SENT, FIELD_INT}, {"requestLength", COL_REQUEST_LENGTH, FIELD_INT},
    {"reputation", COL_REPUTATION, FIELD_REAL}, {"abuse", COL_ABUSE, FIELD_REAL},
};

static void aggregateFlushCounters(void);
static void aggregateFinalize(void);

static sqlite3 *store_db = NULL;
static sqlite3_stmt *store_insert_stmt = NULL;
static sqlite3_stmt *store_node_stmt = NULL;
static int store_in_tx = 0;
static apr_time_t store_tx_started = 0;
static apr_time_t store_last_prune = 0;

static int storeExec(const char *sql) {
    char *msg = NULL;
    if (sqlite3_exec(store_db, sql, NULL, NULL, &msg) != SQLITE_OK) {
        logMsg(LOG_ERR, "database: %s: %s", sql, msg != NULL ? msg : sqlite3_errmsg(store_db));
        sqlite3_free(msg);
        return -1;
    }
    return 0;
}

// Restores the stream state of the configured nodes
static void storeLoadNodes(void) {
    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(store_db, "SELECT name, epoch, seq, last_seen, address, batches, events, rejected FROM nodes",
                           -1, &stmt, NULL) != SQLITE_OK) {
        return;
    }
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *name = (const char *) sqlite3_column_text(stmt, 0);
        statd_node_t *node = name != NULL ? findNode(name, strlen(name)) : NULL;
        if (node == NULL) {
            continue;
        }
        node->epoch = (uint64_t) sqlite3_column_int64(stmt, 1);
        node->seq = (uint64_t) sqlite3_column_int64(stmt, 2);
        node->lastSeen = (apr_time_t) sqlite3_column_int64(stmt, 3);
        const char *address = (const char *) sqlite3_column_text(stmt, 4);
        apr_cpystrn(node->address, address != NULL ? address : "", sizeof(node->address));
        node->batches = (uint64_t) sqlite3_column_int64(stmt, 5);
        node->events = (uint64_t) sqlite3_column_int64(stmt, 6);
        node->rejected = (uint64_t) sqlite3_column_int64(stmt, 7);
    }
    sqlite3_finalize(stmt);
}

// Adds the columns ok, fail and ips to the top lists of a database of an older version (one by one, so a database
// that got only some of them, whyever, is completed)
static int storeAddColumns(void) {
    static const char *const tables[] = {"top_minute", "top_hour"};
    static const char *const columns[][2] = {
        {"ok", "REAL NOT NULL DEFAULT 0"}, {"fail", "REAL NOT NULL DEFAULT 0"}, {"ips", "BLOB"}
    };
    for (size_t t = 0; t < sizeof(tables) / sizeof(tables[0]); ++t) {
        for (size_t c = 0; c < sizeof(columns) / sizeof(columns[0]); ++c) {
            char sql[128];
            sqlite3_stmt *stmt;
            snprintf(sql, sizeof(sql), "SELECT %s FROM %s LIMIT 0", columns[c][0], tables[t]);
            if (sqlite3_prepare_v2(store_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
                sqlite3_finalize(stmt);
                continue;
            }
            snprintf(sql, sizeof(sql), "ALTER TABLE %s ADD COLUMN %s %s", tables[t], columns[c][0], columns[c][1]);
            if (storeExec(sql) != 0) {
                return -1;
            }
            logMsg(LOG_NOTICE, "database: added the column %s to %s", columns[c][0], tables[t]);
        }
    }
    return 0;
}

static int storeOpen(const char *path) {
    if (sqlite3_open_v2(path, &store_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        logMsg(LOG_ERR, "can't open database %s: %s", path, sqlite3_errmsg(store_db));
        return -1;
    }
    sqlite3_busy_timeout(store_db, 5000);
    if (hllRegister(store_db) != 0) {
        logMsg(LOG_ERR, "database: can't register the functions: %s", sqlite3_errmsg(store_db));
        return -1;
    }

    // temp_store: sorts of the hour rollup must not spill into temporary files: /tmp and /var/tmp are private
    // (PrivateTmp) and not writable for the SELinux domain, and the failed write aborts the whole transaction
    if (storeExec("PRAGMA journal_mode = WAL") != 0 || storeExec("PRAGMA synchronous = NORMAL") != 0
        || storeExec("PRAGMA temp_store = MEMORY") != 0 || storeExec(store_schema) != 0 || storeAddColumns() != 0) {
        return -1;
    }

    sqlite3_stmt *stmt;
    int version = 0;
    if (sqlite3_prepare_v2(store_db, "PRAGMA user_version", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            version = sqlite3_column_int(stmt, 0);
        }
        sqlite3_finalize(stmt);
    }
    if (version > STORE_SCHEMA_VERSION) {
        logMsg(LOG_ERR, "database %s has schema version %d, this version knows %d", path, version,
               STORE_SCHEMA_VERSION);
        return -1;
    }
    char sql[64];
    snprintf(sql, sizeof(sql), "PRAGMA user_version = %d", STORE_SCHEMA_VERSION);
    if (version < STORE_SCHEMA_VERSION && storeExec(sql) != 0) {
        return -1;
    }

    if (sqlite3_prepare_v2(store_db, store_insert, -1, &store_insert_stmt, NULL) != SQLITE_OK
        || sqlite3_prepare_v2(store_db, store_node, -1, &store_node_stmt, NULL) != SQLITE_OK) {
        logMsg(LOG_ERR, "database: %s", sqlite3_errmsg(store_db));
        return -1;
    }

    storeLoadNodes();
    store_last_prune = 0;
    return 0;
}

static void storeBegin(const apr_time_t now) {
    if (!store_in_tx && storeExec("BEGIN") == 0) {
        store_in_tx = 1;
        store_tx_started = now;
    }
}

static void storeSaveNode(statd_node_t *node) {
    sqlite3_stmt *s = store_node_stmt;
    sqlite3_bind_text(s, 1, node->name, -1, SQLITE_STATIC);
    sqlite3_bind_int64(s, 2, (sqlite3_int64) node->epoch);
    sqlite3_bind_int64(s, 3, (sqlite3_int64) node->seq);
    sqlite3_bind_int64(s, 4, (sqlite3_int64) node->lastSeen);
    sqlite3_bind_text(s, 5, node->address, -1, SQLITE_STATIC);
    sqlite3_bind_int64(s, 6, (sqlite3_int64) node->batches);
    sqlite3_bind_int64(s, 7, (sqlite3_int64) node->events);
    sqlite3_bind_int64(s, 8, (sqlite3_int64) node->rejected);
    if (sqlite3_step(s) != SQLITE_DONE) {
        logMsg(LOG_ERR, "database: saving node %s: %s", node->name, sqlite3_errmsg(store_db));
    }
    sqlite3_reset(s);
    node->dirty = 0;
}

static void storeCommit(void) {
    if (!store_in_tx) {
        return;
    }
    // An I/O or full error rolls the whole transaction back: its events are lost, the counters still go in
    if (sqlite3_get_autocommit(store_db)) {
        logMsg(LOG_ERR, "database: the transaction was rolled back after an error");
        store_in_tx = 0;
    }
    for (int i = 0; i < statd_cfg.nodes->nelts; ++i) {
        statd_node_t *node = &APR_ARRAY_IDX(statd_cfg.nodes, i, statd_node_t);
        if (node->dirty) {
            storeSaveNode(node);
        }
    }
    aggregateFlushCounters();
    if (storeExec("COMMIT") != 0) {
        storeExec("ROLLBACK");
    }
    store_in_tx = 0;
}

// Parses the time of an event ("2026-12-10T11:25:33.766658Z") into microseconds. Returns -1 if it is invalid.
static sqlite3_int64 storeParseTime(const char *s) {
    struct tm tm;
    int usec = 0;
    memset(&tm, 0, sizeof(tm));
    if (sscanf(s, "%4d-%2d-%2dT%2d:%2d:%2d.%6dZ", &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour, &tm.tm_min,
               &tm.tm_sec, &usec) != 7) {
        return -1;
    }
    tm.tm_year -= 1900;
    tm.tm_mon -= 1;
    const time_t t = timegm(&tm);
    return t == (time_t) -1 ? -1 : (sqlite3_int64) t * 1000000 + usec;
}

// Joins the names of the flags array with commas into buf
static void storeFlags(const JsonValue *v, char *buf, const size_t size) {
    buf[0] = '\0';
    if (v->type != TYPE_ARRAY) {
        return;
    }
    for (size_t i = 0; i < v->arrayValue.count; ++i) {
        const JsonValue *item = v->arrayValue.items[i];
        if (item->type == TYPE_STRING) {
            if (buf[0] != '\0') {
                apr_cpystrn(buf + strlen(buf), ",", size - strlen(buf));
            }
            apr_cpystrn(buf + strlen(buf), item->stringValue, size - strlen(buf));
        }
    }
}

// Stores one event of node. Returns 0, or -1 if the event lacks its time, kind or state.
static int storeEvent(const statd_node_t *node, const JsonValue *ev) {
    sqlite3_stmt *s = store_insert_stmt;
    sqlite3_clear_bindings(s);
    sqlite3_bind_text(s, COL_NODE, node->name, -1, SQLITE_STATIC);

    int required = 0;
    char flags[128];
    for (size_t i = 0; i < ev->objectValue.count; ++i) {
        const char *key = ev->objectValue.pairs[i].key;
        const JsonValue *v = ev->objectValue.pairs[i].value;

        if (strcmp(key, "time") == 0) {
            const sqlite3_int64 t = v->type == TYPE_STRING ? storeParseTime(v->stringValue) : -1;
            if (t >= 0) {
                sqlite3_bind_int64(s, COL_TIME, t);
                required |= 1;
            }
            continue;
        }
        if (strcmp(key, "flags") == 0) {
            storeFlags(v, flags, sizeof(flags));
            if (flags[0] != '\0') {
                sqlite3_bind_text(s, COL_FLAGS, flags, -1, SQLITE_TRANSIENT);
            }
            continue;
        }
        for (size_t f = 0; f < sizeof(store_fields) / sizeof(store_fields[0]); ++f) {
            if (strcmp(key, store_fields[f].name) != 0) {
                continue;
            }
            const int col = store_fields[f].column;
            if (store_fields[f].type == FIELD_TEXT && v->type == TYPE_STRING) {
                sqlite3_bind_text(s, col, v->stringValue, -1, SQLITE_STATIC);
                required |= col == COL_KIND ? 2 : col == COL_STATE ? 4 : 0;
            } else if (store_fields[f].type == FIELD_INT && v->type == TYPE_NUMBER) {
                sqlite3_bind_int64(s, col, (sqlite3_int64) v->numberValue);
            } else if (store_fields[f].type == FIELD_REAL && v->type == TYPE_NUMBER) {
                sqlite3_bind_double(s, col, v->numberValue);
            }
            break;
        }
    }

    int rc = 0;
    if (required != 7) {
        rc = -1;
    } else if (sqlite3_step(s) != SQLITE_DONE) {
        logMsg(LOG_ERR, "database: inserting an event: %s", sqlite3_errmsg(store_db));
    }
    sqlite3_reset(s);
    return rc;
}

// Deletes raw events older than RawRetention, once an hour
static void storePrune(const apr_time_t now) {
    if (now - store_last_prune < STORE_PRUNE_INTERVAL) {
        return;
    }
    store_last_prune = now;

    storeCommit();
    const sqlite3_int64 limit = (sqlite3_int64) (now - apr_time_from_sec((apr_time_t) statd_cfg.rawRetention * 86400));
    char sql[96];
    snprintf(sql, sizeof(sql), "DELETE FROM events WHERE time < %lld", (long long) limit);
    if (storeExec(sql) == 0 && sqlite3_changes(store_db) > 0) {
        logMsg(LOG_INFO, "deleted %d raw events older than %d days", sqlite3_changes(store_db),
               statd_cfg.rawRetention);
    }
}

// Commits the transaction once it is old enough, and prunes
static void storeTick(const apr_time_t now) {
    if (store_in_tx && now - store_tx_started >= STORE_COMMIT_INTERVAL) {
        storeCommit();
    }
    storePrune(now);
}

static void storeClose(void) {
    storeCommit();
    aggregateFinalize();
    sqlite3_finalize(store_insert_stmt);
    sqlite3_finalize(store_node_stmt);
    sqlite3_close(store_db);
    store_db = NULL;
}
