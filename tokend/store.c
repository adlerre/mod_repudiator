// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// SQLite storage of repudiator-tokend: requests, tokens and the audit log. One connection, used by the main loop only
// (the HTTP server runs in it as well). Times are seconds since 1970 (UTC). Secrets of links and tokens are only
// stored as SHA-256 (hex): a token can't be shown again after its retrieval, only issued anew.
//
// Statuses of a request: unconfirmed (e-mail address not confirmed yet), pending (waits for the admin), rejected,
// approved (a token was issued for it). Statuses of a token: issued (retrieval link sent), delivered (retrieved),
// revoked; an expired token keeps its status, exp tells.

#define STORE_SCHEMA_VERSION 1

static const char *const store_schema =
    // AUTOINCREMENT: ids of deleted requests (expired, unconfirmed) are never reused, the audit log refers to them
    "CREATE TABLE IF NOT EXISTS requests ("
    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " created INTEGER NOT NULL,"
    " status TEXT NOT NULL,"
    " name TEXT NOT NULL, email TEXT NOT NULL, organization TEXT NOT NULL, purpose TEXT NOT NULL,"
    " nets TEXT,"                 // networks the user asked for, comma separated
    " rate REAL,"                 // requests per second the user asked for
    " lang TEXT NOT NULL,"        // language of the form: de or en, used for the mails
    " client_ip TEXT,"            // address the request came from
    " confirm_hash TEXT,"         // SHA-256 of the confirmation link value; NULL once confirmed
    " confirm_expires INTEGER,"
    " renews INTEGER REFERENCES tokens(id)," // request for the renewal of this token
    " decided_by TEXT, decided INTEGER, reason TEXT);"
    "CREATE INDEX IF NOT EXISTS requests_status ON requests(status, created);"
    "CREATE INDEX IF NOT EXISTS requests_email ON requests(email, status);"
    "CREATE INDEX IF NOT EXISTS requests_client ON requests(client_ip, status);"
    "CREATE TABLE IF NOT EXISTS tokens ("
    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " request INTEGER REFERENCES requests(id),"
    " token_id TEXT NOT NULL UNIQUE," // id in the payload, in logs and in the revoke list
    " kid TEXT NOT NULL,"
    " payload TEXT NOT NULL,"         // JSON of the payload
    " token_hash TEXT NOT NULL,"      // SHA-256 of the token
    " exp INTEGER NOT NULL,"
    " status TEXT NOT NULL,"
    " created INTEGER NOT NULL, created_by TEXT NOT NULL,"
    " retrieve_hash TEXT, retrieve_expires INTEGER," // one-time retrieval link; NULL once used
    " delivered INTEGER,"
    " revoked INTEGER, revoked_by TEXT, revoke_reason TEXT,"
    " quota REAL, quota_period TEXT," // requests per day or month (quota_period day or month), NULL: none
    " quota_used REAL, quota_checked INTEGER," // requests in the current period, as last counted by statd
    " suspended_until INTEGER,"       // over its quota: in the revocation list until the next period starts
    " reminded INTEGER,"              // reminder mail before the expiry sent
    " renew_hash TEXT, renew_expires INTEGER," // link of the reminder to a renewal request; NULL once used
    " replaces INTEGER REFERENCES tokens(id));"
    "CREATE INDEX IF NOT EXISTS tokens_status ON tokens(status, exp);"
    "CREATE TABLE IF NOT EXISTS audit ("
    " id INTEGER PRIMARY KEY,"
    " time INTEGER NOT NULL,"
    " actor TEXT NOT NULL,"           // REMOTE_USER of the admin, or system / the e-mail address of the user
    " action TEXT NOT NULL,"
    " request INTEGER, token INTEGER,"
    " detail TEXT);"
    "CREATE INDEX IF NOT EXISTS audit_time ON audit(time);";

static sqlite3 *store_db = NULL;

static int storeExec(const char *sql) {
    char *msg = NULL;
    if (sqlite3_exec(store_db, sql, NULL, NULL, &msg) != SQLITE_OK) {
        logMsg(LOG_ERR, "database: %s: %s", sql, msg != NULL ? msg : sqlite3_errmsg(store_db));
        sqlite3_free(msg);
        return -1;
    }
    return 0;
}

static int storeOpen(const char *path) {
    if (sqlite3_open_v2(path, &store_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        logMsg(LOG_ERR, "can't open database %s: %s", path, sqlite3_errmsg(store_db));
        return -1;
    }
    sqlite3_busy_timeout(store_db, 5000);

    // temp_store: no temporary files (private /tmp, not writable for the SELinux domain), as in repudiator-statd
    if (storeExec("PRAGMA journal_mode = WAL") != 0 || storeExec("PRAGMA synchronous = NORMAL") != 0
        || storeExec("PRAGMA temp_store = MEMORY") != 0 || storeExec("PRAGMA foreign_keys = ON") != 0
        || storeExec(store_schema) != 0) {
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
    return 0;
}

static sqlite3_stmt *storePrepare(const char *sql) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(store_db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        logMsg(LOG_ERR, "database: %s: %s", sql, sqlite3_errmsg(store_db));
        return NULL;
    }
    return stmt;
}

// Writes an entry of the audit log; request and token are row ids or 0
static void storeAudit(const char *actor, const char *action, const sqlite3_int64 request, const sqlite3_int64 token,
                       const char *detail) {
    sqlite3_stmt *s = storePrepare("INSERT INTO audit (time, actor, action, request, token, detail)"
                                   " VALUES (?, ?, ?, ?, ?, ?)");
    if (s == NULL) {
        return;
    }
    sqlite3_bind_int64(s, 1, (sqlite3_int64) apr_time_sec(apr_time_now()));
    sqlite3_bind_text(s, 2, actor, -1, SQLITE_STATIC);
    sqlite3_bind_text(s, 3, action, -1, SQLITE_STATIC);
    if (request > 0) {
        sqlite3_bind_int64(s, 4, request);
    }
    if (token > 0) {
        sqlite3_bind_int64(s, 5, token);
    }
    if (detail != NULL) {
        sqlite3_bind_text(s, 6, detail, -1, SQLITE_STATIC);
    }
    if (sqlite3_step(s) != SQLITE_DONE) {
        logMsg(LOG_ERR, "database: audit %s: %s", action, sqlite3_errmsg(store_db));
    }
    sqlite3_finalize(s);
}

static void storeClose(void) {
    sqlite3_close(store_db);
    store_db = NULL;
}
