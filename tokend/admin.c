// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Admin view (/api/admin/..., protected by the login of the web server in front) and the retrieval of a token:
//
//   GET  /api/admin/config                       settings for the view, the login of the admin
//   GET  /api/admin/requests?status=pending|unconfirmed|rejected|approved|all
//   GET  /api/admin/tokens?status=active|issued|revoked|expired|all
//   GET  /api/admin/audit?request=ID&token=ID&limit=N
//   POST /api/admin/approve   {"request", "id", "exp", "nets", "damp", "rate", "burst", "conc"}
//   POST /api/admin/reject    {"request", "reason"}
//   POST /api/admin/revoke    {"token", "reason", "notify"}
//   POST /api/admin/link      {"token"}               new retrieval link of a token not retrieved yet
//   POST /api/admin/renew     {"token", "id", "exp", ...} new token; the old one is revoked when it is retrieved
//   POST /api/admin/quota     {"token", "quota", "quotaPeriod"} sets (or with quota null removes) the quota
//
// approve and renew take "quota" (requests, or null) and "quotaPeriod" ("day" or "month", UTC) too; quotas need
// StatsApi. Approving a renewal request (from the reminder mail) works like renew: the new token replaces the old one.
//   POST /api/retrieve        {"code"}                public: shows the token once
//
// The login of the admin comes in AdminUserHeader from a TrustedProxy (the web server sets it from REMOTE_USER);
// without it the admin endpoints answer 403. The token itself is not stored: it is recreated from the stored payload
// and the key at the retrieval, and only shown then.

#define ADMIN_LIST_MAX      500
#define ADMIN_MAX_REASON    1000

// --------------------------------------------------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------------------------------------------------

// The value of column i as JSON
static void bufJsonColumn(api_buf_t *b, sqlite3_stmt *stmt, const int i) {
    switch (sqlite3_column_type(stmt, i)) {
        case SQLITE_INTEGER:
            bufPrintf(b, "%lld", (long long) sqlite3_column_int64(stmt, i));
            break;
        case SQLITE_FLOAT: {
            char num[32];
            snprintf(num, sizeof(num), "%.15g", sqlite3_column_double(stmt, i));
            bufStr(b, num);
            break;
        }
        case SQLITE_TEXT:
            bufJsonString(b, (const char *) sqlite3_column_text(stmt, i));
            break;
        default:
            bufStr(b, "null");
    }
}

// The rows of stmt as a JSON array of objects, keyed by the column names
static void bufJsonRows(api_buf_t *b, sqlite3_stmt *stmt) {
    const int n = sqlite3_column_count(stmt);
    bufStr(b, "[");
    int first = 1;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        bufStr(b, first ? "{" : ", {");
        first = 0;
        for (int i = 0; i < n; ++i) {
            if (i > 0) {
                bufStr(b, ", ");
            }
            bufJsonString(b, sqlite3_column_name(stmt, i));
            bufStr(b, ": ");
            bufJsonColumn(b, stmt, i);
        }
        bufStr(b, "}");
    }
    bufStr(b, "]");
}

// The login of the admin; NULL and req->error set if it is missing or not from a TrustedProxy
static const char *adminActor(api_req_t *req) {
    int trusted;
    requestPeer(req, &trusted);
    const char *user = trusted ? MHD_lookup_connection_value(req->conn, MHD_HEADER_KIND, tokend_cfg.adminHeader)
                               : NULL;
    if (user == NULL || *user == '\0' || strlen(user) > 128 || !validText(user, 0)) {
        req->error = "no admin login";
        return NULL;
    }
    return apr_pstrdup(req->pool, user);
}

// A number field: def if missing or null; sets req->error if it is no number in [min, max]
static double adminNumber(api_req_t *req, JsonValue *obj, const char *key, const double def, const double min,
                          const double max) {
    const JsonValue *v = getValue(obj, key);
    if (v == NULL || v->type == TYPE_NULL) {
        return def;
    }
    if (v->type != TYPE_NUMBER || !(v->numberValue >= min && v->numberValue <= max)) {
        if (req->error == NULL) {
            req->error = apr_psprintf(req->pool, "invalid %s", key);
        }
        return def;
    }
    return v->numberValue;
}

// An optional reason of 0 to ADMIN_MAX_REASON bytes ("" if missing)
static const char *adminReason(api_req_t *req, JsonValue *obj) {
    const char *s = requestField(req->pool, obj, "reason");
    if (s == NULL) {
        return "";
    }
    if (strlen(s) > ADMIN_MAX_REASON || !validText(s, 1)) {
        req->error = "invalid reason";
        return NULL;
    }
    return s;
}

// Reads the values of a token from obj into spec: id (defaultId if missing or empty), exp, nets (array of strings),
// damp, rate, burst, conc
static void adminTokenSpec(api_req_t *req, JsonValue *obj, token_spec_t *spec, const char *defaultId) {
    tokenSpecInit(req->pool, spec);
    spec->id = requestField(req->pool, obj, "id");
    if (spec->id == NULL || *spec->id == '\0') {
        spec->id = defaultId;
    }
    spec->exp = (apr_int64_t) adminNumber(req, obj, "exp", 0, (double) req->now + 60, (double) req->now + 3650.0 * 86400);
    if (req->error == NULL && spec->exp == 0) {
        req->error = "invalid exp";
    }
    const JsonValue *nets = getValue(obj, "nets");
    if (nets != NULL && nets->type == TYPE_ARRAY) {
        for (size_t i = 0; i < nets->arrayValue.count; ++i) {
            const JsonValue *net = nets->arrayValue.items[i];
            if (net->type != TYPE_STRING) {
                req->error = "invalid nets";
                return;
            }
            APR_ARRAY_PUSH(spec->nets, const char *) = apr_pstrdup(req->pool, net->stringValue);
        }
    } else if (nets != NULL && nets->type != TYPE_NULL) {
        req->error = "invalid nets";
    }
    spec->damp = adminNumber(req, obj, "damp", -1.0, 0.0, 1.0);
    spec->rate = adminNumber(req, obj, "rate", -1.0, 0.0, TOKEN_MAX_LIMIT);
    spec->burst = adminNumber(req, obj, "burst", -1.0, 0.0, TOKEN_MAX_LIMIT);
    spec->conc = adminNumber(req, obj, "conc", -1.0, 0.0, TOKEN_MAX_LIMIT);
    if (req->error == NULL) {
        const char *err = tokenSpecCheck(req->pool, spec);
        if (err != NULL) {
            req->error = err;
        }
    }
}

// The quota of obj: *limit (0 = none) and *period ("day" or "month"); sets req->error if invalid
static void adminQuota(api_req_t *req, JsonValue *obj, double *limit, const char **period) {
    *limit = adminNumber(req, obj, "quota", 0, 1, 1e12);
    *period = NULL;
    if (*limit <= 0) {
        return;
    }
    if (tokend_cfg.statsApi == NULL) {
        req->error = "quotas need StatsApi";
        return;
    }
    const char *v = requestField(req->pool, obj, "quotaPeriod");
    if (v == NULL || (strcmp(v, "day") != 0 && strcmp(v, "month") != 0)) {
        req->error = "invalid quotaPeriod";
        return;
    }
    *period = v;
}

// A date for the mails: YYYY-MM-DD (UTC)
static const char *adminDate(apr_pool_t *p, const apr_int64_t t) {
    const time_t tt = (time_t) t;
    struct tm tm;
    char buf[16];
    gmtime_r(&tt, &tm);
    strftime(buf, sizeof(buf), "%Y-%m-%d", &tm);
    return apr_pstrdup(p, buf);
}

// The user of a request: name, e-mail, organization and language
typedef struct {
    sqlite3_int64 id;
    const char *status;
    const char *name;
    const char *email;
    const char *organization;
    const char *lang;
    sqlite3_int64 renews; // token the request renews, 0 = none
} admin_request_t;

// Loads request id; returns 0, or -1 if there is none
static int adminLoadRequest(api_req_t *req, const sqlite3_int64 id, admin_request_t *out) {
    sqlite3_stmt *s = storePrepare("SELECT status, name, email, organization, lang, renews FROM requests WHERE id = ?");
    int rc = -1;
    if (s != NULL) {
        sqlite3_bind_int64(s, 1, id);
        if (sqlite3_step(s) == SQLITE_ROW) {
            out->id = id;
            out->status = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 0));
            out->name = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 1));
            out->email = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 2));
            out->organization = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 3));
            out->lang = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 4));
            out->renews = sqlite3_column_int64(s, 5);
            rc = 0;
        }
    }
    sqlite3_finalize(s);
    return rc;
}

// A token as the admin endpoints need it
typedef struct {
    sqlite3_int64 id;
    sqlite3_int64 request;
    const char *tokenId;
    const char *status;
    apr_int64_t exp;
} admin_token_t;

static int adminLoadToken(api_req_t *req, const sqlite3_int64 id, admin_token_t *out) {
    sqlite3_stmt *s = storePrepare("SELECT request, token_id, status, exp FROM tokens WHERE id = ?");
    int rc = -1;
    if (s != NULL) {
        sqlite3_bind_int64(s, 1, id);
        if (sqlite3_step(s) == SQLITE_ROW) {
            out->id = id;
            out->request = sqlite3_column_int64(s, 0);
            out->tokenId = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 1));
            out->status = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 2));
            out->exp = sqlite3_column_int64(s, 3);
            rc = 0;
        }
    }
    sqlite3_finalize(s);
    return rc;
}

static int adminTokenIdExists(const char *tokenId) {
    sqlite3_stmt *s = storePrepare("SELECT 1 FROM tokens WHERE token_id = ?");
    int exists = 0;
    if (s != NULL) {
        sqlite3_bind_text(s, 1, tokenId, -1, SQLITE_STATIC);
        exists = sqlite3_step(s) == SQLITE_ROW;
    }
    sqlite3_finalize(s);
    return exists;
}

// Sets a new retrieval link of token row id and mails it to the user of r. Returns 0 or -1 (req->error set).
static int adminSendLink(api_req_t *req, const sqlite3_int64 id, const char *tokenId, const apr_int64_t exp,
                         const admin_request_t *r) {
    const char *code = requestCode(req->pool);
    sqlite3_stmt *s = code != NULL ? storePrepare("UPDATE tokens SET retrieve_hash = ?, retrieve_expires = ? WHERE id = ?")
                                   : NULL;
    int rc = s != NULL ? SQLITE_OK : SQLITE_ERROR;
    if (s != NULL) {
        sqlite3_bind_text(s, 1, tokenHash(req->pool, code), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(s, 2, req->now + (sqlite3_int64) tokend_cfg.retrieveDays * 86400);
        sqlite3_bind_int64(s, 3, id);
        rc = sqlite3_step(s);
    }
    sqlite3_finalize(s);
    if (rc != SQLITE_DONE) {
        req->error = "internal error";
        return -1;
    }
    const char *link = apr_pstrcat(req->pool, tokend_cfg.publicUrl, "retrieve.html?lang=", r->lang, "#", code, NULL);
    const char *const vars[] = {"name", r->name, "organization", r->organization, "id", tokenId,
                                "expires", adminDate(req->pool, exp), "link", link,
                                "days", apr_itoa(req->pool, tokend_cfg.retrieveDays), NULL};
    if (mailSend(req->pool, r->email, r->lang, "approved", vars) != 0) {
        req->error = "the mail could not be sent";
        return -1;
    }
    return 0;
}

// Issues the token of spec for request r (replacing the token row replaces, or 0) and mails the retrieval link. Runs
// in the caller's transaction. Returns the row id of the token, or -1 (req->error set).
static sqlite3_int64 adminIssue(api_req_t *req, const admin_request_t *r, const token_spec_t *spec,
                                const sqlite3_int64 replaces, const char *actor, const double quota,
                                const char *quotaPeriod) {
    if (adminTokenIdExists(spec->id)) {
        req->error = "token id exists";
        return -1;
    }
    const char *err = NULL;
    const char *token = tokenCreate(req->pool, tokend_cfg.signKey, spec, &err);
    if (token == NULL) {
        req->error = err;
        return -1;
    }
    sqlite3_stmt *s = storePrepare("INSERT INTO tokens (request, token_id, kid, payload, token_hash, exp, status,"
                                   " created, created_by, replaces, quota, quota_period)"
                                   " VALUES (?, ?, ?, ?, ?, ?, 'issued', ?, ?, ?, ?, ?)");
    if (s == NULL) {
        req->error = "internal error";
        return -1;
    }
    sqlite3_bind_int64(s, 1, r->id);
    sqlite3_bind_text(s, 2, spec->id, -1, SQLITE_STATIC);
    sqlite3_bind_text(s, 3, tokend_cfg.signKey->kid, -1, SQLITE_STATIC);
    sqlite3_bind_text(s, 4, tokenPayload(req->pool, spec), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(s, 5, tokenHash(req->pool, token), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(s, 6, spec->exp);
    sqlite3_bind_int64(s, 7, req->now);
    sqlite3_bind_text(s, 8, actor, -1, SQLITE_STATIC);
    if (replaces > 0) {
        sqlite3_bind_int64(s, 9, replaces);
    }
    if (quota > 0) {
        sqlite3_bind_double(s, 10, quota);
        sqlite3_bind_text(s, 11, quotaPeriod, -1, SQLITE_STATIC);
    }
    const int rc = sqlite3_step(s);
    sqlite3_finalize(s);
    if (rc != SQLITE_DONE) {
        logMsg(LOG_ERR, "database: storing a token: %s", sqlite3_errmsg(store_db));
        req->error = "internal error";
        return -1;
    }
    const sqlite3_int64 id = sqlite3_last_insert_rowid(store_db);
    if (adminSendLink(req, id, spec->id, spec->exp, r) != 0) {
        return -1;
    }
    return id;
}

static const char *adminNextId(apr_pool_t *p, const char *tokenId);

// Runs the changes of an admin action in one transaction: BEGIN here, COMMIT or ROLLBACK in adminEnd
static int adminBegin(api_req_t *req) {
    if (storeExec("BEGIN IMMEDIATE") != 0) {
        req->error = "internal error";
        return -1;
    }
    return 0;
}

static void adminEnd(api_req_t *req) {
    if (req->error != NULL || storeExec("COMMIT") != 0) {
        storeExec("ROLLBACK");
        if (req->error == NULL) {
            req->error = "internal error";
        }
    }
}

// The status code of a failed admin action
static int adminFailed(const api_req_t *req) {
    if (strcmp(req->error, "no admin login") == 0) {
        return MHD_HTTP_FORBIDDEN;
    }
    if (strcmp(req->error, "internal error") == 0 || strcmp(req->error, "the mail could not be sent") == 0) {
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    if (strstr(req->error, "not found") != NULL) {
        return MHD_HTTP_NOT_FOUND;
    }
    if (strstr(req->error, "exists") != NULL || strstr(req->error, "status") != NULL) {
        return MHD_HTTP_CONFLICT;
    }
    return MHD_HTTP_BAD_REQUEST;
}

// The body of an admin POST and the login; NULL with req->error set otherwise
static JsonValue *adminPost(api_req_t *req, const char **actor) {
    *actor = adminActor(req);
    if (*actor == NULL) {
        return NULL;
    }
    return requestBody(req);
}

// --------------------------------------------------------------------------------------------------------------------
// Lists
// --------------------------------------------------------------------------------------------------------------------

static const char *adminArg(const api_req_t *req, const char *name) {
    const char *v = MHD_lookup_connection_value(req->conn, MHD_GET_ARGUMENT_KIND, name);
    return v != NULL && *v != '\0' ? v : NULL;
}

static int adminGetOnly(api_req_t *req) {
    if (strcmp(req->method, MHD_HTTP_METHOD_GET) != 0) {
        req->error = "only GET";
        return MHD_HTTP_METHOD_NOT_ALLOWED;
    }
    return adminActor(req) == NULL ? MHD_HTTP_FORBIDDEN : 0;
}

// GET /api/admin/config
static int adminConfig(api_req_t *req, api_buf_t *b) {
    const int rc = adminGetOnly(req);
    if (rc != 0) {
        return rc;
    }
    bufStr(b, "{\"user\": ");
    bufJsonString(b, adminActor(req));
    bufPrintf(b, ", \"tokenDays\": %d, \"retrieveDays\": %d, \"confirmHours\": %d, \"tokenHeader\": ",
              tokend_cfg.tokenDays, tokend_cfg.retrieveDays, tokend_cfg.confirmHours);
    bufJsonString(b, tokend_cfg.tokenHeader);
    bufPrintf(b, ", \"quota\": %s, \"reminderDays\": %d", tokend_cfg.statsApi != NULL ? "true" : "false",
              tokend_cfg.reminderDays);
    bufStr(b, ", \"signKey\": ");
    bufJsonString(b, tokend_cfg.signKey->kid);
    bufPrintf(b, ", \"now\": %" APR_INT64_T_FMT ", \"version\": ", req->now);
    bufJsonString(b, TOKEND_VERSION);
    bufStr(b, "}");
    return MHD_HTTP_OK;
}

// GET /api/admin/requests
static int adminRequests(api_req_t *req, api_buf_t *b) {
    const int rc = adminGetOnly(req);
    if (rc != 0) {
        return rc;
    }
    const char *status = adminArg(req, "status");
    status = status != NULL ? status : "pending";
    const char *where;
    if (strcmp(status, "all") == 0) {
        where = "1";
    } else if (strcmp(status, "pending") == 0 || strcmp(status, "unconfirmed") == 0
               || strcmp(status, "rejected") == 0 || strcmp(status, "approved") == 0) {
        where = apr_psprintf(req->pool, "r.status = '%s'", status);
    } else {
        req->error = "status must be pending, unconfirmed, rejected, approved or all";
        return MHD_HTTP_BAD_REQUEST;
    }
    sqlite3_stmt *s = storePrepare(apr_psprintf(req->pool,
        "SELECT r.id, r.created, r.status, r.name, r.email, r.organization, r.purpose, r.nets, r.rate, r.lang,"
        " r.client_ip AS clientIp, r.decided_by AS decidedBy, r.decided, r.reason, r.renews,"
        " (SELECT token_id FROM tokens WHERE id = r.renews) AS renewsTokenId,"
        " (SELECT payload FROM tokens WHERE id = r.renews) AS renewsPayload,"
        " (SELECT quota FROM tokens WHERE id = r.renews) AS renewsQuota,"
        " (SELECT quota_period FROM tokens WHERE id = r.renews) AS renewsQuotaPeriod,"
        " (SELECT count(*) FROM requests o WHERE o.email = r.email AND o.id <> r.id) AS otherRequests"
        " FROM requests r WHERE %s ORDER BY r.id DESC LIMIT %d", where, ADMIN_LIST_MAX));
    if (s == NULL) {
        req->error = "internal error";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    bufStr(b, "{\"requests\": ");
    bufJsonRows(b, s);
    bufStr(b, "}");
    sqlite3_finalize(s);
    return MHD_HTTP_OK;
}

// GET /api/admin/tokens
static int adminTokens(api_req_t *req, api_buf_t *b) {
    const int rc = adminGetOnly(req);
    if (rc != 0) {
        return rc;
    }
    const char *status = adminArg(req, "status");
    status = status != NULL ? status : "active";
    const char *where;
    if (strcmp(status, "all") == 0) {
        where = "1";
    } else if (strcmp(status, "active") == 0) {
        where = apr_psprintf(req->pool, "t.status <> 'revoked' AND t.exp > %" APR_INT64_T_FMT, req->now);
    } else if (strcmp(status, "issued") == 0) {
        where = "t.status = 'issued'";
    } else if (strcmp(status, "revoked") == 0) {
        where = "t.status = 'revoked'";
    } else if (strcmp(status, "expired") == 0) {
        where = apr_psprintf(req->pool, "t.status <> 'revoked' AND t.exp <= %" APR_INT64_T_FMT, req->now);
    } else {
        req->error = "status must be active, issued, revoked, expired or all";
        return MHD_HTTP_BAD_REQUEST;
    }
    sqlite3_stmt *s = storePrepare(apr_psprintf(req->pool,
        "SELECT t.id, t.request, t.token_id AS tokenId, t.kid, t.payload, t.exp, t.status, t.created,"
        " t.created_by AS createdBy, t.retrieve_expires AS retrieveExpires, t.delivered, t.revoked,"
        " t.revoked_by AS revokedBy, t.revoke_reason AS revokeReason, t.quota, t.quota_period AS quotaPeriod,"
        " t.quota_used AS quotaUsed, t.quota_checked AS quotaChecked, t.reminded,"
        " t.suspended_until AS suspendedUntil,"
        " (SELECT token_id FROM tokens o WHERE o.id = t.replaces) AS replaces,"
        " (SELECT token_id FROM tokens n WHERE n.replaces = t.id) AS replacedBy,"
        " r.name, r.email, r.organization"
        " FROM tokens t LEFT JOIN requests r ON r.id = t.request WHERE %s ORDER BY t.id DESC LIMIT %d",
        where, ADMIN_LIST_MAX));
    if (s == NULL) {
        req->error = "internal error";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    bufStr(b, "{\"tokens\": ");
    bufJsonRows(b, s);
    bufStr(b, "}");
    sqlite3_finalize(s);
    return MHD_HTTP_OK;
}

// GET /api/admin/audit
static int adminAuditLog(api_req_t *req, api_buf_t *b) {
    const int rc = adminGetOnly(req);
    if (rc != 0) {
        return rc;
    }
    const char *request = adminArg(req, "request");
    const char *token = adminArg(req, "token");
    const char *limitArg = adminArg(req, "limit");
    const long limit = limitArg != NULL ? strtol(limitArg, NULL, 10) : 200;
    sqlite3_stmt *s = storePrepare(
        "SELECT a.id, a.time, a.actor, a.action, a.request, a.token, t.token_id AS tokenId, a.detail"
        " FROM audit a LEFT JOIN tokens t ON t.id = a.token"
        " WHERE (?1 IS NULL OR a.request = ?1) AND (?2 IS NULL OR a.token = ?2) ORDER BY a.id DESC LIMIT ?3");
    if (s == NULL) {
        req->error = "internal error";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    if (request != NULL) {
        sqlite3_bind_int64(s, 1, strtoll(request, NULL, 10));
    }
    if (token != NULL) {
        sqlite3_bind_int64(s, 2, strtoll(token, NULL, 10));
    }
    sqlite3_bind_int64(s, 3, limit > 0 && limit <= ADMIN_LIST_MAX * 4 ? limit : 200);
    bufStr(b, "{\"audit\": ");
    bufJsonRows(b, s);
    bufStr(b, "}");
    sqlite3_finalize(s);
    return MHD_HTTP_OK;
}

// --------------------------------------------------------------------------------------------------------------------
// Actions
// --------------------------------------------------------------------------------------------------------------------

// POST /api/admin/approve
static int adminApprove(api_req_t *req, api_buf_t *b) {
    const char *actor;
    JsonValue *obj = adminPost(req, &actor);
    if (obj == NULL) {
        return adminFailed(req);
    }
    const sqlite3_int64 requestId = (sqlite3_int64) adminNumber(req, obj, "request", 0, 1, 1e15);
    admin_request_t r;
    if (req->error == NULL && adminLoadRequest(req, requestId, &r) != 0) {
        req->error = "request not found";
    }
    if (req->error == NULL && strcmp(r.status, "pending") != 0) {
        req->error = apr_psprintf(req->pool, "request has status %s", r.status);
    }
    // A renewal request: without an id the next version of the old one; the new token replaces the old one
    admin_token_t old;
    const int renewal = req->error == NULL && r.renews > 0 && adminLoadToken(req, r.renews, &old) == 0
                        && strcmp(old.status, "revoked") != 0;
    token_spec_t spec;
    double quota = 0;
    const char *quotaPeriod = NULL;
    if (req->error == NULL) {
        adminTokenSpec(req, obj, &spec, renewal ? adminNextId(req->pool, old.tokenId) : NULL);
        adminQuota(req, obj, &quota, &quotaPeriod);
    }
    freeJsonValue(obj);
    if (req->error != NULL || adminBegin(req) != 0) {
        return adminFailed(req);
    }
    const sqlite3_int64 tokenRow = adminIssue(req, &r, &spec, renewal ? r.renews : 0, actor, quota, quotaPeriod);
    if (tokenRow > 0) {
        sqlite3_stmt *s = storePrepare("UPDATE requests SET status = 'approved', decided_by = ?, decided = ? WHERE id = ?");
        if (s != NULL) {
            sqlite3_bind_text(s, 1, actor, -1, SQLITE_STATIC);
            sqlite3_bind_int64(s, 2, req->now);
            sqlite3_bind_int64(s, 3, requestId);
            if (sqlite3_step(s) != SQLITE_DONE) {
                req->error = "internal error";
            }
        }
        sqlite3_finalize(s);
        storeAudit(actor, "approve", requestId, tokenRow, tokenPayload(req->pool, &spec));
    }
    adminEnd(req);
    if (req->error != NULL) {
        return adminFailed(req);
    }
    logMsg(LOG_NOTICE, "request %lld approved by %s: token %s", (long long) requestId, actor, spec.id);
    bufPrintf(b, "{\"token\": %lld}", (long long) tokenRow);
    return MHD_HTTP_OK;
}

// POST /api/admin/reject
static int adminReject(api_req_t *req, api_buf_t *b) {
    const char *actor;
    JsonValue *obj = adminPost(req, &actor);
    if (obj == NULL) {
        return adminFailed(req);
    }
    const sqlite3_int64 requestId = (sqlite3_int64) adminNumber(req, obj, "request", 0, 1, 1e15);
    const char *reason = adminReason(req, obj);
    freeJsonValue(obj);
    admin_request_t r;
    if (req->error == NULL && adminLoadRequest(req, requestId, &r) != 0) {
        req->error = "request not found";
    }
    if (req->error == NULL && strcmp(r.status, "pending") != 0) {
        req->error = apr_psprintf(req->pool, "request has status %s", r.status);
    }
    if (req->error != NULL || adminBegin(req) != 0) {
        return adminFailed(req);
    }
    sqlite3_stmt *s = storePrepare("UPDATE requests SET status = 'rejected', decided_by = ?, decided = ?, reason = ?"
                                   " WHERE id = ?");
    if (s == NULL) {
        req->error = "internal error";
    } else {
        sqlite3_bind_text(s, 1, actor, -1, SQLITE_STATIC);
        sqlite3_bind_int64(s, 2, req->now);
        sqlite3_bind_text(s, 3, reason, -1, SQLITE_STATIC);
        sqlite3_bind_int64(s, 4, requestId);
        if (sqlite3_step(s) != SQLITE_DONE) {
            req->error = "internal error";
        }
        sqlite3_finalize(s);
    }
    if (req->error == NULL) {
        const char *const vars[] = {"name", r.name, "organization", r.organization,
                                    "reason", *reason != '\0' ? reason : "-", NULL};
        if (mailSend(req->pool, r.email, r.lang, "rejected", vars) != 0) {
            req->error = "the mail could not be sent";
        }
    }
    if (req->error == NULL) {
        storeAudit(actor, "reject", requestId, 0, reason);
    }
    adminEnd(req);
    if (req->error != NULL) {
        return adminFailed(req);
    }
    logMsg(LOG_NOTICE, "request %lld rejected by %s", (long long) requestId, actor);
    bufStr(b, "{\"status\": \"rejected\"}");
    return MHD_HTTP_OK;
}

// Revokes token row id (in the caller's transaction); returns 1 if it was revoked now, 0 if it already was, -1 on errors
static int adminRevokeRow(api_req_t *req, const sqlite3_int64 id, const char *actor, const char *reason) {
    sqlite3_stmt *s = storePrepare("UPDATE tokens SET status = 'revoked', revoked = ?, revoked_by = ?, revoke_reason = ?,"
                                   " retrieve_hash = NULL WHERE id = ? AND status <> 'revoked'");
    int rc = -1;
    if (s != NULL) {
        sqlite3_bind_int64(s, 1, req->now);
        sqlite3_bind_text(s, 2, actor, -1, SQLITE_STATIC);
        sqlite3_bind_text(s, 3, reason, -1, SQLITE_STATIC);
        sqlite3_bind_int64(s, 4, id);
        rc = sqlite3_step(s) == SQLITE_DONE ? sqlite3_changes(store_db) > 0 : -1;
    }
    sqlite3_finalize(s);
    return rc;
}

// POST /api/admin/revoke: the revocation stands even if the mail fails ("mailed": false)
static int adminRevoke(api_req_t *req, api_buf_t *b) {
    const char *actor;
    JsonValue *obj = adminPost(req, &actor);
    if (obj == NULL) {
        return adminFailed(req);
    }
    const sqlite3_int64 tokenRow = (sqlite3_int64) adminNumber(req, obj, "token", 0, 1, 1e15);
    const char *reason = adminReason(req, obj);
    const JsonValue *notifyValue = getValue(obj, "notify");
    const int notify = notifyValue == NULL || notifyValue->type != TYPE_BOOL || notifyValue->boolValue;
    freeJsonValue(obj);
    admin_token_t t;
    if (req->error == NULL && adminLoadToken(req, tokenRow, &t) != 0) {
        req->error = "token not found";
    }
    if (req->error == NULL && strcmp(t.status, "revoked") == 0) {
        req->error = "token has status revoked";
    }
    if (req->error != NULL) {
        return adminFailed(req);
    }
    if (adminRevokeRow(req, tokenRow, actor, reason) < 0) {
        req->error = "internal error";
        return adminFailed(req);
    }
    storeAudit(actor, "revoke", t.request, tokenRow, reason);
    logMsg(LOG_NOTICE, "token %s revoked by %s", t.tokenId, actor);

    int mailed = 0;
    admin_request_t r;
    if (notify && t.request > 0 && adminLoadRequest(req, t.request, &r) == 0) {
        const char *const vars[] = {"name", r.name, "organization", r.organization, "id", t.tokenId,
                                    "reason", *reason != '\0' ? reason : "-", NULL};
        mailed = mailSend(req->pool, r.email, r.lang, "revoked", vars) == 0;
    }
    bufPrintf(b, "{\"status\": \"revoked\", \"mailed\": %s}", mailed ? "true" : "false");
    return MHD_HTTP_OK;
}

// POST /api/admin/link: new retrieval link of a token that wasn't retrieved yet
static int adminLink(api_req_t *req, api_buf_t *b) {
    const char *actor;
    JsonValue *obj = adminPost(req, &actor);
    if (obj == NULL) {
        return adminFailed(req);
    }
    const sqlite3_int64 tokenRow = (sqlite3_int64) adminNumber(req, obj, "token", 0, 1, 1e15);
    freeJsonValue(obj);
    admin_token_t t;
    admin_request_t r;
    if (req->error == NULL && adminLoadToken(req, tokenRow, &t) != 0) {
        req->error = "token not found";
    }
    if (req->error == NULL && strcmp(t.status, "issued") != 0) {
        req->error = apr_psprintf(req->pool, "token has status %s; a retrieved token can only be renewed", t.status);
    }
    if (req->error == NULL && adminLoadRequest(req, t.request, &r) != 0) {
        req->error = "request not found";
    }
    if (req->error != NULL || adminBegin(req) != 0) {
        return adminFailed(req);
    }
    if (adminSendLink(req, tokenRow, t.tokenId, t.exp, &r) == 0) {
        storeAudit(actor, "link", t.request, tokenRow, NULL);
    }
    adminEnd(req);
    if (req->error != NULL) {
        return adminFailed(req);
    }
    bufStr(b, "{\"status\": \"sent\"}");
    return MHD_HTTP_OK;
}

// The id of a renewed token: the id without a version suffix (".2") and the next free version
static const char *adminNextId(apr_pool_t *p, const char *tokenId) {
    const char *dot = strrchr(tokenId, '.');
    size_t baseLen = strlen(tokenId);
    if (dot != NULL && dot[1] != '\0' && strspn(dot + 1, "0123456789") == strlen(dot + 1)) {
        baseLen = (size_t) (dot - tokenId);
    }
    const char *base = apr_pstrmemdup(p, tokenId, baseLen > TOKEN_MAX_ID - 4 ? TOKEN_MAX_ID - 4 : baseLen);
    for (int v = 2; v < 1000; ++v) {
        const char *id = apr_psprintf(p, "%s.%d", base, v);
        if (!adminTokenIdExists(id)) {
            return id;
        }
    }
    return NULL;
}

// POST /api/admin/renew: a new token for the user of a token; the old one is revoked when the new one is retrieved
static int adminRenew(api_req_t *req, api_buf_t *b) {
    const char *actor;
    JsonValue *obj = adminPost(req, &actor);
    if (obj == NULL) {
        return adminFailed(req);
    }
    const sqlite3_int64 tokenRow = (sqlite3_int64) adminNumber(req, obj, "token", 0, 1, 1e15);
    admin_token_t t;
    if (req->error == NULL && adminLoadToken(req, tokenRow, &t) != 0) {
        req->error = "token not found";
    }
    if (req->error == NULL && strcmp(t.status, "revoked") == 0) {
        req->error = "token has status revoked";
    }
    // Without an id: the next version of the old id (partner -> partner.2 -> partner.3)
    token_spec_t spec;
    double quota = 0;
    const char *quotaPeriod = NULL;
    if (req->error == NULL) {
        adminTokenSpec(req, obj, &spec, adminNextId(req->pool, t.tokenId));
        adminQuota(req, obj, &quota, &quotaPeriod);
    }
    freeJsonValue(obj);
    admin_request_t r;
    if (req->error == NULL && adminLoadRequest(req, t.request, &r) != 0) {
        req->error = "request not found";
    }
    if (req->error != NULL || adminBegin(req) != 0) {
        return adminFailed(req);
    }
    const sqlite3_int64 newRow = adminIssue(req, &r, &spec, tokenRow, actor, quota, quotaPeriod);
    if (newRow > 0) {
        storeAudit(actor, "renew", t.request, newRow,
                   apr_psprintf(req->pool, "replaces %s: %s", t.tokenId, tokenPayload(req->pool, &spec)));
    }
    adminEnd(req);
    if (req->error != NULL) {
        return adminFailed(req);
    }
    logMsg(LOG_NOTICE, "token %s renewed by %s as %s", t.tokenId, actor, spec.id);
    bufPrintf(b, "{\"token\": %lld, \"id\": ", (long long) newRow);
    bufJsonString(b, spec.id);
    bufStr(b, "}");
    return MHD_HTTP_OK;
}

// POST /api/admin/quota: sets or removes the quota of a token and ends its suspension; the next count of statd checks
// the new quota
static int adminSetQuota(api_req_t *req, api_buf_t *b) {
    const char *actor;
    JsonValue *obj = adminPost(req, &actor);
    if (obj == NULL) {
        return adminFailed(req);
    }
    const sqlite3_int64 tokenRow = (sqlite3_int64) adminNumber(req, obj, "token", 0, 1, 1e15);
    double quota = 0;
    const char *period = NULL;
    adminQuota(req, obj, &quota, &period);
    freeJsonValue(obj);
    admin_token_t t;
    if (req->error == NULL && adminLoadToken(req, tokenRow, &t) != 0) {
        req->error = "token not found";
    }
    if (req->error == NULL && strcmp(t.status, "revoked") == 0) {
        req->error = "token has status revoked";
    }
    if (req->error != NULL) {
        return adminFailed(req);
    }
    // A new quota ends a suspension for the old one at once (the next revocation list leaves the token out)
    sqlite3_stmt *s = storePrepare("UPDATE tokens SET quota = ?, quota_period = ?, quota_used = NULL,"
                                   " quota_checked = NULL, suspended_until = NULL WHERE id = ?");
    int ok = s != NULL;
    if (ok) {
        if (quota > 0) {
            sqlite3_bind_double(s, 1, quota);
            sqlite3_bind_text(s, 2, period, -1, SQLITE_STATIC);
        }
        sqlite3_bind_int64(s, 3, tokenRow);
        ok = sqlite3_step(s) == SQLITE_DONE;
    }
    sqlite3_finalize(s);
    if (!ok) {
        req->error = "internal error";
        return adminFailed(req);
    }
    const char *detail = quota > 0 ? apr_psprintf(req->pool, "%.0f per %s", quota, period) : "none";
    storeAudit(actor, "quota", t.request, tokenRow, detail);
    logMsg(LOG_NOTICE, "quota of token %s set to %s by %s", t.tokenId, detail, actor);
    bufStr(b, "{\"status\": \"set\"}");
    return MHD_HTTP_OK;
}

// --------------------------------------------------------------------------------------------------------------------
// Retrieval (public)
// --------------------------------------------------------------------------------------------------------------------

// POST /api/retrieve: shows the token once; a renewed token's predecessor is revoked now
static int apiRetrieve(api_req_t *req, api_buf_t *b) {
    JsonValue *obj = requestBody(req);
    if (obj == NULL) {
        return strcmp(req->method, MHD_HTTP_METHOD_POST) != 0 ? MHD_HTTP_METHOD_NOT_ALLOWED : MHD_HTTP_BAD_REQUEST;
    }
    const char *code = requestField(req->pool, obj, "code");
    freeJsonValue(obj);
    if (code == NULL || strlen(code) != 43) {
        req->error = "invalid or expired link";
        return MHD_HTTP_NOT_FOUND;
    }
    sqlite3_stmt *s = storePrepare("SELECT id, request, token_id, kid, payload, token_hash, exp, replaces FROM tokens"
                                   " WHERE retrieve_hash = ? AND status = 'issued' AND retrieve_expires > ?");
    if (s == NULL) {
        req->error = "internal error";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    sqlite3_bind_text(s, 1, tokenHash(req->pool, code), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(s, 2, req->now);
    if (sqlite3_step(s) != SQLITE_ROW) {
        sqlite3_finalize(s);
        req->error = "invalid or expired link";
        return MHD_HTTP_NOT_FOUND;
    }
    const sqlite3_int64 id = sqlite3_column_int64(s, 0);
    const sqlite3_int64 request = sqlite3_column_int64(s, 1);
    const char *tokenId = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 2));
    const char *kid = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 3));
    const char *payload = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 4));
    const char *hash = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 5));
    const apr_int64_t exp = sqlite3_column_int64(s, 6);
    const sqlite3_int64 replaces = sqlite3_column_int64(s, 7);
    sqlite3_finalize(s);

    const tokend_key_t *key = findKey(kid);
    const char *token = key != NULL ? tokenFromPayload(req->pool, key, payload) : NULL;
    if (token == NULL || strcmp(tokenHash(req->pool, token), hash) != 0) {
        logMsg(LOG_ERR, "token %s: key %s is no longer configured or its secret changed", tokenId, kid);
        req->error = "internal error";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    if (storeExec("BEGIN IMMEDIATE") != 0) {
        req->error = "internal error";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    s = storePrepare("UPDATE tokens SET status = 'delivered', delivered = ?, retrieve_hash = NULL WHERE id = ?");
    int ok = s != NULL;
    if (ok) {
        sqlite3_bind_int64(s, 1, req->now);
        sqlite3_bind_int64(s, 2, id);
        ok = sqlite3_step(s) == SQLITE_DONE;
    }
    sqlite3_finalize(s);
    if (ok && replaces > 0) {
        const int revoked = adminRevokeRow(req, replaces, "system", "renewed");
        ok = revoked >= 0;
        if (revoked > 0) {
            storeAudit("system", "revoke", request, replaces, "renewed");
        }
    }
    if (ok) {
        storeAudit("user", "retrieve", request, id, NULL);
    }
    if (!ok || storeExec("COMMIT") != 0) {
        storeExec("ROLLBACK");
        req->error = "internal error";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    logMsg(LOG_NOTICE, "token %s retrieved", tokenId);
    bufStr(b, "{\"token\": ");
    bufJsonString(b, token);
    bufStr(b, ", \"id\": ");
    bufJsonString(b, tokenId);
    bufPrintf(b, ", \"exp\": %" APR_INT64_T_FMT ", \"header\": ", exp);
    bufJsonString(b, tokend_cfg.tokenHeader);
    bufStr(b, ", \"payload\": ");
    bufStr(b, payload); // written by tokenPayload: valid JSON
    bufStr(b, "}");
    return MHD_HTTP_OK;
}
