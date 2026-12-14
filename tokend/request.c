// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Requests of the users (public part of the API):
//
//   POST /api/request   {"name", "email", "organization", "purpose", "nets", "rate", "lang", "website"}
//   POST /api/confirm   {"code"}
//
// A request is stored as unconfirmed and a mail with a confirmation link is sent. The link leads to confirm.html,
// which posts the code (in the fragment of the link, so it reaches neither the server logs nor a Referer); a link
// scanner that only opens the link confirms nothing. A confirmed request is pending and appears in the admin view.
// "website" is a honeypot field, hidden in the form: a request that fills it in is answered as sent, but dropped.

#define REQUEST_CODE_BYTES      32
#define REQUEST_MAX_NAME        100
#define REQUEST_MAX_ORG         200
#define REQUEST_MAX_PURPOSE     2000
#define REQUEST_MAX_NETS_TEXT   2000
#define REQUEST_EXPIRE_INTERVAL apr_time_from_sec(60)

static apr_time_t request_last_expire = 0;

// Is s valid UTF-8 without control characters (but tabs and line breaks if multiLine)?
static int validText(const char *s, const int multiLine) {
    const unsigned char *c = (const unsigned char *) s;
    while (*c != '\0') {
        if (*c < 0x80) {
            if ((*c < 0x20 && !(multiLine && (*c == '\n' || *c == '\r' || *c == '\t'))) || *c == 0x7f) {
                return 0;
            }
            ++c;
            continue;
        }
        int n = (*c & 0xe0) == 0xc0 ? 1 : (*c & 0xf0) == 0xe0 ? 2 : (*c & 0xf8) == 0xf0 ? 3 : -1;
        if (n < 0 || (*c == 0xc0 || *c == 0xc1) || *c > 0xf4) {
            return 0;
        }
        for (++c; n > 0; --n, ++c) {
            if ((*c & 0xc0) != 0x80) {
                return 0;
            }
        }
    }
    return 1;
}

// The trimmed string field key of obj, or NULL if it is missing or not a string
static const char *requestField(apr_pool_t *p, JsonValue *obj, const char *key) {
    const JsonValue *v = getValue(obj, key);
    if (v == NULL || v->type != TYPE_STRING) {
        return NULL;
    }
    const char *s = v->stringValue + strspn(v->stringValue, " \t\r\n");
    size_t len = strlen(s);
    while (len > 0 && strchr(" \t\r\n", s[len - 1]) != NULL) {
        --len;
    }
    return apr_pstrmemdup(p, s, len);
}

// A required text field of 1 to max bytes; sets req->error otherwise
static const char *requestText(api_req_t *req, JsonValue *obj, const char *key, const size_t max, const int multiLine) {
    const char *s = requestField(req->pool, obj, key);
    if (s == NULL || *s == '\0' || strlen(s) > max || !validText(s, multiLine)) {
        if (req->error == NULL) {
            req->error = apr_psprintf(req->pool, "invalid %s", key);
        }
        return NULL;
    }
    return s;
}

// The networks of the form (separated by commas, spaces or line breaks), checked and joined with commas; "" if none
static const char *requestNets(api_req_t *req, JsonValue *obj) {
    const char *s = requestField(req->pool, obj, "nets");
    if (s == NULL || *s == '\0') {
        return "";
    }
    if (strlen(s) > REQUEST_MAX_NETS_TEXT) {
        req->error = "invalid nets";
        return NULL;
    }
    const char *out = "";
    int count = 0;
    char *save = NULL;
    for (char *net = apr_strtok(apr_pstrdup(req->pool, s), ", \t\r\n", &save); net != NULL;
         net = apr_strtok(NULL, ", \t\r\n", &save)) {
        if (++count > TOKEN_MAX_NETS || !tokenValidNet(req->pool, net)) {
            req->error = "invalid nets";
            return NULL;
        }
        out = apr_pstrcat(req->pool, out, *out != '\0' ? "," : "", net, NULL);
    }
    return out;
}

// Address of the peer of the connection (the web server in front, as a rule) as text; sets *trusted if it is one of
// the TrustedProxy addresses
static const char *requestPeer(const api_req_t *req, int *trusted) {
    *trusted = 0;
    const union MHD_ConnectionInfo *info = MHD_get_connection_info(req->conn, MHD_CONNECTION_INFO_CLIENT_ADDRESS);
    if (info == NULL || info->client_addr == NULL) {
        return "";
    }
    char peer[64] = "";
    const struct sockaddr *sa = info->client_addr;
    if (sa->sa_family == AF_INET) {
        inet_ntop(AF_INET, &((const struct sockaddr_in *) sa)->sin_addr, peer, sizeof(peer));
    } else if (sa->sa_family == AF_INET6) {
        inet_ntop(AF_INET6, &((const struct sockaddr_in6 *) sa)->sin6_addr, peer, sizeof(peer));
    }
    apr_sockaddr_t *addr;
    if (apr_sockaddr_info_get(&addr, peer, APR_UNSPEC, 0, APR_IPV4_ADDR_OK, req->pool) == APR_SUCCESS) {
        for (int i = 0; i < tokend_cfg.numProxies && !*trusted; ++i) {
            *trusted = apr_ipsubnet_test(tokend_cfg.proxies[i], addr);
        }
    }
    return apr_pstrdup(req->pool, peer);
}

// Address of the client: the last X-Forwarded-For entry if the connection comes from a TrustedProxy, else the peer
static const char *requestClientIp(const api_req_t *req) {
    int trusted;
    const char *peer = requestPeer(req, &trusted);
    const char *xff = trusted ? MHD_lookup_connection_value(req->conn, MHD_HEADER_KIND, "X-Forwarded-For") : NULL;
    if (xff == NULL) {
        return peer;
    }
    const char *last = strrchr(xff, ',');
    last = last != NULL ? last + 1 : xff;
    last += strspn(last, " \t");
    size_t len = strcspn(last, " \t");
    if (len == 0 || len > 45) {
        return peer;
    }
    return apr_pstrmemdup(req->pool, last, len);
}

// Number of open (unconfirmed or pending) requests with column = value
static sqlite3_int64 requestOpenCount(const char *column, const char *value) {
    char sql[128];
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM requests WHERE %s = ? AND status IN ('unconfirmed', 'pending')",
             column);
    sqlite3_stmt *s = storePrepare(sql);
    sqlite3_int64 n = 0;
    if (s != NULL) {
        sqlite3_bind_text(s, 1, value, -1, SQLITE_STATIC);
        if (sqlite3_step(s) == SQLITE_ROW) {
            n = sqlite3_column_int64(s, 0);
        }
    }
    sqlite3_finalize(s);
    return n;
}

// A random value for links: 256 bit as base64url (43 characters); NULL if the random source fails
static const char *requestCode(apr_pool_t *p) {
    unsigned char raw[REQUEST_CODE_BYTES];
    if (apr_generate_random_bytes(raw, sizeof(raw)) != APR_SUCCESS) {
        logMsg(LOG_ERR, "can't get random bytes");
        return NULL;
    }
    return base64url(p, raw, sizeof(raw));
}

// The parsed JSON object of a POST body; sets req->error otherwise. Free it with freeJsonValue.
static JsonValue *requestBody(api_req_t *req) {
    if (strcmp(req->method, MHD_HTTP_METHOD_POST) != 0) {
        req->error = "only POST";
        return NULL;
    }
    JsonValue *obj = req->bodyLen == strlen(req->body) ? parseJson(req->body) : NULL;
    if (obj == NULL || obj->type != TYPE_OBJECT) {
        freeJsonValue(obj);
        req->error = "expected a JSON object";
        return NULL;
    }
    return obj;
}

// POST /api/request
// Tells AdminMail about a request that waits for a decision (renews: id of the token it renews, or NULL)
static void requestNotifyAdmin(apr_pool_t *p, const sqlite3_int64 id, const char *name, const char *email,
                               const char *org, const char *purpose, const char *nets, const char *rate,
                               const char *renews) {
    if (tokend_cfg.adminMail == NULL) {
        return;
    }
    const char *const vars[] = {"id", apr_ltoa(p, (long) id), "name", name, "email", email, "organization", org,
                                "purpose", purpose, "nets", nets, "rate", rate, "renews", renews != NULL ? renews : "-",
                                "link", apr_pstrcat(p, tokend_cfg.publicUrl, "admin/", NULL), NULL};
    mailSend(p, tokend_cfg.adminMail, "admin", "pending", vars);
}

// The token a renewal link (code of the reminder mail) belongs to: its row id, token id, email and language of the
// request. Returns 0, or -1 if the link is invalid, expired or used.
typedef struct {
    sqlite3_int64 token;
    sqlite3_int64 request;
    const char *tokenId;
    const char *payload;
    apr_int64_t exp;
    const char *name;
    const char *email;
    const char *organization;
    const char *purpose;
    const char *lang;
    double rate; // -1: none
} request_renewal_t;

static int requestRenewal(api_req_t *req, const char *code, request_renewal_t *out) {
    if (code == NULL || strlen(code) != 43) {
        return -1;
    }
    sqlite3_stmt *s = storePrepare(
        "SELECT t.id, t.request, t.token_id, t.payload, t.exp, r.name, r.email, r.organization, r.purpose, r.lang,"
        " r.rate FROM tokens t JOIN requests r ON r.id = t.request"
        " WHERE t.renew_hash = ? AND t.renew_expires > ? AND t.status <> 'revoked'");
    if (s == NULL) {
        return -1;
    }
    sqlite3_bind_text(s, 1, tokenHash(req->pool, code), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(s, 2, req->now);
    int rc = -1;
    if (sqlite3_step(s) == SQLITE_ROW) {
        out->token = sqlite3_column_int64(s, 0);
        out->request = sqlite3_column_int64(s, 1);
        out->tokenId = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 2));
        out->payload = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 3));
        out->exp = sqlite3_column_int64(s, 4);
        out->name = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 5));
        out->email = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 6));
        out->organization = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 7));
        out->purpose = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 8));
        out->lang = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 9));
        out->rate = sqlite3_column_type(s, 10) == SQLITE_NULL ? -1.0 : sqlite3_column_double(s, 10);
        rc = 0;
    }
    sqlite3_finalize(s);
    return rc;
}

// POST /api/renewal {"code"}: the values of the token for the prefilled renewal form
static int apiRenewal(api_req_t *req, api_buf_t *b) {
    JsonValue *obj = requestBody(req);
    if (obj == NULL) {
        return strcmp(req->method, MHD_HTTP_METHOD_POST) != 0 ? MHD_HTTP_METHOD_NOT_ALLOWED : MHD_HTTP_BAD_REQUEST;
    }
    const char *code = requestField(req->pool, obj, "code");
    freeJsonValue(obj);
    request_renewal_t r;
    if (requestRenewal(req, code, &r) != 0) {
        req->error = "invalid or expired link";
        return MHD_HTTP_NOT_FOUND;
    }
    bufStr(b, "{\"tokenId\": ");
    bufJsonString(b, r.tokenId);
    bufPrintf(b, ", \"exp\": %" APR_INT64_T_FMT ", \"name\": ", r.exp);
    bufJsonString(b, r.name);
    bufStr(b, ", \"email\": ");
    bufJsonString(b, r.email);
    bufStr(b, ", \"organization\": ");
    bufJsonString(b, r.organization);
    bufStr(b, ", \"purpose\": ");
    bufJsonString(b, r.purpose);
    // The current values of the token: its networks and rate (the rate asked for if the token has none)
    JsonValue *payload = parseJson(r.payload);
    const JsonValue *nets = payload != NULL ? getValue(payload, "nets") : NULL;
    const JsonValue *rate = payload != NULL ? getValue(payload, "rate") : NULL;
    bufStr(b, ", \"nets\": [");
    for (size_t i = 0; nets != NULL && nets->type == TYPE_ARRAY && i < nets->arrayValue.count; ++i) {
        if (i > 0) {
            bufStr(b, ", ");
        }
        bufJsonString(b, nets->arrayValue.items[i]->stringValue);
    }
    char num[32] = "null";
    if (rate != NULL && rate->type == TYPE_NUMBER) {
        snprintf(num, sizeof(num), "%.15g", rate->numberValue);
    } else if (r.rate >= 0.0) {
        snprintf(num, sizeof(num), "%.15g", r.rate);
    }
    bufPrintf(b, "], \"rate\": %s}", num);
    if (payload != NULL) {
        freeJsonValue(payload);
    }
    return MHD_HTTP_OK;
}

// A renewal request (the form opened with the link of the reminder mail): the e-mail address is known, so it needs no
// confirmation and goes to the admin at once. The link is used up then.
static int requestRenew(api_req_t *req, api_buf_t *b, const request_renewal_t *t, const char *name, const char *org,
                        const char *purpose, const char *nets, const double rate, const char *lang, const char *ip) {
    if (storeExec("BEGIN IMMEDIATE") != 0) {
        req->error = "internal error";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    sqlite3_stmt *s = storePrepare(
        "INSERT INTO requests (created, status, name, email, organization, purpose, nets, rate, lang, client_ip, renews)"
        " VALUES (?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    int ok = s != NULL;
    if (ok) {
        sqlite3_bind_int64(s, 1, req->now);
        sqlite3_bind_text(s, 2, name, -1, SQLITE_STATIC);
        sqlite3_bind_text(s, 3, t->email, -1, SQLITE_STATIC);
        sqlite3_bind_text(s, 4, org, -1, SQLITE_STATIC);
        sqlite3_bind_text(s, 5, purpose, -1, SQLITE_STATIC);
        if (*nets != '\0') {
            sqlite3_bind_text(s, 6, nets, -1, SQLITE_STATIC);
        }
        if (rate >= 0.0) {
            sqlite3_bind_double(s, 7, rate);
        }
        sqlite3_bind_text(s, 8, lang, -1, SQLITE_STATIC);
        sqlite3_bind_text(s, 9, ip, -1, SQLITE_STATIC);
        sqlite3_bind_int64(s, 10, t->token);
        ok = sqlite3_step(s) == SQLITE_DONE;
    }
    sqlite3_finalize(s);
    const sqlite3_int64 id = sqlite3_last_insert_rowid(store_db);
    if (ok) {
        char sql[96];
        snprintf(sql, sizeof(sql), "UPDATE tokens SET renew_hash = NULL WHERE id = %lld", (long long) t->token);
        ok = storeExec(sql) == 0;
    }
    if (ok) {
        storeAudit(t->email, "renewal request", id, t->token, ip);
    }
    if (!ok || storeExec("COMMIT") != 0) {
        storeExec("ROLLBACK");
        req->error = "internal error";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    logMsg(LOG_INFO, "request %lld from %s (%s): renewal of token %s", (long long) id, t->email, ip, t->tokenId);
    char rateText[32] = "-";
    if (rate >= 0.0) {
        snprintf(rateText, sizeof(rateText), "%g", rate);
    }
    requestNotifyAdmin(req->pool, id, name, t->email, org, purpose, *nets != '\0' ? nets : "-", rateText,
                       t->tokenId);
    bufStr(b, "{\"status\": \"pending\"}");
    return MHD_HTTP_OK;
}

static int apiRequest(api_req_t *req, api_buf_t *b) {
    JsonValue *obj = requestBody(req);
    if (obj == NULL) {
        return strcmp(req->method, MHD_HTTP_METHOD_POST) != 0 ? MHD_HTTP_METHOD_NOT_ALLOWED : MHD_HTTP_BAD_REQUEST;
    }
    const char *honeypot = requestField(req->pool, obj, "website");
    const char *name = requestText(req, obj, "name", REQUEST_MAX_NAME, 0);
    char *email = (char *) requestText(req, obj, "email", 254, 0);
    const char *org = requestText(req, obj, "organization", REQUEST_MAX_ORG, 0);
    const char *purpose = requestText(req, obj, "purpose", REQUEST_MAX_PURPOSE, 1);
    const char *nets = requestNets(req, obj);
    const char *lang = requestField(req->pool, obj, "lang");
    const char *renew = requestField(req->pool, obj, "renew");
    // Optional: a number from 0 to TOKEN_MAX_LIMIT, or null; -1 if missing
    const JsonValue *rateValue = getValue(obj, "rate");
    double rate = -1.0;
    if (rateValue != NULL && rateValue->type != TYPE_NULL) {
        if (rateValue->type == TYPE_NUMBER && rateValue->numberValue >= 0.0
            && rateValue->numberValue <= TOKEN_MAX_LIMIT) {
            rate = rateValue->numberValue;
        } else if (req->error == NULL) {
            req->error = "invalid rate";
        }
    }
    freeJsonValue(obj);

    // A renewal: the e-mail address is the one of the token (the form shows it read-only)
    request_renewal_t renewal;
    if (renew != NULL && *renew != '\0') {
        if (requestRenewal(req, renew, &renewal) != 0) {
            req->error = "invalid or expired link";
            return MHD_HTTP_NOT_FOUND;
        }
        email = apr_pstrdup(req->pool, renewal.email);
    }

    if (req->error == NULL && email != NULL) {
        for (char *c = email; *c != '\0'; ++c) {
            *c = (char) apr_tolower(*c);
        }
        if (!validEmail(email)) {
            req->error = "invalid email";
        }
    }
    if (req->error != NULL) {
        return MHD_HTTP_BAD_REQUEST;
    }
    if (lang == NULL || (strcmp(lang, "de") != 0 && strcmp(lang, "en") != 0)) {
        lang = "en";
    }
    const char *ip = requestClientIp(req);

    if (honeypot != NULL && *honeypot != '\0') {
        logMsg(LOG_NOTICE, "request from %s (%s) dropped: honeypot field filled in", email, ip);
        bufStr(b, "{\"status\": \"sent\"}");
        return MHD_HTTP_OK;
    }
    if (renew != NULL && *renew != '\0') {
        return requestRenew(req, b, &renewal, name, org, purpose, nets, rate, lang, ip);
    }
    if (requestOpenCount("email", email) >= tokend_cfg.maxOpenPerEmail
        || (*ip != '\0' && requestOpenCount("client_ip", ip) >= tokend_cfg.maxOpenPerIp)) {
        logMsg(LOG_NOTICE, "request from %s (%s) refused: too many open requests", email, ip);
        req->error = "too many open requests";
        return MHD_HTTP_TOO_MANY_REQUESTS;
    }

    const char *code = requestCode(req->pool);
    sqlite3_stmt *s = code != NULL ? storePrepare(
        "INSERT INTO requests (created, status, name, email, organization, purpose, nets, rate, lang, client_ip,"
        " confirm_hash, confirm_expires) VALUES (?, 'unconfirmed', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)") : NULL;
    if (s == NULL) {
        req->error = "internal error";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    sqlite3_bind_int64(s, 1, req->now);
    sqlite3_bind_text(s, 2, name, -1, SQLITE_STATIC);
    sqlite3_bind_text(s, 3, email, -1, SQLITE_STATIC);
    sqlite3_bind_text(s, 4, org, -1, SQLITE_STATIC);
    sqlite3_bind_text(s, 5, purpose, -1, SQLITE_STATIC);
    if (*nets != '\0') {
        sqlite3_bind_text(s, 6, nets, -1, SQLITE_STATIC);
    }
    if (rate >= 0.0) {
        sqlite3_bind_double(s, 7, rate);
    }
    sqlite3_bind_text(s, 8, lang, -1, SQLITE_STATIC);
    sqlite3_bind_text(s, 9, ip, -1, SQLITE_STATIC);
    sqlite3_bind_text(s, 10, tokenHash(req->pool, code), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(s, 11, req->now + (sqlite3_int64) tokend_cfg.confirmHours * 3600);
    const int rc = sqlite3_step(s);
    sqlite3_finalize(s);
    if (rc != SQLITE_DONE) {
        logMsg(LOG_ERR, "database: storing a request: %s", sqlite3_errmsg(store_db));
        req->error = "internal error";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    const sqlite3_int64 id = sqlite3_last_insert_rowid(store_db);

    const char *link = apr_pstrcat(req->pool, tokend_cfg.publicUrl, "confirm.html?lang=", lang, "#", code, NULL);
    const char *hours = apr_itoa(req->pool, tokend_cfg.confirmHours);
    const char *const vars[] = {"name", name, "organization", org, "link", link, "hours", hours, NULL};
    if (mailSend(req->pool, email, lang, "confirm", vars) != 0) {
        char sql[64];
        snprintf(sql, sizeof(sql), "DELETE FROM requests WHERE id = %lld", (long long) id);
        storeExec(sql);
        req->error = "the mail could not be sent";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    storeAudit(email, "request", id, 0, ip);
    logMsg(LOG_INFO, "request %lld from %s (%s)", (long long) id, email, ip);
    bufStr(b, "{\"status\": \"sent\"}");
    return MHD_HTTP_OK;
}

// POST /api/confirm
static int apiConfirm(api_req_t *req, api_buf_t *b) {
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

    sqlite3_stmt *s = storePrepare("SELECT id, name, email, organization, purpose, nets, rate FROM requests"
                                   " WHERE confirm_hash = ? AND status = 'unconfirmed' AND confirm_expires > ?");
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
    const char *name = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 1));
    const char *email = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 2));
    const char *org = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 3));
    const char *purpose = apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 4));
    const char *nets = sqlite3_column_type(s, 5) == SQLITE_NULL ? "-"
                       : apr_pstrdup(req->pool, (const char *) sqlite3_column_text(s, 5));
    char rate[32] = "-";
    if (sqlite3_column_type(s, 6) != SQLITE_NULL) {
        snprintf(rate, sizeof(rate), "%g", sqlite3_column_double(s, 6));
    }
    sqlite3_finalize(s);

    char sql[96];
    snprintf(sql, sizeof(sql), "UPDATE requests SET status = 'pending', confirm_hash = NULL WHERE id = %lld",
             (long long) id);
    if (storeExec(sql) != 0) {
        req->error = "internal error";
        return MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    storeAudit(email, "confirm", id, 0, NULL);
    logMsg(LOG_INFO, "request %lld confirmed by %s", (long long) id, email);

    requestNotifyAdmin(req->pool, id, name, email, org, purpose, nets, rate, NULL);
    bufStr(b, "{\"status\": \"confirmed\"}");
    return MHD_HTTP_OK;
}

// Deletes the unconfirmed requests whose link expired, once a minute
static void requestTick(const apr_time_t now) {
    if (now - request_last_expire < REQUEST_EXPIRE_INTERVAL) {
        return;
    }
    request_last_expire = now;
    char sql[96];
    snprintf(sql, sizeof(sql), "DELETE FROM requests WHERE status = 'unconfirmed' AND confirm_expires <= %lld",
             (long long) apr_time_sec(now));
    if (storeExec(sql) == 0 && sqlite3_changes(store_db) > 0) {
        logMsg(LOG_INFO, "deleted %d unconfirmed requests", sqlite3_changes(store_db));
    }
}
