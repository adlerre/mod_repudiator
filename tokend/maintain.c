// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.


// Periodic work of the service:
//
// - Quotas (with StatsApi): every QUOTA_INTERVAL the requests of all tokens since the start of the month (UTC) are read
//   from repudiator-statd in one query (/api/timeseries?by=token&step=hour, sampled requests already scaled up) and
//   summed per day or month. A token over its quota is suspended until the next period starts (in the revocation list
//   until then, so the proxies refuse it for that time), the user and AdminMail get a mail. If statd can't be
//   reached, nothing is suspended (logged once until it works again); suspensions still end on time.
// - Reminders (ReminderDays): once per token, ReminderDays before its expiry, the user gets a mail with a link to a
//   prefilled renewal request (the form with #renew=<code>), valid until RENEW_LINK_GRACE after the expiry.
//
// The query to statd blocks the service for at most STATS_TIMEOUT per network step; statd runs next to it as a rule.

// Seconds; overridable at build time for tests
#ifndef QUOTA_INTERVAL
#define QUOTA_INTERVAL       300
#endif
#ifndef QUOTA_FIRST_DELAY
#define QUOTA_FIRST_DELAY    30
#endif
#ifndef REMINDER_INTERVAL
#define REMINDER_INTERVAL    3600
#endif
#ifndef REMINDER_FIRST_DELAY
#define REMINDER_FIRST_DELAY 60
#endif
#define RENEW_LINK_GRACE    (30 * 86400)
#define STATS_TIMEOUT       3
#define STATS_MAX_ANSWER    (16 * 1024 * 1024)

static apr_time_t quota_next = 0;
static apr_time_t reminder_next = 0;
static int quota_failing = 0;

// --------------------------------------------------------------------------------------------------------------------
// HTTP GET to repudiator-statd
// --------------------------------------------------------------------------------------------------------------------

// GETs path from StatsApi; returns NULL and sets *body, or the reason
static const char *statsGet(apr_pool_t *p, const char *path, const char **body) {
    apr_sockaddr_t *sa;
    apr_status_t rv = apr_sockaddr_info_get(&sa, tokend_cfg.statsHost, APR_UNSPEC, tokend_cfg.statsPort, 0, p);
    if (rv != APR_SUCCESS) {
        return apr_psprintf(p, "can't resolve %s: %pm", tokend_cfg.statsHost, &rv);
    }
    apr_socket_t *sock;
    rv = apr_socket_create(&sock, sa->family, SOCK_STREAM, APR_PROTO_TCP, p);
    if (rv == APR_SUCCESS) {
        apr_socket_timeout_set(sock, apr_time_from_sec(STATS_TIMEOUT));
        rv = apr_socket_connect(sock, sa);
    }
    if (rv != APR_SUCCESS) {
        return apr_psprintf(p, "can't connect: %pm", &rv);
    }
    const char *req = apr_psprintf(p, "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: repudiator-tokend\r\n"
                                      "Connection: close\r\n\r\n", path, tokend_cfg.statsHostHeader);
    apr_size_t n = strlen(req);
    rv = apr_socket_send(sock, req, &n);
    if (rv != APR_SUCCESS) {
        apr_socket_close(sock);
        return apr_psprintf(p, "can't send the request: %pm", &rv);
    }
    api_buf_t b = {NULL, 0, 0, 0};
    char chunk[16384];
    for (;;) {
        n = sizeof(chunk);
        rv = apr_socket_recv(sock, chunk, &n);
        if (n > 0) {
            if (b.len + n > STATS_MAX_ANSWER) {
                rv = APR_ENOSPC;
                break;
            }
            bufPut(&b, chunk, n);
        }
        if (rv != APR_SUCCESS) {
            break;
        }
    }
    apr_socket_close(sock);
    if (!APR_STATUS_IS_EOF(rv) || b.oom) {
        free(b.data);
        return rv == APR_ENOSPC ? "the answer is too large" : apr_psprintf(p, "can't read the answer: %pm", &rv);
    }
    const char *answer = apr_pstrmemdup(p, b.data != NULL ? b.data : "", b.len);
    free(b.data);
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

// --------------------------------------------------------------------------------------------------------------------
// Quotas
// --------------------------------------------------------------------------------------------------------------------

// Start of the current calendar month (UTC)
static apr_int64_t monthStart(const apr_int64_t now) {
    const time_t t = (time_t) now;
    struct tm tm;
    gmtime_r(&t, &tm);
    tm.tm_mday = 1;
    tm.tm_hour = tm.tm_min = tm.tm_sec = 0;
    return (apr_int64_t) timegm(&tm);
}

typedef struct {
    double day;
    double month;
} quota_usage_t;

// The requests per token id since monthFrom and dayFrom from the answer of statd; NULL if it is invalid
static apr_hash_t *quotaUsage(apr_pool_t *p, const char *body, const apr_int64_t monthFrom, const apr_int64_t dayFrom) {
    JsonValue *root = parseJson(body);
    const JsonValue *series = root != NULL ? getValue(root, "series") : NULL;
    if (series == NULL || series->type != TYPE_ARRAY) {
        if (root != NULL) {
            freeJsonValue(root);
        }
        return NULL;
    }
    apr_hash_t *usage = apr_hash_make(p);
    for (size_t i = 0; i < series->arrayValue.count; ++i) {
        JsonValue *one = series->arrayValue.items[i];
        const JsonValue *key = getValue(one, "key");
        const JsonValue *points = getValue(one, "points");
        if (key == NULL || key->type != TYPE_STRING || *key->stringValue == '\0' || points == NULL
            || points->type != TYPE_ARRAY) {
            continue;
        }
        quota_usage_t *u = apr_pcalloc(p, sizeof(*u));
        for (size_t j = 0; j < points->arrayValue.count; ++j) {
            const JsonValue *pt = points->arrayValue.items[j];
            if (pt->type != TYPE_ARRAY || pt->arrayValue.count < 2 || pt->arrayValue.items[0]->type != TYPE_NUMBER
                || pt->arrayValue.items[1]->type != TYPE_NUMBER) {
                continue;
            }
            const double time = pt->arrayValue.items[0]->numberValue;
            const double count = pt->arrayValue.items[1]->numberValue;
            if (time >= (double) monthFrom) {
                u->month += count;
            }
            if (time >= (double) dayFrom) {
                u->day += count;
            }
        }
        apr_hash_set(usage, apr_pstrdup(p, key->stringValue), APR_HASH_KEY_STRING, u);
    }
    freeJsonValue(root);
    return usage;
}

// End of the current quota period (UTC): the next midnight or the start of the next month
static apr_int64_t quotaPeriodEnd(const char *period, const apr_int64_t now) {
    if (strcmp(period, "day") == 0) {
        return now - now % 86400 + 86400;
    }
    const time_t t = (time_t) now;
    struct tm tm;
    gmtime_r(&t, &tm);
    tm.tm_mon += 1; // timegm() normalizes December + 1
    tm.tm_mday = 1;
    tm.tm_hour = tm.tm_min = tm.tm_sec = 0;
    return (apr_int64_t) timegm(&tm);
}

// A time for the mails: YYYY-MM-DD HH:MM UTC
static const char *quotaTime(apr_pool_t *p, const apr_int64_t t) {
    const time_t tt = (time_t) t;
    struct tm tm;
    char buf[32];
    gmtime_r(&tt, &tm);
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M UTC", &tm);
    return apr_pstrdup(p, buf);
}

// Suspends a token over its quota until the period ends and tells the user and AdminMail
static void quotaSuspend(apr_pool_t *p, const sqlite3_int64 id, const sqlite3_int64 request, const char *tokenId,
                         const double used, const double quota, const char *period, const apr_int64_t now) {
    const apr_int64_t until = quotaPeriodEnd(period, now);
    sqlite3_stmt *s = storePrepare("UPDATE tokens SET suspended_until = ? WHERE id = ? AND status <> 'revoked'");
    int changed = 0;
    if (s != NULL) {
        sqlite3_bind_int64(s, 1, until);
        sqlite3_bind_int64(s, 2, id);
        changed = sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(store_db) > 0;
    }
    sqlite3_finalize(s);
    if (!changed) {
        return;
    }
    const char *usedText = apr_psprintf(p, "%.0f", used);
    const char *quotaText = apr_psprintf(p, "%.0f", quota);
    const char *untilText = quotaTime(p, until);
    storeAudit("system", "suspend", request, id,
               apr_psprintf(p, "quota: %s of %s requests per %s, until %s", usedText, quotaText, period, untilText));
    logMsg(LOG_NOTICE, "token %s suspended until %s: %s of %s requests per %s", tokenId, untilText, usedText,
           quotaText, period);

    s = storePrepare("SELECT name, email, organization, lang FROM requests WHERE id = ?");
    if (s == NULL) {
        return;
    }
    sqlite3_bind_int64(s, 1, request);
    if (sqlite3_step(s) == SQLITE_ROW) {
        const char *name = apr_pstrdup(p, (const char *) sqlite3_column_text(s, 0));
        const char *email = apr_pstrdup(p, (const char *) sqlite3_column_text(s, 1));
        const char *org = apr_pstrdup(p, (const char *) sqlite3_column_text(s, 2));
        const char *lang = apr_pstrdup(p, (const char *) sqlite3_column_text(s, 3));
        const int de = strcmp(lang, "de") == 0;
        const char *periodText = strcmp(period, "day") == 0 ? (de ? "Tag" : "day") : (de ? "Monat" : "month");
        const char *const vars[] = {"name", name, "organization", org, "id", tokenId, "used", usedText,
                                    "quota", quotaText, "period", periodText, "until", untilText, NULL};
        mailSend(p, email, lang, "quota", vars);
        if (tokend_cfg.adminMail != NULL) {
            const char *const adminVars[] = {"name", name, "email", email, "organization", org, "id", tokenId,
                                             "used", usedText, "quota", quotaText, "period", period,
                                             "until", untilText,
                                             "link", apr_pstrcat(p, tokend_cfg.publicUrl, "admin/#tokens", NULL),
                                             NULL};
            mailSend(p, tokend_cfg.adminMail, "admin", "quota", adminVars);
        }
    }
    sqlite3_finalize(s);
}

// Ends the suspensions whose period is over (the revocation list leaves them out already); for the log and audit
static void quotaResume(apr_pool_t *p, const apr_int64_t now) {
    sqlite3_stmt *s = storePrepare("SELECT id, request, token_id FROM tokens WHERE suspended_until <= ?");
    if (s == NULL) {
        return;
    }
    sqlite3_bind_int64(s, 1, now);
    apr_array_header_t *ids = apr_array_make(p, 4, sizeof(sqlite3_int64));
    while (sqlite3_step(s) == SQLITE_ROW) {
        storeAudit("system", "resume", sqlite3_column_int64(s, 1), sqlite3_column_int64(s, 0), NULL);
        logMsg(LOG_NOTICE, "token %s: suspension ended", (const char *) sqlite3_column_text(s, 2));
        APR_ARRAY_PUSH(ids, sqlite3_int64) = sqlite3_column_int64(s, 0);
    }
    sqlite3_finalize(s);
    for (int i = 0; i < ids->nelts; ++i) {
        char sql[96];
        snprintf(sql, sizeof(sql), "UPDATE tokens SET suspended_until = NULL WHERE id = %lld",
                 (long long) APR_ARRAY_IDX(ids, i, sqlite3_int64));
        storeExec(sql);
    }
}

static void quotaCheck(apr_pool_t *p, const apr_int64_t now) {
    quotaResume(p, now);

    // Only if a valid token has a quota
    sqlite3_stmt *s = storePrepare("SELECT count(*) FROM tokens WHERE quota IS NOT NULL AND status <> 'revoked'"
                                   " AND exp > ?");
    sqlite3_int64 count = 0;
    if (s != NULL) {
        sqlite3_bind_int64(s, 1, now);
        if (sqlite3_step(s) == SQLITE_ROW) {
            count = sqlite3_column_int64(s, 0);
        }
    }
    sqlite3_finalize(s);
    if (count == 0) {
        return;
    }

    const apr_int64_t monthFrom = monthStart(now);
    const apr_int64_t dayFrom = now - now % 86400;
    const char *body = NULL;
    const char *err = statsGet(p, apr_psprintf(p, "/api/timeseries?by=token&step=hour&from=%" APR_INT64_T_FMT
                                                  "&to=%" APR_INT64_T_FMT, monthFrom, now + 60), &body);
    apr_hash_t *usage = err == NULL ? quotaUsage(p, body, monthFrom, dayFrom) : NULL;
    if (err == NULL && usage == NULL) {
        err = "invalid JSON";
    }
    if (err != NULL) {
        if (!quota_failing) {
            quota_failing = 1;
            logMsg(LOG_ERR, "quotas: can't read the requests of the tokens from %s: %s; nothing is suspended until "
                   "it works again", tokend_cfg.statsApi, err);
        }
        return;
    }
    if (quota_failing) {
        quota_failing = 0;
        logMsg(LOG_NOTICE, "quotas: %s reachable again", tokend_cfg.statsApi);
    }

    s = storePrepare("SELECT id, request, token_id, quota, quota_period, suspended_until FROM tokens"
                     " WHERE quota IS NOT NULL AND status <> 'revoked' AND exp > ?");
    sqlite3_stmt *update = storePrepare("UPDATE tokens SET quota_used = ?, quota_checked = ? WHERE id = ?");
    if (s == NULL || update == NULL) {
        sqlite3_finalize(s);
        sqlite3_finalize(update);
        return;
    }
    sqlite3_bind_int64(s, 1, now);
    typedef struct {
        sqlite3_int64 id;
        sqlite3_int64 request;
        const char *tokenId;
        double used;
        double quota;
        const char *period;
    } over_t;
    apr_array_header_t *over = apr_array_make(p, 4, sizeof(over_t));
    storeExec("BEGIN");
    while (sqlite3_step(s) == SQLITE_ROW) {
        const char *tokenId = (const char *) sqlite3_column_text(s, 2);
        const char *period = (const char *) sqlite3_column_text(s, 4);
        const quota_usage_t *u = apr_hash_get(usage, tokenId, APR_HASH_KEY_STRING);
        const double used = u == NULL ? 0.0 : strcmp(period, "day") == 0 ? u->day : u->month;
        const double quota = sqlite3_column_double(s, 3);
        sqlite3_bind_double(update, 1, used);
        sqlite3_bind_int64(update, 2, now);
        sqlite3_bind_int64(update, 3, sqlite3_column_int64(s, 0));
        sqlite3_step(update);
        sqlite3_reset(update);
        const int suspended = sqlite3_column_type(s, 5) != SQLITE_NULL; // until its period ends
        if (used > quota && !suspended) {
            over_t *o = apr_array_push(over);
            o->id = sqlite3_column_int64(s, 0);
            o->request = sqlite3_column_int64(s, 1);
            o->tokenId = apr_pstrdup(p, tokenId);
            o->used = used;
            o->quota = quota;
            o->period = apr_pstrdup(p, period);
        }
    }
    sqlite3_finalize(s);
    sqlite3_finalize(update);
    storeExec("COMMIT");
    for (int i = 0; i < over->nelts; ++i) {
        const over_t *o = &APR_ARRAY_IDX(over, i, over_t);
        quotaSuspend(p, o->id, o->request, o->tokenId, o->used, o->quota, o->period, now);
    }
}

// --------------------------------------------------------------------------------------------------------------------
// Reminders
// --------------------------------------------------------------------------------------------------------------------

static void reminderCheck(apr_pool_t *p, const apr_int64_t now) {
    // Retrieved tokens expiring soon, not reminded yet, not renewed already (new token or open renewal request)
    sqlite3_stmt *s = storePrepare(
        "SELECT t.id, t.request, t.token_id, t.exp, r.name, r.email, r.organization, r.lang"
        " FROM tokens t JOIN requests r ON r.id = t.request"
        " WHERE t.status = 'delivered' AND t.reminded IS NULL AND t.exp > ?1 AND t.exp <= ?2"
        " AND NOT EXISTS (SELECT 1 FROM tokens n WHERE n.replaces = t.id)"
        " AND NOT EXISTS (SELECT 1 FROM requests o WHERE o.renews = t.id AND o.status = 'pending')");
    if (s == NULL) {
        return;
    }
    sqlite3_bind_int64(s, 1, now);
    sqlite3_bind_int64(s, 2, now + (apr_int64_t) tokend_cfg.reminderDays * 86400);
    typedef struct {
        sqlite3_int64 id;
        sqlite3_int64 request;
        const char *tokenId;
        apr_int64_t exp;
        const char *name;
        const char *email;
        const char *organization;
        const char *lang;
    } due_t;
    apr_array_header_t *due = apr_array_make(p, 4, sizeof(due_t));
    while (sqlite3_step(s) == SQLITE_ROW) {
        due_t *d = apr_array_push(due);
        d->id = sqlite3_column_int64(s, 0);
        d->request = sqlite3_column_int64(s, 1);
        d->tokenId = apr_pstrdup(p, (const char *) sqlite3_column_text(s, 2));
        d->exp = sqlite3_column_int64(s, 3);
        d->name = apr_pstrdup(p, (const char *) sqlite3_column_text(s, 4));
        d->email = apr_pstrdup(p, (const char *) sqlite3_column_text(s, 5));
        d->organization = apr_pstrdup(p, (const char *) sqlite3_column_text(s, 6));
        d->lang = apr_pstrdup(p, (const char *) sqlite3_column_text(s, 7));
    }
    sqlite3_finalize(s);

    for (int i = 0; i < due->nelts; ++i) {
        const due_t *d = &APR_ARRAY_IDX(due, i, due_t);
        const char *code = requestCode(p);
        if (code == NULL) {
            return;
        }
        // Marked first; if the mail fails, the mark is taken back and the next run tries again
        s = storePrepare("UPDATE tokens SET reminded = ?, renew_hash = ?, renew_expires = ? WHERE id = ?");
        int ok = s != NULL;
        if (ok) {
            sqlite3_bind_int64(s, 1, now);
            sqlite3_bind_text(s, 2, tokenHash(p, code), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(s, 3, d->exp + RENEW_LINK_GRACE);
            sqlite3_bind_int64(s, 4, d->id);
            ok = sqlite3_step(s) == SQLITE_DONE;
        }
        sqlite3_finalize(s);
        if (!ok) {
            continue;
        }
        const char *link = apr_pstrcat(p, tokend_cfg.publicUrl, "?lang=", d->lang, "#renew=", code, NULL);
        const char *const vars[] = {"name", d->name, "organization", d->organization, "id", d->tokenId,
                                    "expires", adminDate(p, d->exp), "link", link, NULL};
        if (mailSend(p, d->email, d->lang, "reminder", vars) != 0) {
            char sql[128];
            snprintf(sql, sizeof(sql), "UPDATE tokens SET reminded = NULL, renew_hash = NULL, renew_expires = NULL"
                                       " WHERE id = %lld", (long long) d->id);
            storeExec(sql);
            continue;
        }
        storeAudit("system", "reminder", d->request, d->id, d->email);
        logMsg(LOG_INFO, "token %s: reminder sent to %s", d->tokenId, d->email);
    }
}

// Called by the main loop
static void maintainTick(const apr_time_t now) {
    if (quota_next == 0) {
        quota_next = now + apr_time_from_sec(QUOTA_FIRST_DELAY);
        reminder_next = now + apr_time_from_sec(REMINDER_FIRST_DELAY);
    }
    if (tokend_cfg.statsApi != NULL && now >= quota_next) {
        quota_next = now + apr_time_from_sec(QUOTA_INTERVAL);
        apr_pool_t *p;
        apr_pool_create(&p, api_pool);
        quotaCheck(p, apr_time_sec(now));
        apr_pool_destroy(p);
    }
    if (tokend_cfg.reminderDays > 0 && now >= reminder_next) {
        reminder_next = now + apr_time_from_sec(REMINDER_INTERVAL);
        apr_pool_t *p;
        apr_pool_create(&p, api_pool);
        reminderCheck(p, apr_time_sec(now));
        apr_pool_destroy(p);
    }
}
