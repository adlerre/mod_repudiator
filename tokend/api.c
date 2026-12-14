// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// HTTP API (libmicrohttpd) for the request form, the retrieval page and the admin view. It runs in the main loop
// (apiPoll), not in a thread of its own: the load is small, and the one database connection needs no locking. It has
// no login and no TLS: listen on localhost and put a web server in front of it, which protects the admin paths.

#define API_MAX_BODY        (64 * 1024)
#define API_CONNECTION_MAX  64

#if MHD_VERSION >= 0x00097002
typedef enum MHD_Result api_result_t;
#else
typedef int api_result_t;
#endif

static struct MHD_Daemon *api_daemon = NULL;
static struct MHD_Daemon *revoke_daemon = NULL; // RevokeListen
static apr_pool_t *api_pool = NULL;

typedef struct {
    struct MHD_Connection *conn;
    apr_pool_t *pool;  // of the request
    const char *method;
    const char *url;
    const char *body;  // POST body, NUL terminated; NULL for GET
    size_t bodyLen;
    const char *error; // set by the handlers
    apr_int64_t now;
} api_req_t;

// Body of a POST request, collected over the calls of the handler
typedef struct {
    char *data;
    size_t len;
    int tooLarge;
} api_upload_t;

// --------------------------------------------------------------------------------------------------------------------
// Endpoints
// --------------------------------------------------------------------------------------------------------------------

// Number of rows of a query with one integer result
static sqlite3_int64 apiCount(const char *sql) {
    sqlite3_stmt *s = storePrepare(sql);
    sqlite3_int64 n = 0;
    if (s != NULL && sqlite3_step(s) == SQLITE_ROW) {
        n = sqlite3_column_int64(s, 0);
    }
    sqlite3_finalize(s);
    return n;
}

// GET /api/status: version and counts, for checks
static int apiStatus(api_req_t *req, api_buf_t *b) {
    if (strcmp(req->method, MHD_HTTP_METHOD_GET) != 0) {
        req->error = "only GET";
        return MHD_HTTP_METHOD_NOT_ALLOWED;
    }
    bufStr(b, "{\"version\": ");
    bufJsonString(b, TOKEND_VERSION);
    bufStr(b, ", \"requests\": {");
    static const char *const requestStatus[] = {"unconfirmed", "pending", "rejected", "approved"};
    for (size_t i = 0; i < sizeof(requestStatus) / sizeof(requestStatus[0]); ++i) {
        const char *sql = apr_psprintf(req->pool, "SELECT count(*) FROM requests WHERE status = '%s'",
                                       requestStatus[i]);
        bufPrintf(b, "%s\"%s\": %lld", i > 0 ? ", " : "", requestStatus[i], (long long) apiCount(sql));
    }
    const char *active = apr_psprintf(req->pool, "SELECT count(*) FROM tokens WHERE status <> 'revoked' AND exp > %"
                                      APR_INT64_T_FMT, req->now);
    bufPrintf(b, "}, \"tokens\": {\"active\": %lld, \"revoked\": %lld}, \"signKey\": ",
              (long long) apiCount(active), (long long) apiCount("SELECT count(*) FROM tokens WHERE status = 'revoked'"));
    bufJsonString(b, tokend_cfg.signKey->kid);
    bufStr(b, "}");
    return MHD_HTTP_OK;
}

#include "request.c"
#include "admin.c"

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

static void apiCompleted(__attribute__((unused)) void *cls, __attribute__((unused)) struct MHD_Connection *conn,
                         void **conCls, __attribute__((unused)) enum MHD_RequestTerminationCode code) {
    api_upload_t *up = *conCls;
    if (up != NULL) {
        free(up->data);
        free(up);
        *conCls = NULL;
    }
}

static api_result_t apiHandler(__attribute__((unused)) void *cls, struct MHD_Connection *conn, const char *url,
                               const char *method, __attribute__((unused)) const char *version,
                               const char *upload, size_t *uploadSize, void **conCls) {
    api_buf_t b = {NULL, 0, 0, 0};
    const int isPost = strcmp(method, MHD_HTTP_METHOD_POST) == 0;
    if (!isPost && strcmp(method, MHD_HTTP_METHOD_GET) != 0) {
        bufStr(&b, "{\"error\": \"only GET and POST\"}");
        return apiRespond(conn, MHD_HTTP_METHOD_NOT_ALLOWED, "application/json", &b);
    }

    // POST: the first call only sets up the upload, the next ones bring the body, the last one (size 0) answers
    if (isPost) {
        api_upload_t *up = *conCls;
        if (up == NULL) {
            up = calloc(1, sizeof(*up));
            if (up == NULL) {
                return MHD_NO;
            }
            *conCls = up;
            return MHD_YES;
        }
        if (*uploadSize != 0) {
            if (up->len + *uploadSize > API_MAX_BODY) {
                up->tooLarge = 1;
            } else if (!up->tooLarge) {
                char *data = realloc(up->data, up->len + *uploadSize + 1);
                if (data == NULL) {
                    return MHD_NO;
                }
                memcpy(data + up->len, upload, *uploadSize);
                up->data = data;
                up->len += *uploadSize;
                up->data[up->len] = '\0';
            }
            *uploadSize = 0;
            return MHD_YES;
        }
        if (up->tooLarge) {
            bufStr(&b, "{\"error\": \"request too large\"}");
            return apiRespond(conn, 413, "application/json", &b); // name differs between libmicrohttpd versions
        }
        // Only JSON: a form of another site can't send it without a CORS preflight (protection against CSRF)
        const char *type = MHD_lookup_connection_value(conn, MHD_HEADER_KIND, MHD_HTTP_HEADER_CONTENT_TYPE);
        if (type == NULL || strncasecmp(type, "application/json", 16) != 0) {
            bufStr(&b, "{\"error\": \"expected Content-Type: application/json\"}");
            return apiRespond(conn, MHD_HTTP_UNSUPPORTED_MEDIA_TYPE, "application/json", &b);
        }
    } else if (*uploadSize != 0) {
        bufStr(&b, "{\"error\": \"GET without a body\"}");
        return apiRespond(conn, MHD_HTTP_BAD_REQUEST, "application/json", &b);
    }

    apr_pool_t *pool;
    apr_pool_create(&pool, api_pool);
    const api_upload_t *up = isPost ? *conCls : NULL;
    api_req_t req = {conn, pool, method, url, up != NULL ? (up->data != NULL ? up->data : "") : NULL,
                     up != NULL ? up->len : 0, NULL, apr_time_sec(apr_time_now())};
    int status;
    const char *type = "application/json";
    if (strcmp(url, "/api/status") == 0) {
        status = apiStatus(&req, &b);
    } else if (strcmp(url, "/api/request") == 0) {
        status = apiRequest(&req, &b);
    } else if (strcmp(url, "/api/confirm") == 0) {
        status = apiConfirm(&req, &b);
    } else if (strcmp(url, "/api/renewal") == 0) {
        status = apiRenewal(&req, &b);
    } else if (strcmp(url, "/api/retrieve") == 0) {
        status = apiRetrieve(&req, &b);
    } else if (strncmp(url, "/api/admin/", 11) == 0) {
        static const struct {
            const char *name;
            int (*handler)(api_req_t *, api_buf_t *);
        } admin[] = {
            {"config", adminConfig}, {"requests", adminRequests}, {"tokens", adminTokens}, {"audit", adminAuditLog},
            {"approve", adminApprove}, {"reject", adminReject}, {"revoke", adminRevoke}, {"link", adminLink},
            {"renew", adminRenew}, {"quota", adminSetQuota},
        };
        status = MHD_HTTP_NOT_FOUND;
        req.error = "unknown endpoint";
        for (size_t i = 0; i < sizeof(admin) / sizeof(admin[0]); ++i) {
            if (strcmp(url + 11, admin[i].name) == 0) {
                req.error = NULL;
                status = admin[i].handler(&req, &b);
                break;
            }
        }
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
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
    }
    if (bind(fd, (const struct sockaddr *) &sa->sa, (socklen_t) sa->salen) != 0 || listen(fd, SOMAXCONN) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

// Starts an HTTP server without a thread of its own on addr; NULL on errors (logged)
static struct MHD_Daemon *apiStartDaemon(const apr_sockaddr_t *addr, const char *name, MHD_AccessHandlerCallback handler) {
    int fd = apiListenSocket(addr);
    if (fd < 0) {
        logMsg(LOG_ERR, "can't listen on %s: %s", name, strerror(errno));
        return NULL;
    }
    unsigned int flags = 0;
    if (addr->family == APR_INET6) {
        flags |= MHD_USE_IPv6;
    }
    struct MHD_Daemon *d = MHD_start_daemon(flags, addr->port, NULL, NULL, handler, NULL,
                                            MHD_OPTION_LISTEN_SOCKET, (MHD_socket) fd,
                                            MHD_OPTION_CONNECTION_LIMIT, (unsigned int) API_CONNECTION_MAX,
                                            MHD_OPTION_CONNECTION_TIMEOUT, (unsigned int) 30,
                                            MHD_OPTION_NOTIFY_COMPLETED, apiCompleted, NULL,
                                            MHD_OPTION_END);
    if (d == NULL) {
        close(fd);
        logMsg(LOG_ERR, "can't start the HTTP server on %s", name);
    }
    return d;
}

#include "revoke.c"
#include "maintain.c"

static int apiStart(void) {
    apr_pool_create(&api_pool, tokend_pool);
    api_daemon = apiStartDaemon(tokend_cfg.apiListen, tokend_cfg.apiListenName, apiHandler);
    if (api_daemon == NULL) {
        return -1;
    }
    logMsg(LOG_NOTICE, "api listening on %s", tokend_cfg.apiListenName);
    if (tokend_cfg.revokeListen != NULL) {
        revoke_daemon = apiStartDaemon(tokend_cfg.revokeListen, tokend_cfg.revokeListenName, revokeHandler);
        if (revoke_daemon == NULL) {
            return -1;
        }
        logMsg(LOG_NOTICE, "revocation list on %s/revoked", tokend_cfg.revokeListenName);
    }
    return 0;
}

// Adds the sockets of d to the sets and lowers *wait to its timeout; 0 or -1
static int apiFdset(struct MHD_Daemon *d, fd_set *rs, fd_set *ws, fd_set *es, MHD_socket *max,
                    apr_interval_time_t *wait) {
    if (MHD_get_fdset(d, rs, ws, es, max) != MHD_YES) {
        logMsg(LOG_ERR, "api: can't get the sockets of the HTTP server");
        return -1;
    }
    MHD_UNSIGNED_LONG_LONG mhdTimeout; // milliseconds
    if (MHD_get_timeout(d, &mhdTimeout) == MHD_YES && (apr_interval_time_t) mhdTimeout * 1000 < *wait) {
        *wait = (apr_interval_time_t) mhdTimeout * 1000;
    }
    return 0;
}

// Serves the HTTP servers for up to timeout
static void apiPoll(const apr_interval_time_t timeout) {
    fd_set rs, ws, es;
    FD_ZERO(&rs);
    FD_ZERO(&ws);
    FD_ZERO(&es);
    MHD_socket max = 0;
    apr_interval_time_t wait = timeout;
    if (apiFdset(api_daemon, &rs, &ws, &es, &max, &wait) != 0
        || (revoke_daemon != NULL && apiFdset(revoke_daemon, &rs, &ws, &es, &max, &wait) != 0)) {
        return;
    }
    struct timeval tv = {(time_t) (wait / APR_USEC_PER_SEC), (suseconds_t) (wait % APR_USEC_PER_SEC)};
    if (select(max + 1, &rs, &ws, &es, &tv) < 0 && errno != EINTR) {
        logMsg(LOG_ERR, "api: select: %s", strerror(errno));
        return;
    }
    MHD_run_from_select(api_daemon, &rs, &ws, &es);
    if (revoke_daemon != NULL) {
        MHD_run_from_select(revoke_daemon, &rs, &ws, &es);
    }
}

static void apiStop(void) {
    if (api_daemon != NULL) {
        MHD_stop_daemon(api_daemon);
        api_daemon = NULL;
    }
    if (revoke_daemon != NULL) {
        MHD_stop_daemon(revoke_daemon);
        revoke_daemon = NULL;
    }
}
