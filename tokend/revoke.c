// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.


// The revocation list for the proxies, on its own port (RevokeListen; restrict it to the proxies with the firewall).
// repudiatord fetches it every minute (RepudiatorTokenRevokeURL), checks it and stores it as its cache file, which the
// children read like RepudiatorTokenRevokeFile: lines starting with '#' are ignored, every other line is a token id.
//
//   # repudiator-tokend revoked tokens
//   #time 1797238854
//   #kid k1
//   partner-a
//   partner-b.2
//   #mac <hex HMAC-SHA256(secret of kid, "revoke|" + everything before this line)>
//
// Listed are the revoked tokens that haven't expired a day ago (older ones are refused for their exp anyway) and the
// tokens suspended for their quota until the next period starts (then they drop out of the list again). The time
// lets repudiatord refuse a list older than the one it has, the key is the SignKey: no secret of its own is needed.

#define REVOKE_EXPIRED_GRACE 86400

// The signed list; NULL on a database error
static const char *revokeList(apr_pool_t *p, const apr_int64_t now) {
    sqlite3_stmt *s = storePrepare("SELECT token_id FROM tokens WHERE exp > ?1"
                                   " AND (status = 'revoked' OR suspended_until > ?2) ORDER BY token_id");
    if (s == NULL) {
        return NULL;
    }
    sqlite3_bind_int64(s, 1, now - REVOKE_EXPIRED_GRACE);
    sqlite3_bind_int64(s, 2, now);
    api_buf_t b = {NULL, 0, 0, 0};
    bufPrintf(&b, "# repudiator-tokend revoked tokens\n#time %" APR_INT64_T_FMT "\n#kid %s\n", now,
              tokend_cfg.signKey->kid);
    int rc;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        bufStr(&b, (const char *) sqlite3_column_text(s, 0));
        bufStr(&b, "\n");
    }
    sqlite3_finalize(s);
    if (rc != SQLITE_DONE || b.oom) {
        free(b.data);
        return NULL;
    }
    const char *body = apr_pstrmemdup(p, b.data, b.len);
    free(b.data);

    const char *msg = apr_pstrcat(p, "revoke|", body, NULL);
    const char *secret = tokend_cfg.signKey->secret;
    uint8_t mac[SHA256_BYTES_SIZE];
    hmacSha256((const unsigned char *) secret, strlen(secret), (const unsigned char *) msg, strlen(msg), mac);
    char hex[SHA256_BYTES_SIZE * 2 + 1];
    hexEncode(mac, sizeof(mac), hex);
    return apr_pstrcat(p, body, "#mac ", hex, "\n", NULL);
}

// The handler of the RevokeListen server: GET /revoked
static api_result_t revokeHandler(__attribute__((unused)) void *cls, struct MHD_Connection *conn, const char *url,
                                  const char *method, __attribute__((unused)) const char *version,
                                  __attribute__((unused)) const char *upload, size_t *uploadSize,
                                  __attribute__((unused)) void **conCls) {
    api_buf_t b = {NULL, 0, 0, 0};
    if (strcmp(method, MHD_HTTP_METHOD_GET) != 0 || *uploadSize != 0) {
        bufStr(&b, "only GET\n");
        return apiRespond(conn, MHD_HTTP_METHOD_NOT_ALLOWED, "text/plain", &b);
    }
    if (strcmp(url, "/revoked") != 0) {
        bufStr(&b, "not found\n");
        return apiRespond(conn, MHD_HTTP_NOT_FOUND, "text/plain", &b);
    }
    apr_pool_t *pool;
    apr_pool_create(&pool, api_pool);
    const char *list = revokeList(pool, apr_time_sec(apr_time_now()));
    int status = MHD_HTTP_OK;
    if (list != NULL) {
        bufStr(&b, list);
    } else {
        bufStr(&b, "internal error\n");
        status = MHD_HTTP_INTERNAL_SERVER_ERROR;
    }
    apr_pool_destroy(pool);
    return apiRespond(conn, status, "text/plain; charset=utf-8", &b);
}
