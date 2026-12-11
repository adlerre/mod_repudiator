// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Receiving: TCP connections of the nodes, each a stream of signed batches (see src/stats_batch.c)

#define RECEIVE_AUTH_TIMEOUT        apr_time_from_sec(10)  // until the first valid batch
#define RECEIVE_IDLE_TIMEOUT        apr_time_from_sec(120) // without data; the nodes send a heartbeat every 30 s
#define RECEIVE_READ_CHUNK          (64 * 1024)

typedef struct {
    apr_pool_t *pool;
    apr_socket_t *sock;
    apr_pollfd_t pfd;
    char address[64];
    apr_time_t accepted;
    apr_time_t lastData;
    statd_node_t *node; // set by the first valid batch
    unsigned char *buf;
    size_t len;
} statd_conn_t;

static apr_socket_t *receive_listener = NULL;
static apr_pollset_t *receive_pollset = NULL;
static statd_conn_t **receive_conns = NULL; // maxConnections slots
static int receive_count = 0;

static int receiveOpen(void) {
    const apr_sockaddr_t *sa = statd_cfg.listen;
    apr_status_t rv = apr_socket_create(&receive_listener, sa->family, SOCK_STREAM, APR_PROTO_TCP, statd_pool);
    if (rv == APR_SUCCESS) {
        apr_socket_opt_set(receive_listener, APR_SO_REUSEADDR, 1);
        rv = apr_socket_bind(receive_listener, (apr_sockaddr_t *) sa);
    }
    if (rv == APR_SUCCESS) {
        rv = apr_socket_listen(receive_listener, SOMAXCONN);
    }
    if (rv == APR_SUCCESS) {
        rv = apr_socket_opt_set(receive_listener, APR_SO_NONBLOCK, 1);
    }
    if (rv == APR_SUCCESS) {
        rv = apr_pollset_create(&receive_pollset, (apr_uint32_t) statd_cfg.maxConnections + 1, statd_pool, 0);
    }
    if (rv == APR_SUCCESS) {
        apr_pollfd_t pfd = {statd_pool, APR_POLL_SOCKET, APR_POLLIN, 0, {NULL}, NULL};
        pfd.desc.s = receive_listener;
        rv = apr_pollset_add(receive_pollset, &pfd);
    }
    if (rv != APR_SUCCESS) {
        char err[256];
        logMsg(LOG_ERR, "can't listen on %s: %s", statd_cfg.listenName, apr_strerror(rv, err, sizeof(err)));
        return -1;
    }

    receive_conns = apr_pcalloc(statd_pool, sizeof(statd_conn_t *) * (size_t) statd_cfg.maxConnections);
    logMsg(LOG_NOTICE, "listening on %s", statd_cfg.listenName);
    return 0;
}

static void receiveClose(statd_conn_t *c) {
    apr_pollset_remove(receive_pollset, &c->pfd);
    apr_socket_close(c->sock);
    free(c->buf);
    for (int i = 0; i < statd_cfg.maxConnections; ++i) {
        if (receive_conns[i] == c) {
            receive_conns[i] = NULL;
            break;
        }
    }
    --receive_count;
    apr_pool_destroy(c->pool);
}

static void receiveAccept(const apr_time_t now) {
    for (;;) {
        apr_pool_t *pool;
        apr_pool_create(&pool, statd_pool);
        apr_socket_t *sock;
        if (apr_socket_accept(&sock, receive_listener, pool) != APR_SUCCESS) {
            apr_pool_destroy(pool);
            return;
        }

        apr_sockaddr_t *sa = NULL;
        char *ip = NULL;
        apr_socket_addr_get(&sa, APR_REMOTE, sock);
        if (sa != NULL) {
            apr_sockaddr_ip_get(&ip, sa);
        }

        int slot = -1;
        for (int i = 0; i < statd_cfg.maxConnections && slot < 0; ++i) {
            if (receive_conns[i] == NULL) {
                slot = i;
            }
        }
        if (slot < 0) {
            logMsg(LOG_WARNING, "too many connections (%d), closing the one from %s", receive_count,
                   ip != NULL ? ip : "?");
            apr_socket_close(sock);
            apr_pool_destroy(pool);
            continue;
        }

        statd_conn_t *c = apr_pcalloc(pool, sizeof(*c));
        c->pool = pool;
        c->sock = sock;
        c->accepted = now;
        c->lastData = now;
        apr_cpystrn(c->address, ip != NULL ? ip : "?", sizeof(c->address));
        apr_socket_opt_set(sock, APR_SO_NONBLOCK, 1);
        apr_socket_timeout_set(sock, 0);

        c->pfd = (apr_pollfd_t) {pool, APR_POLL_SOCKET, APR_POLLIN, 0, {NULL}, c};
        c->pfd.desc.s = sock;
        if (apr_pollset_add(receive_pollset, &c->pfd) != APR_SUCCESS) {
            apr_socket_close(sock);
            apr_pool_destroy(pool);
            continue;
        }
        receive_conns[slot] = c;
        ++receive_count;
        logMsg(LOG_DEBUG, "connection from %s", c->address);
    }
}

// Rejects the stream of a connection: logs, counts and closes it
static void receiveReject(statd_conn_t *c, statd_node_t *node, const char *reason) {
    logMsg(LOG_WARNING, "rejected the stream from %s (node %s): %s", c->address, node != NULL ? node->name : "?",
           reason);
    if (node != NULL) {
        // Saved with the next commit
        storeBegin(apr_time_now());
        node->rejected++;
        node->dirty = 1;
    }
    receiveClose(c);
}

// Raw events kept: everything the module acted on, the rest as a sample
static int receiveKeepRaw(const JsonValue *ev) {
    const char *kind = NULL;
    const char *state = NULL;
    double abuse = 0.0;
    int powFailed = 0;
    for (size_t i = 0; i < ev->objectValue.count; ++i) {
        const char *key = ev->objectValue.pairs[i].key;
        const JsonValue *v = ev->objectValue.pairs[i].value;
        if (strcmp(key, "kind") == 0 && v->type == TYPE_STRING) {
            kind = v->stringValue;
        } else if (strcmp(key, "state") == 0 && v->type == TYPE_STRING) {
            state = v->stringValue;
        } else if (strcmp(key, "abuse") == 0 && v->type == TYPE_NUMBER) {
            abuse = v->numberValue;
        } else if (strcmp(key, "flags") == 0 && v->type == TYPE_ARRAY) {
            for (size_t f = 0; f < v->arrayValue.count; ++f) {
                const JsonValue *item = v->arrayValue.items[f];
                powFailed |= item->type == TYPE_STRING && strcmp(item->stringValue, "powFailed") == 0;
            }
        }
    }

    if (kind == NULL || strcmp(kind, "request") != 0 || abuse != 0.0 || powFailed
        || (state != NULL && strcmp(state, "OK") != 0 && strcmp(state, "POW") != 0)) {
        return 1;
    }
    return statd_cfg.rawSample >= 1.0 || (double) rand() / ((double) RAND_MAX + 1.0) < statd_cfg.rawSample;
}

// Stores the events of a verified payload (JSON lines). Returns the number of lines that weren't valid events.
static unsigned int receivePayload(statd_node_t *node, char *payload, const size_t len) {
    unsigned int invalid = 0;
    char *end = payload + len;
    for (char *line = payload; line < end;) {
        char *nl = memchr(line, '\n', (size_t) (end - line));
        if (nl == NULL) {
            ++invalid;
            break;
        }
        *nl = '\0';

        JsonValue *ev = parseJson(line);
        if (ev == NULL || ev->type != TYPE_OBJECT) {
            ++invalid;
        } else if (receiveKeepRaw(ev) && storeEvent(node, ev) != 0) {
            ++invalid;
        }
        freeJsonValue(ev);
        line = nl + 1;
    }
    return invalid;
}

// Handles the complete batches in the buffer. Returns -1 if the connection was closed.
static int receiveBatches(statd_conn_t *c, const apr_time_t now) {
    size_t off = 0;
    while (c->len - off >= STATS_BATCH_HEADER) {
        unsigned char *p = c->buf + off;
        stats_batch_t b;
        if (batchReadHeader(p, &b) != 0) {
            receiveReject(c, c->node, "invalid batch header");
            return -1;
        }
        const size_t total = batchLength(&b);
        if (c->len - off < total) {
            break;
        }

        statd_node_t *node = findNode((const char *) p + STATS_BATCH_HEADER, b.nodeLen);
        if (node == NULL) {
            char name[STATS_BATCH_MAX_NODE + 1];
            size_t n = 0;
            for (; n < b.nodeLen; ++n) {
                const unsigned char ch = p[STATS_BATCH_HEADER + n];
                name[n] = (char) (ch >= 0x20 && ch < 0x7f ? ch : '?');
            }
            name[n] = '\0';
            receiveReject(c, NULL, apr_psprintf(c->pool, "unknown node '%s'", name));
            return -1;
        }
        if (c->node != NULL && c->node != node) {
            receiveReject(c, node, apr_psprintf(c->pool, "node changed from %s", c->node->name));
            return -1;
        }
        if (!batchVerify(p, &b, node->secret)) {
            receiveReject(c, node, "invalid HMAC (wrong secret?)");
            return -1;
        }
        if (b.epoch < node->epoch || (b.epoch == node->epoch && b.seq <= node->seq)) {
            receiveReject(c, node, apr_psprintf(c->pool,
                                                "replayed or old batch (epoch %" APR_UINT64_T_FMT ", seq %"
                                                APR_UINT64_T_FMT ", last %" APR_UINT64_T_FMT "/%" APR_UINT64_T_FMT ")",
                                                (apr_uint64_t) b.epoch, (apr_uint64_t) b.seq,
                                                (apr_uint64_t) node->epoch, (apr_uint64_t) node->seq));
            return -1;
        }

        if (c->node == NULL) {
            c->node = node;
            logMsg(LOG_INFO, "node %s connected from %s", node->name, c->address);
        }

        storeBegin(now);
        const unsigned int invalid =
            receivePayload(node, (char *) p + STATS_BATCH_HEADER + b.nodeLen, b.payloadLen);
        if (invalid > 0) {
            logMsg(LOG_WARNING, "node %s sent %u invalid events in batch %" APR_UINT64_T_FMT, node->name, invalid,
                   (apr_uint64_t) b.seq);
        }

        node->epoch = b.epoch;
        node->seq = b.seq;
        node->lastSeen = now;
        apr_cpystrn(node->address, c->address, sizeof(node->address));
        node->batches++;
        node->events += b.count;
        node->dirty = 1;

        off += total;
    }

    if (off > 0) {
        memmove(c->buf, c->buf + off, c->len - off);
        c->len -= off;
    }
    return 0;
}

static void receiveRead(statd_conn_t *c, const apr_time_t now) {
    if (c->buf == NULL) {
        c->buf = malloc(STATS_BATCH_MAX);
        if (c->buf == NULL) {
            logMsg(LOG_ERR, "out of memory for the connection from %s", c->address);
            receiveClose(c);
            return;
        }
    }

    for (;;) {
        apr_size_t n = STATS_BATCH_MAX - c->len;
        if (n > RECEIVE_READ_CHUNK) {
            n = RECEIVE_READ_CHUNK;
        }
        const apr_status_t rv = apr_socket_recv(c->sock, (char *) c->buf + c->len, &n);
        c->len += n;
        if (n > 0) {
            c->lastData = now;
            if (receiveBatches(c, now) != 0) {
                return;
            }
        }
        if (rv == APR_SUCCESS && n > 0) {
            continue;
        }
        if (APR_STATUS_IS_EAGAIN(rv)) {
            return;
        }

        // Closed by the node (or an error)
        if (c->node != NULL) {
            logMsg(LOG_INFO, "node %s disconnected from %s", c->node->name, c->address);
        }
        if (c->len > 0) {
            logMsg(LOG_WARNING, "connection from %s closed with %lu bytes of an incomplete batch", c->address,
                   (unsigned long) c->len);
        }
        receiveClose(c);
        return;
    }
}

// Closes connections that sent no valid batch in time, and those of nodes that went silent (half-open connections)
static void receiveTimeouts(const apr_time_t now) {
    for (int i = 0; i < statd_cfg.maxConnections; ++i) {
        statd_conn_t *c = receive_conns[i];
        if (c == NULL) {
            continue;
        }
        if (c->node == NULL && now - c->accepted >= RECEIVE_AUTH_TIMEOUT) {
            logMsg(LOG_WARNING, "closing the connection from %s: no valid batch within %d seconds", c->address,
                   (int) apr_time_sec(RECEIVE_AUTH_TIMEOUT));
            receiveClose(c);
        } else if (c->node != NULL && now - c->lastData >= RECEIVE_IDLE_TIMEOUT) {
            logMsg(LOG_WARNING, "closing the connection of node %s from %s: nothing received for %d seconds",
                   c->node->name, c->address, (int) apr_time_sec(RECEIVE_IDLE_TIMEOUT));
            receiveClose(c);
        }
    }
}

// Waits up to timeout for data and handles it
static void receivePoll(const apr_interval_time_t timeout) {
    apr_int32_t num = 0;
    const apr_pollfd_t *ready = NULL;
    const apr_status_t rv = apr_pollset_poll(receive_pollset, timeout, &num, &ready);
    const apr_time_t now = apr_time_now();

    if (rv == APR_SUCCESS) {
        for (apr_int32_t i = 0; i < num; ++i) {
            if (ready[i].desc.s == receive_listener) {
                receiveAccept(now);
            } else {
                receiveRead(ready[i].client_data, now);
            }
        }
    }
    receiveTimeouts(now);
}

static void receiveShutdown(void) {
    for (int i = 0; i < statd_cfg.maxConnections; ++i) {
        if (receive_conns[i] != NULL) {
            receiveClose(receive_conns[i]);
        }
    }
    apr_socket_close(receive_listener);
}
