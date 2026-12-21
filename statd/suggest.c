// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Rule suggestions: paths, User-Agents and ASNs that fail again and again (4xx, or the module acts on them), from many
// addresses and over many hours, but never succeed, become ready-made RepudiatorURIReputation, RepudiatorUAReputation
// and RepudiatorASNReputation lines. Nothing is applied: the admin decides.
//
// 1. Keys: the top lists (top_hour, completed by the minutes not summed up yet) of the range, per key the sums of
//    count, acted, ok and fail, the hours with the key and the distinct addresses (hll.c).
// 2. Candidates: keys matched by a SuggestIgnore pattern (by default the challenge URI of the module) never are; others
//    need at least SuggestMinCount requests, SuggestMinHours hours and SuggestMinAddresses addresses; at least
//    SuggestMinShare of the requests failed or acted on; paths and User-Agents never answered with 2xx/304, ASNs at
//    most 1 % of the requests.
// 3. Patterns: candidate paths with a common hidden segment (/.env, /.git/), a common first directory or a common
//    extension make one rule, if at least SuggestMinGroup of them do; directories with a common beginning are merged
//    (^/wp-(admin|includes)/). User-Agents of a common product make one rule (^python-requests([/ ;(]|$)). The rest
//    become exact rules, ASNs always.
// 4. Counter check: every pattern is matched (case-insensitive, like the module) against the keys of the top lists
//    that were answered with 2xx/304 and against the raw events with 2xx/304 (the full URI with query string, like the
//    module). A pattern that matches any of them is not suggested: a group falls back to its keys, a key is dropped.
// 5. Confidence: high with at least 99 % failed or acted on, 4 x the addresses and 4 x the hours; medium with 2 x the
//    addresses and hours; otherwise low (ASNs at most medium). The weight comes from SuggestWeights. A rule whose
//    requests the module acted on to at least 90 % already is marked as covered: the JSON lists it, the text output
//    only counts it (--show-handled lists it).
//
// Patterns use only what POSIX ERE and PCRE2 read alike: escaped characters, ^, $, groups with |, [^/]+ and a bracket
// expression.

#define SUG_EXAMPLES                5
#define SUG_COVERED_SHARE           0.9
#define SUG_ASN_OK_SHARE            0.01
#define SUG_RAW_LIMIT               200000  // distinct successful URIs or User-Agents of the raw events checked
#define SUG_PREFIX_MIN              3       // common beginning of directories that are merged

enum { SUG_URI, SUG_UA, SUG_ASN, SUG_TYPES };

static const char *const sug_type_names[SUG_TYPES] = {"uri", "ua", "asn"};
static const char *const sug_dims[SUG_TYPES] = {"path", "ua", "asn"};
static const char *const sug_directives[SUG_TYPES] = {
    "RepudiatorURIReputation", "RepudiatorUAReputation", "RepudiatorASNReputation"
};
static const char *const sug_confidence_names[3] = {"high", "medium", "low"};

// Sums of a key of the top lists in the range
typedef struct {
    const char *key;
    double count;
    double acted;
    double ok;
    double fail;
    double error;
    int hours;
    int hasIps;
    unsigned char ips[HLL_REGISTERS];
    int candidate;
    int used; // part of a rule
} sug_key_t;

// A string answered with 2xx/304 and how often
typedef struct {
    const char *s;
    double n;
} sug_good_t;

typedef struct {
    int type;
    const char *pattern; // regular expression, or the ASN
    const char *kind;    // hidden, directory, extension, product, exact
    double count;
    double acted;
    double ok;
    double fail;
    double error;
    int hours;
    unsigned char ips[HLL_REGISTERS];
    double addresses;
    int keys;
    const char *examples[SUG_EXAMPLES];
    int nexamples;
    int confidence; // index into sug_confidence_names
    double weight;
    int covered;
} sug_rule_t;

typedef struct {
    apr_pool_t *pool;
    sqlite3 *db;
    apr_int64_t from;
    apr_int64_t to;
    int days;
    apr_array_header_t *keys[SUG_TYPES]; // sug_key_t
    apr_array_header_t *good[2];         // sug_good_t: paths (and URIs), User-Agents
    long goodKeys;                       // keys of the top lists answered with 2xx/304
    long goodRaw;                        // successful raw events
    apr_array_header_t *rules;           // sug_rule_t *
    int dropped;                         // patterns that matched successful requests
    int ignored;                         // keys matched by SuggestIgnore
    const char *error;
} sug_ctx_t;

// --------------------------------------------------------------------------------------------------------------------
// Loading
// --------------------------------------------------------------------------------------------------------------------

// Hours from here on come from the minutes: the current hour and those whose minutes changed since they were summed
static apr_int64_t sugHourSplit(sqlite3 *db, const apr_int64_t now) {
    apr_int64_t split = now - now % 3600;
    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(db, "SELECT min(hour) FROM rollup_pending", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_type(stmt, 0) != SQLITE_NULL) {
            const apr_int64_t pending = sqlite3_column_int64(stmt, 0);
            split = pending < split ? pending : split;
        }
        sqlite3_finalize(stmt);
    }
    return split;
}

static sqlite3_stmt *sugPrepare(sug_ctx_t *ctx, const char *sql) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        logMsg(LOG_ERR, "suggest: %s: %s", sql, sqlite3_errmsg(ctx->db));
        ctx->error = "database error";
        return NULL;
    }
    return stmt;
}

static int sugLoadKeys(sug_ctx_t *ctx, const apr_int64_t now) {
    sqlite3_stmt *stmt = sugPrepare(
        ctx, "SELECT dim, key, sum(count), sum(acted), sum(ok), sum(fail), sum(error),"
             " count(DISTINCT time - time % 3600), hll_merge(ips) FROM ("
             "  SELECT time, dim, key, count, acted, error, ok, fail, ips FROM top_hour WHERE time < :split"
             "  UNION ALL SELECT time, dim, key, count, acted, error, ok, fail, ips FROM top_minute"
             "  WHERE time >= :split)"
             " WHERE dim IN ('path', 'ua', 'asn') AND time >= :from AND time < :to GROUP BY dim, key");
    if (stmt == NULL) {
        return -1;
    }
    sqlite3_bind_int64(stmt, sqlite3_bind_parameter_index(stmt, ":split"), sugHourSplit(ctx->db, now));
    sqlite3_bind_int64(stmt, sqlite3_bind_parameter_index(stmt, ":from"), ctx->from);
    sqlite3_bind_int64(stmt, sqlite3_bind_parameter_index(stmt, ":to"), ctx->to);
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const char *dim = (const char *) sqlite3_column_text(stmt, 0);
        const char *key = (const char *) sqlite3_column_text(stmt, 1);
        int type = -1;
        for (int t = 0; dim != NULL && t < SUG_TYPES; ++t) {
            type = strcmp(dim, sug_dims[t]) == 0 ? t : type;
        }
        if (type < 0 || key == NULL || *key == '\0') {
            continue;
        }
        sug_key_t *k = apr_array_push(ctx->keys[type]);
        memset(k, 0, sizeof(*k));
        k->key = apr_pstrdup(ctx->pool, key);
        k->count = sqlite3_column_double(stmt, 2);
        k->acted = sqlite3_column_double(stmt, 3);
        k->ok = sqlite3_column_double(stmt, 4);
        k->fail = sqlite3_column_double(stmt, 5);
        k->error = sqlite3_column_double(stmt, 6);
        k->hours = sqlite3_column_int(stmt, 7);
        if (sqlite3_column_type(stmt, 8) == SQLITE_BLOB && sqlite3_column_bytes(stmt, 8) == HLL_REGISTERS) {
            memcpy(k->ips, sqlite3_column_blob(stmt, 8), HLL_REGISTERS);
            k->hasIps = 1;
        }
        if (type != SUG_ASN && k->ok > 0.0) {
            sug_good_t *g = apr_array_push(ctx->good[type]);
            g->s = k->key;
            g->n = k->ok;
            ctx->goodKeys++;
        }
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        logMsg(LOG_ERR, "suggest: reading the top lists: %s", sqlite3_errmsg(ctx->db));
        ctx->error = "database error";
        return -1;
    }
    return 0;
}

// The URIs and User-Agents of the raw events answered with 2xx/304 (a sample of the passed requests, see RawSample)
static int sugLoadRaw(sug_ctx_t *ctx) {
    static const char *const cols[2] = {"uri", "ua"};
    for (int t = 0; t < 2; ++t) {
        char sql[400];
        snprintf(sql, sizeof(sql),
                 "SELECT %s, count(*) FROM events WHERE time >= :from AND time < :to AND kind = 'request'"
                 " AND state = 'OK' AND ((status >= 200 AND status < 300) OR status = 304) AND %s IS NOT NULL"
                 " GROUP BY 1 LIMIT %d", cols[t], cols[t], SUG_RAW_LIMIT);
        sqlite3_stmt *stmt = sugPrepare(ctx, sql);
        if (stmt == NULL) {
            return -1;
        }
        sqlite3_bind_int64(stmt, sqlite3_bind_parameter_index(stmt, ":from"), ctx->from * APR_USEC_PER_SEC);
        sqlite3_bind_int64(stmt, sqlite3_bind_parameter_index(stmt, ":to"), ctx->to * APR_USEC_PER_SEC);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *s = (const char *) sqlite3_column_text(stmt, 0);
            if (s == NULL || *s == '\0') {
                continue;
            }
            sug_good_t *g = apr_array_push(ctx->good[t]);
            g->s = apr_pstrdup(ctx->pool, s);
            g->n = sqlite3_column_double(stmt, 1);
            ctx->goodRaw += (long) g->n;
        }
        sqlite3_finalize(stmt);
    }
    return 0;
}

// --------------------------------------------------------------------------------------------------------------------
// Candidates and rules
// --------------------------------------------------------------------------------------------------------------------

// The requests of a key at least (the top lists may count a key too high by error), never less than the failed ones
static double sugEffective(const double count, const double error, const double bad) {
    const double eff = count - error;
    return eff > bad ? eff : bad;
}

// Is the key matched by a SuggestIgnore pattern of its dimension?
static int sugIgnored(const int type, const char *key) {
    for (int i = 0; i < statd_cfg.suggestIgnore->nelts; ++i) {
        const statd_ignore_t *ig = APR_ARRAY_IDX(statd_cfg.suggestIgnore, i, statd_ignore_t *);
        if (ig->type == type && regexec(&ig->re, key, 0, NULL, 0) == 0) {
            return 1;
        }
    }
    return 0;
}

static int sugIsCandidate(const int type, const sug_key_t *k) {
    const double bad = k->acted + k->fail;
    const double eff = sugEffective(k->count, k->error, bad);
    if (eff < statd_cfg.suggestMinCount || k->hours < statd_cfg.suggestMinHours || !k->hasIps
        || hllCount(k->ips) < statd_cfg.suggestMinAddresses || bad < statd_cfg.suggestMinShare * eff) {
        return 0;
    }
    return type == SUG_ASN ? k->ok <= SUG_ASN_OK_SHARE * eff : k->ok <= 0.0;
}

// Is any string answered with 2xx/304 matched by the pattern? -1 if it doesn't compile (not suggested either).
static int sugMatchesGood(const sug_ctx_t *ctx, const int type, const char *pattern) {
    regex_t re;
    if (regcomp(&re, pattern, REG_EXTENDED | REG_ICASE | REG_NOSUB) != 0) {
        logMsg(LOG_WARNING, "suggest: pattern %s doesn't compile", pattern);
        return -1;
    }
    const apr_array_header_t *good = ctx->good[type];
    int hit = 0;
    for (int i = 0; i < good->nelts && !hit; ++i) {
        hit = regexec(&re, APR_ARRAY_IDX(good, i, sug_good_t).s, 0, NULL, 0) == 0;
    }
    regfree(&re);
    return hit;
}

static int sugCompareCount(const void *a, const void *b) {
    const double ca = (*(sug_key_t *const *) a)->count;
    const double cb = (*(sug_key_t *const *) b)->count;
    return ca < cb ? 1 : ca > cb ? -1 : 0;
}

// Adds a rule made of the keys, unless the pattern matches successful requests. Returns 1 if added.
static int sugAddRule(sug_ctx_t *ctx, const int type, const char *pattern, const char *kind, sug_key_t **members,
                      const int n) {
    if (type != SUG_ASN && sugMatchesGood(ctx, type, pattern) != 0) {
        return 0;
    }
    sug_rule_t *r = apr_pcalloc(ctx->pool, sizeof(*r));
    r->type = type;
    r->pattern = pattern;
    r->kind = kind;
    qsort(members, (size_t) n, sizeof(sug_key_t *), sugCompareCount);
    for (int i = 0; i < n; ++i) {
        const sug_key_t *k = members[i];
        r->count += k->count;
        r->acted += k->acted;
        r->ok += k->ok;
        r->fail += k->fail;
        r->error += k->error;
        r->hours = k->hours > r->hours ? k->hours : r->hours;
        hllMerge(r->ips, k->ips);
        if (r->nexamples < SUG_EXAMPLES) {
            r->examples[r->nexamples++] = k->key;
        }
        members[i]->used = 1;
    }
    r->keys = n;
    r->addresses = hllCount(r->ips);

    const double bad = r->acted + r->fail;
    const double eff = sugEffective(r->count, r->error, bad);
    const double share = eff > 0.0 ? bad / eff : 0.0;
    if (share >= 0.99 && r->addresses >= 4.0 * statd_cfg.suggestMinAddresses
        && r->hours >= 4 * statd_cfg.suggestMinHours) {
        r->confidence = 0;
    } else if (r->addresses >= 2.0 * statd_cfg.suggestMinAddresses && r->hours >= 2 * statd_cfg.suggestMinHours) {
        r->confidence = 1;
    } else {
        r->confidence = 2;
    }
    if (type == SUG_ASN && r->confidence == 0) {
        r->confidence = 1; // a whole network: never the highest weight
    }
    r->weight = statd_cfg.suggestWeights[r->confidence];
    r->covered = eff > 0.0 && r->acted >= SUG_COVERED_SHARE * eff;
    APR_ARRAY_PUSH(ctx->rules, sug_rule_t *) = r;
    return 1;
}

// s escaped for a regular expression (POSIX ERE and PCRE2); {id} segments of paths become [^/]+
static char *sugEscape(apr_pool_t *p, const char *s, const size_t len, const int path) {
    char *out = apr_palloc(p, len * 5 + 1);
    size_t o = 0;
    for (size_t i = 0; i < len; ++i) {
        if (path && s[i] == '{' && i + 4 <= len && strncmp(s + i, "{id}", 4) == 0) {
            memcpy(out + o, "[^/]+", 5);
            o += 5;
            i += 3;
            continue;
        }
        if (strchr("\\.^$|?*+()[]{}", s[i]) != NULL) {
            out[o++] = '\\';
        }
        out[o++] = s[i];
    }
    out[o] = '\0';
    return out;
}

// Was the key cut off at the size of the top lists? Then the pattern must not be anchored at the end.
static int sugTruncated(const char *key) {
    return strlen(key) >= TOPK_KEY_SIZE - 1;
}

static int sugNameChars(const char *s, const size_t len) {
    for (size_t i = 0; i < len; ++i) {
        const char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return 0;
        }
    }
    return len > 0;
}

// A group of keys under a lower-case name
typedef struct {
    const char *name;
    apr_array_header_t *members; // sug_key_t *
} sug_group_t;

static sug_group_t *sugGroup(apr_pool_t *p, apr_hash_t *groups, const char *name, const size_t len) {
    char *lower = apr_pstrmemdup(p, name, len);
    for (char *c = lower; *c != '\0'; ++c) {
        *c = (char) tolower((unsigned char) *c);
    }
    sug_group_t *g = apr_hash_get(groups, lower, APR_HASH_KEY_STRING);
    if (g == NULL) {
        g = apr_pcalloc(p, sizeof(*g));
        g->name = lower;
        g->members = apr_array_make(p, 4, sizeof(sug_key_t *));
        apr_hash_set(groups, lower, APR_HASH_KEY_STRING, g);
    }
    return g;
}

static int sugCompareGroupName(const void *a, const void *b) {
    return strcmp((*(sug_group_t *const *) a)->name, (*(sug_group_t *const *) b)->name);
}

// The groups sorted by name (stable output)
static apr_array_header_t *sugSortedGroups(apr_pool_t *p, apr_hash_t *groups) {
    apr_array_header_t *list = apr_array_make(p, (int) apr_hash_count(groups) + 1, sizeof(sug_group_t *));
    for (apr_hash_index_t *hi = apr_hash_first(p, groups); hi != NULL; hi = apr_hash_next(hi)) {
        APR_ARRAY_PUSH(list, sug_group_t *) = apr_hash_this_val(hi);
    }
    qsort(list->elts, (size_t) list->nelts, sizeof(sug_group_t *), sugCompareGroupName);
    return list;
}

// The members of a group that aren't part of a rule yet
static int sugFreeMembers(const sug_group_t *g, sug_key_t **out) {
    int n = 0;
    for (int i = 0; i < g->members->nelts; ++i) {
        sug_key_t *k = APR_ARRAY_IDX(g->members, i, sug_key_t *);
        if (!k->used) {
            out[n++] = k;
        }
    }
    return n;
}

// Paths with a hidden segment (/.env, /.git/config): one rule for all names that don't match successful requests
static void sugHiddenPaths(sug_ctx_t *ctx, sug_key_t **buf) {
    apr_hash_t *groups = apr_hash_make(ctx->pool);
    const apr_array_header_t *keys = ctx->keys[SUG_URI];
    for (int i = 0; i < keys->nelts; ++i) {
        sug_key_t *k = &APR_ARRAY_IDX(keys, i, sug_key_t);
        if (!k->candidate || k->used) {
            continue;
        }
        for (const char *seg = strstr(k->key, "/."); seg != NULL; seg = strstr(seg + 1, "/.")) {
            const char *name = seg + 2;
            const size_t len = strcspn(name, "/");
            if (sugNameChars(name, len)) {
                sug_group_t *g = sugGroup(ctx->pool, groups, name, len);
                APR_ARRAY_PUSH(g->members, sug_key_t *) = k;
                break;
            }
        }
    }
    const apr_array_header_t *list = sugSortedGroups(ctx->pool, groups);
    const char *alternatives = "";
    int names = 0;
    int n = 0;
    for (int i = 0; i < list->nelts; ++i) {
        const sug_group_t *g = APR_ARRAY_IDX(list, i, sug_group_t *);
        const char *single = apr_psprintf(ctx->pool, "/\\.%s(/|$|\\?)", g->name);
        if (sugMatchesGood(ctx, SUG_URI, single) != 0) {
            continue; // e.g. /.well-known/
        }
        alternatives = names++ == 0 ? g->name : apr_pstrcat(ctx->pool, alternatives, "|", g->name, NULL);
        for (int m = 0; m < g->members->nelts; ++m) {
            buf[n++] = APR_ARRAY_IDX(g->members, m, sug_key_t *);
        }
    }
    if (n < statd_cfg.suggestMinGroup) {
        return;
    }
    const char *pattern = names > 1
                              ? apr_psprintf(ctx->pool, "/\\.(%s)(/|$|\\?)", alternatives)
                              : apr_psprintf(ctx->pool, "/\\.%s(/|$|\\?)", alternatives);
    if (!sugAddRule(ctx, SUG_URI, pattern, "hidden", buf, n)) {
        ctx->dropped++;
    }
}

// The length of the common beginning of a and b (case-insensitive)
static size_t sugCommonPrefix(const char *a, const char *b) {
    size_t n = 0;
    while (a[n] != '\0' && tolower((unsigned char) a[n]) == tolower((unsigned char) b[n])) {
        ++n;
    }
    return n;
}

// Paths under a common first directory; directories with a common beginning are merged into one rule
static void sugDirectories(sug_ctx_t *ctx, sug_key_t **buf) {
    apr_hash_t *groups = apr_hash_make(ctx->pool);
    const apr_array_header_t *keys = ctx->keys[SUG_URI];
    for (int i = 0; i < keys->nelts; ++i) {
        sug_key_t *k = &APR_ARRAY_IDX(keys, i, sug_key_t);
        if (!k->candidate || k->used || k->key[0] != '/') {
            continue;
        }
        const char *dir = k->key + 1;
        const size_t len = strcspn(dir, "/");
        if (len == 0 || dir[len] != '/' || dir[0] == '.' || strncmp(dir, "{id}", len) == 0) {
            continue;
        }
        sug_group_t *g = sugGroup(ctx->pool, groups, dir, len);
        APR_ARRAY_PUSH(g->members, sug_key_t *) = k;
    }

    // Directories that may become a rule: enough members, no successful request below them
    apr_array_header_t *list = sugSortedGroups(ctx->pool, groups);
    apr_array_header_t *dirs = apr_array_make(ctx->pool, 4, sizeof(sug_group_t *));
    for (int i = 0; i < list->nelts; ++i) {
        sug_group_t *g = APR_ARRAY_IDX(list, i, sug_group_t *);
        if (g->members->nelts < statd_cfg.suggestMinGroup) {
            continue;
        }
        const char *pattern = apr_psprintf(ctx->pool, "^/%s/", sugEscape(ctx->pool, g->name, strlen(g->name), 0));
        if (sugMatchesGood(ctx, SUG_URI, pattern) == 0) {
            APR_ARRAY_PUSH(dirs, sug_group_t *) = g;
        }
    }

    // Runs of directories (sorted by name) with a common beginning of at least SUG_PREFIX_MIN characters
    for (int i = 0; i < dirs->nelts;) {
        const sug_group_t *first = APR_ARRAY_IDX(dirs, i, sug_group_t *);
        int j = i + 1;
        size_t prefix = strlen(first->name);
        while (j < dirs->nelts) {
            const size_t common = sugCommonPrefix(first->name, APR_ARRAY_IDX(dirs, j, sug_group_t *)->name);
            if (common < SUG_PREFIX_MIN) {
                break;
            }
            prefix = common < prefix ? common : prefix;
            ++j;
        }
        // A directory that is the common beginning itself (wp and wp-admin) would need an empty alternative
        int merge = j - i > 1;
        for (int m = i; m < j && merge; ++m) {
            merge = strlen(APR_ARRAY_IDX(dirs, m, sug_group_t *)->name) > prefix;
        }
        int added = 0;
        if (merge) {
            const char *alternatives = "";
            int n = 0;
            for (int m = i; m < j; ++m) {
                const sug_group_t *g = APR_ARRAY_IDX(dirs, m, sug_group_t *);
                const char *rest = sugEscape(ctx->pool, g->name + prefix, strlen(g->name + prefix), 0);
                alternatives = m == i ? rest : apr_pstrcat(ctx->pool, alternatives, "|", rest, NULL);
                n += sugFreeMembers(g, buf + n);
            }
            const char *pattern = apr_psprintf(ctx->pool, "^/%s(%s)/", sugEscape(ctx->pool, first->name, prefix, 0),
                                               alternatives);
            added = sugAddRule(ctx, SUG_URI, pattern, "directory", buf, n);
        }
        if (!added) {
            for (int m = i; m < j; ++m) {
                const sug_group_t *g = APR_ARRAY_IDX(dirs, m, sug_group_t *);
                const int n = sugFreeMembers(g, buf);
                const char *pattern = apr_psprintf(ctx->pool, "^/%s/",
                                                   sugEscape(ctx->pool, g->name, strlen(g->name), 0));
                if (!sugAddRule(ctx, SUG_URI, pattern, "directory", buf, n)) {
                    ctx->dropped++;
                }
            }
        }
        i = j;
    }
}

// Paths with a common extension (.php), if no request with it succeeded
static void sugExtensions(sug_ctx_t *ctx, sug_key_t **buf) {
    apr_hash_t *groups = apr_hash_make(ctx->pool);
    const apr_array_header_t *keys = ctx->keys[SUG_URI];
    for (int i = 0; i < keys->nelts; ++i) {
        sug_key_t *k = &APR_ARRAY_IDX(keys, i, sug_key_t);
        if (!k->candidate || k->used || sugTruncated(k->key)) {
            continue;
        }
        const char *last = strrchr(k->key, '/');
        last = last != NULL ? last + 1 : k->key;
        const char *dot = strrchr(last, '.');
        if (dot == NULL || dot == last || strlen(dot + 1) > 8 || !sugNameChars(dot + 1, strlen(dot + 1))) {
            continue;
        }
        sug_group_t *g = sugGroup(ctx->pool, groups, dot + 1, strlen(dot + 1));
        APR_ARRAY_PUSH(g->members, sug_key_t *) = k;
    }
    const apr_array_header_t *list = sugSortedGroups(ctx->pool, groups);
    for (int i = 0; i < list->nelts; ++i) {
        const sug_group_t *g = APR_ARRAY_IDX(list, i, sug_group_t *);
        if (g->members->nelts < statd_cfg.suggestMinGroup) {
            continue;
        }
        const int n = sugFreeMembers(g, buf);
        sugAddRule(ctx, SUG_URI, apr_psprintf(ctx->pool, "\\.%s($|\\?)", g->name), "extension", buf, n);
    }
}

// User-Agents of a common product (the beginning up to /, space, ; or (), at least two of them
static void sugProducts(sug_ctx_t *ctx, sug_key_t **buf) {
    apr_hash_t *groups = apr_hash_make(ctx->pool);
    const apr_array_header_t *keys = ctx->keys[SUG_UA];
    for (int i = 0; i < keys->nelts; ++i) {
        sug_key_t *k = &APR_ARRAY_IDX(keys, i, sug_key_t);
        if (!k->candidate || k->used) {
            continue;
        }
        const size_t len = strcspn(k->key, "/ ;(");
        if (len >= 3 && len < strlen(k->key)) {
            sug_group_t *g = sugGroup(ctx->pool, groups, k->key, len);
            APR_ARRAY_PUSH(g->members, sug_key_t *) = k;
        }
    }
    const apr_array_header_t *list = sugSortedGroups(ctx->pool, groups);
    for (int i = 0; i < list->nelts; ++i) {
        const sug_group_t *g = APR_ARRAY_IDX(list, i, sug_group_t *);
        if (g->members->nelts < 2) {
            continue;
        }
        const int n = sugFreeMembers(g, buf);
        const char *pattern = apr_psprintf(ctx->pool, "^%s([/ ;(]|$)",
                                           sugEscape(ctx->pool, g->name, strlen(g->name), 0));
        sugAddRule(ctx, SUG_UA, pattern, "product", buf, n);
    }
}

// The candidates that aren't part of a rule yet, each as a rule of its own
static void sugExact(sug_ctx_t *ctx, const int type, sug_key_t **buf) {
    const apr_array_header_t *keys = ctx->keys[type];
    for (int i = 0; i < keys->nelts; ++i) {
        sug_key_t *k = &APR_ARRAY_IDX(keys, i, sug_key_t);
        if (!k->candidate || k->used) {
            continue;
        }
        const char *pattern;
        const char *end = sugTruncated(k->key) ? "" : type == SUG_URI ? "($|\\?)" : "$";
        if (type == SUG_ASN) {
            pattern = k->key;
        } else {
            pattern = apr_pstrcat(ctx->pool, "^", sugEscape(ctx->pool, k->key, strlen(k->key), type == SUG_URI), end,
                                  NULL);
        }
        buf[0] = k;
        if (!sugAddRule(ctx, type, pattern, "exact", buf, 1)) {
            ctx->dropped++;
        }
    }
}

static int sugCompareRules(const void *a, const void *b) {
    const sug_rule_t *ra = *(sug_rule_t *const *) a;
    const sug_rule_t *rb = *(sug_rule_t *const *) b;
    if (ra->covered != rb->covered) {
        return ra->covered - rb->covered;
    }
    if (ra->type != rb->type) {
        return ra->type - rb->type;
    }
    if (ra->confidence != rb->confidence) {
        return ra->confidence - rb->confidence;
    }
    const double ba = ra->acted + ra->fail;
    const double bb = rb->acted + rb->fail;
    return ba < bb ? 1 : ba > bb ? -1 : strcmp(ra->pattern, rb->pattern);
}

// Computes the suggestions of the last days days. Returns 0, or -1 with ctx->error set.
static int suggestRun(sug_ctx_t *ctx, apr_pool_t *pool, sqlite3 *db, const int days, const apr_int64_t now) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->pool = pool;
    ctx->db = db;
    ctx->days = days;
    ctx->to = now + 60;
    ctx->from = now - now % 3600 - (apr_int64_t) days * 86400;
    for (int t = 0; t < SUG_TYPES; ++t) {
        ctx->keys[t] = apr_array_make(pool, 256, sizeof(sug_key_t));
    }
    ctx->good[SUG_URI] = apr_array_make(pool, 256, sizeof(sug_good_t));
    ctx->good[SUG_UA] = apr_array_make(pool, 256, sizeof(sug_good_t));
    ctx->rules = apr_array_make(pool, 16, sizeof(sug_rule_t *));
    if (sugLoadKeys(ctx, now) != 0 || sugLoadRaw(ctx) != 0) {
        return -1;
    }

    int most = 1;
    for (int t = 0; t < SUG_TYPES; ++t) {
        const apr_array_header_t *keys = ctx->keys[t];
        most = keys->nelts > most ? keys->nelts : most;
        for (int i = 0; i < keys->nelts; ++i) {
            sug_key_t *k = &APR_ARRAY_IDX(keys, i, sug_key_t);
            if (sugIgnored(t, k->key)) {
                ctx->ignored++;
                continue;
            }
            k->candidate = sugIsCandidate(t, k);
        }
    }
    sug_key_t **buf = apr_palloc(pool, sizeof(sug_key_t *) * (size_t) most);
    sugHiddenPaths(ctx, buf);
    sugDirectories(ctx, buf);
    sugExtensions(ctx, buf);
    sugExact(ctx, SUG_URI, buf);
    sugProducts(ctx, buf);
    sugExact(ctx, SUG_UA, buf);
    sugExact(ctx, SUG_ASN, buf);
    qsort(ctx->rules->elts, (size_t) ctx->rules->nelts, sizeof(sug_rule_t *), sugCompareRules);
    return 0;
}

// --------------------------------------------------------------------------------------------------------------------
// Output
// --------------------------------------------------------------------------------------------------------------------

// The configuration line of a rule: the pattern in double quotes, backslashes and quotes escaped for Apache
static char *sugDirective(apr_pool_t *p, const sug_rule_t *r) {
    if (r->type == SUG_ASN) {
        return apr_psprintf(p, "%s %s %.1f", sug_directives[r->type], r->pattern, r->weight);
    }
    const size_t len = strlen(r->pattern);
    char *quoted = apr_palloc(p, len * 2 + 1);
    size_t o = 0;
    for (size_t i = 0; i < len; ++i) {
        if (r->pattern[i] == '\\' || r->pattern[i] == '"') {
            quoted[o++] = '\\';
        }
        quoted[o++] = r->pattern[i];
    }
    quoted[o] = '\0';
    return apr_psprintf(p, "%s \"%s\" %.1f", sug_directives[r->type], quoted, r->weight);
}

static double sugShare(const sug_rule_t *r) {
    const double bad = r->acted + r->fail;
    const double eff = sugEffective(r->count, r->error, bad);
    return eff > 0.0 ? bad / eff : 0.0;
}

static void suggestJson(const sug_ctx_t *ctx, api_buf_t *b) {
    bufPrintf(b, "{\"from\": %lld, \"to\": %lld, \"days\": %d, \"thresholds\": {\"minCount\": %.15g,"
                 " \"minHours\": %d, \"minAddresses\": %d, \"minShare\": %.15g, \"minGroup\": %d,"
                 " \"weights\": [%.15g, %.15g, %.15g]}, \"checked\": {\"keys\": %ld, \"raw\": %ld},"
                 " \"dropped\": %d, \"ignored\": %d, \"suggestions\": [",
              (long long) ctx->from, (long long) ctx->to, ctx->days, statd_cfg.suggestMinCount,
              statd_cfg.suggestMinHours, statd_cfg.suggestMinAddresses, statd_cfg.suggestMinShare,
              statd_cfg.suggestMinGroup, statd_cfg.suggestWeights[0], statd_cfg.suggestWeights[1],
              statd_cfg.suggestWeights[2], ctx->goodKeys, ctx->goodRaw, ctx->dropped, ctx->ignored);
    apr_pool_t *p;
    apr_pool_create(&p, ctx->pool);
    for (int i = 0; i < ctx->rules->nelts; ++i) {
        const sug_rule_t *r = APR_ARRAY_IDX(ctx->rules, i, sug_rule_t *);
        bufStr(b, i > 0 ? ", {\"type\": " : "{\"type\": ");
        bufJsonString(b, sug_type_names[r->type]);
        bufStr(b, ", \"kind\": ");
        bufJsonString(b, r->kind);
        bufStr(b, ", \"pattern\": ");
        bufJsonString(b, r->pattern);
        bufStr(b, ", \"directive\": ");
        bufJsonString(b, sugDirective(p, r));
        bufStr(b, ", \"confidence\": ");
        bufJsonString(b, sug_confidence_names[r->confidence]);
        bufPrintf(b, ", \"weight\": %.15g, \"covered\": %s, \"count\": %.15g, \"acted\": %.15g, \"fail\": %.15g,"
                     " \"ok\": %.15g, \"share\": %.4f, \"addresses\": %.0f, \"hours\": %d, \"keys\": %d,"
                     " \"examples\": [",
                  r->weight, r->covered ? "true" : "false", r->count, r->acted, r->fail, r->ok, sugShare(r),
                  r->addresses, r->hours, r->keys);
        for (int e = 0; e < r->nexamples; ++e) {
            if (e > 0) {
                bufStr(b, ", ");
            }
            bufJsonString(b, r->examples[e]);
        }
        bufStr(b, "]}");
    }
    bufStr(b, "]}");
    apr_pool_destroy(p);
}

// "s" unless n is 1
static const char *sugPlural(const int n) {
    return n == 1 ? "" : "s";
}

// The text output; rules marked as covered are only counted unless showHandled
static void suggestText(const sug_ctx_t *ctx, FILE *out, const int showHandled) {
    char from[32];
    char to[32];
    const time_t f = (time_t) ctx->from;
    const time_t t = (time_t) (ctx->to - 60);
    strftime(from, sizeof(from), "%Y-%m-%d %H:%M", gmtime(&f));
    strftime(to, sizeof(to), "%Y-%m-%d %H:%M", gmtime(&t));
    fprintf(out, "# Rule suggestions of repudiator-statd, %s - %s UTC (%d day%s)\n", from, to, ctx->days,
            sugPlural(ctx->days));
    fprintf(out, "# Suggestions only: check every rule before adding it to the configuration of mod_repudiator.\n");
    fprintf(out, "# Checked against %ld keys of the top lists and %ld raw events answered with 2xx/304;"
                 " %d patterns dropped because they matched some.\n", ctx->goodKeys, ctx->goodRaw, ctx->dropped);
    if (ctx->ignored > 0) {
        fprintf(out, "# %d key%s ignored because of SuggestIgnore.\n", ctx->ignored, sugPlural(ctx->ignored));
    }
    int covered[SUG_TYPES] = {0, 0, 0};
    for (int i = 0; i < ctx->rules->nelts; ++i) {
        const sug_rule_t *r = APR_ARRAY_IDX(ctx->rules, i, sug_rule_t *);
        covered[r->type] += r->covered;
    }
    const int handled = covered[SUG_URI] + covered[SUG_UA] + covered[SUG_ASN];
    if (ctx->rules->nelts == 0 || (!showHandled && handled == ctx->rules->nelts)) {
        fprintf(out, "\n# No %ssuggestions.\n", ctx->rules->nelts > 0 ? "new " : "");
    }
    static const char *const titles[SUG_TYPES] = {"Paths", "User-Agents", "ASNs"};
    int lastType = -1;
    int lastCovered = 0;
    apr_pool_t *p;
    apr_pool_create(&p, ctx->pool);
    for (int i = 0; i < ctx->rules->nelts; ++i) {
        const sug_rule_t *r = APR_ARRAY_IDX(ctx->rules, i, sug_rule_t *);
        if (r->covered && !showHandled) {
            continue;
        }
        if (r->covered && !lastCovered) {
            fprintf(out, "\n# Already handled: the module acted on at least 90 %% of these requests\n");
            lastCovered = 1;
            lastType = -1;
        }
        if (r->type != lastType) {
            fprintf(out, "\n# %s\n", titles[r->type]);
            lastType = r->type;
        }
        fprintf(out, "%s%s\n", r->covered ? "# " : "", sugDirective(p, r));
        fprintf(out, "#   %s confidence: %.0f requests, %.1f %% failed or acted on, about %.0f addresses, %d hours",
                sug_confidence_names[r->confidence], r->count, sugShare(r) * 100.0, r->addresses, r->hours);
        if (r->keys > 1) {
            fprintf(out, ", %d %s", r->keys, r->type == SUG_UA ? "User-Agents" : "paths");
        }
        fprintf(out, "\n");
        if (r->type != SUG_ASN && (r->keys > 1 || strcmp(r->kind, "exact") != 0)) {
            for (int e = 0; e < r->nexamples; ++e) {
                fprintf(out, "#     %s\n", r->examples[e]);
            }
        }
    }
    apr_pool_destroy(p);
    if (!showHandled && handled > 0) {
        fprintf(out, "\n# Already handled, not listed (--show-handled lists them): %d path%s, %d User-Agent%s,"
                     " %d ASN%s; the module acted on at least 90 %% of their requests.\n",
                covered[SUG_URI], sugPlural(covered[SUG_URI]), covered[SUG_UA], sugPlural(covered[SUG_UA]),
                covered[SUG_ASN], sugPlural(covered[SUG_ASN]));
    }
}

// repudiator-statd --suggest: prints the suggestions of the last days days. Returns the exit code.
static int suggestCommand(const int days, const int showHandled) {
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(statd_cfg.database, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        logMsg(LOG_ERR, "can't open database %s: %s", statd_cfg.database, sqlite3_errmsg(db));
        sqlite3_close(db);
        return 1;
    }
    sqlite3_busy_timeout(db, 5000);
    sqlite3_exec(db, "PRAGMA temp_store = MEMORY", NULL, NULL, NULL);
    if (hllRegister(db) != 0) {
        logMsg(LOG_ERR, "database: can't register the functions: %s", sqlite3_errmsg(db));
        sqlite3_close(db);
        return 1;
    }
    apr_pool_t *pool;
    apr_pool_create(&pool, statd_pool);
    sug_ctx_t ctx;
    int rc = 0;
    if (suggestRun(&ctx, pool, db, days, apr_time_sec(apr_time_now())) != 0) {
        logMsg(LOG_ERR, "%s", ctx.error != NULL ? ctx.error : "suggestions failed");
        rc = 1;
    } else {
        suggestText(&ctx, stdout, showHandled);
    }
    apr_pool_destroy(pool);
    sqlite3_close(db);
    return rc;
}
