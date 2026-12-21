// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Configuration file of repudiator-statd: one directive per line, "#" starts a comment

#define STATD_DEFAULT_CONFIG        "/etc/repudiator-statd.conf"
#define STATD_DEFAULT_LISTEN        "0.0.0.0:9600"
#define STATD_DEFAULT_API_LISTEN    "127.0.0.1:9601"
#define STATD_DEFAULT_DATABASE      "/var/lib/repudiator-statd/stats.db"
#define STATD_MIN_SECRET            32

// A node that may send events, with the state of its stream
typedef struct {
    const char *name;
    const char *secret;
    // Last accepted batch: a batch is only accepted if (epoch, seq) is greater
    uint64_t epoch;
    uint64_t seq;
    apr_time_t lastSeen;
    char address[64];
    uint64_t batches;
    uint64_t events;
    uint64_t rejected;
    int dirty; // changed since the last commit
} statd_node_t;

// SuggestIgnore: keys that are never suggested
typedef struct {
    int type;            // index into the dimensions of suggest.c: 0 path, 1 ua, 2 asn
    const char *pattern;
    regex_t re;
} statd_ignore_t;

static const char *const statd_ignore_dims[3] = {"path", "ua", "asn"};
#define STATD_DEFAULT_IGNORE        "^/rep-pow-challenge($|\\?)" // the challenge URI of the module

typedef struct {
    const char *path;
    const char *listenName;
    apr_sockaddr_t *listen;
    const char *apiListenName;
    apr_sockaddr_t *apiListen;
    const char *database;
    int rawRetention;    // days
    int minuteRetention; // days
    int hourRetention;   // days
    double rawSample;    // share of the unremarkable events that are kept as raw events
    int maxConnections;
    apr_array_header_t *nodes; // statd_node_t
    // Rule suggestions (suggest.c)
    int suggestDays;          // default range
    double suggestMinCount;   // requests of a key in the range
    int suggestMinHours;      // hours with the key
    int suggestMinAddresses;  // distinct client addresses
    double suggestMinShare;   // share of the requests that failed (4xx) or that the module acted on
    int suggestMinGroup;      // keys that make a common pattern
    double suggestWeights[3]; // reputation for high, medium and low confidence
    apr_array_header_t *suggestIgnore; // statd_ignore_t *
} statd_config_t;

static statd_config_t statd_cfg;

static statd_node_t *findNode(const char *name, const size_t len) {
    for (int i = 0; i < statd_cfg.nodes->nelts; ++i) {
        statd_node_t *node = &APR_ARRAY_IDX(statd_cfg.nodes, i, statd_node_t);
        if (strlen(node->name) == len && memcmp(node->name, name, len) == 0) {
            return node;
        }
    }
    return NULL;
}

static const char *parseListen(apr_pool_t *p, const char *value, apr_sockaddr_t **addr, const char **name) {
    char *host = NULL;
    char *scope = NULL;
    apr_port_t port = 0;
    if (apr_parse_addr_port(&host, &scope, &port, value, p) != APR_SUCCESS || host == NULL || port == 0) {
        return "expected host:port";
    }
    if (apr_sockaddr_info_get(addr, host, APR_UNSPEC, port, 0, p) != APR_SUCCESS) {
        return "can't resolve the address";
    }
    *name = apr_pstrdup(p, value);
    return NULL;
}

static const char *parseInt(const char *value, const long min, const long max, int *out) {
    char *end;
    errno = 0;
    const long v = strtol(value, &end, 10);
    if (errno || *end != '\0' || v < min || v > max) {
        return "invalid number";
    }
    *out = (int) v;
    return NULL;
}

static const char *parseDouble(const char *value, const double min, const double max, double *out) {
    char *end;
    errno = 0;
    const double v = strtod(value, &end);
    if (errno || end == value || *end != '\0' || !(v >= min && v <= max)) {
        return "invalid number";
    }
    *out = v;
    return NULL;
}

static apr_status_t freeIgnore(void *data) {
    regfree(&((statd_ignore_t *) data)->re);
    return APR_SUCCESS;
}

// Adds a SuggestIgnore pattern. Returns NULL or an error message.
static const char *addIgnore(apr_pool_t *p, const char *dim, const char *pattern) {
    int type = -1;
    for (int t = 0; t < 3; ++t) {
        type = strcasecmp(dim, statd_ignore_dims[t]) == 0 ? t : type;
    }
    if (type < 0) {
        return "expected SuggestIgnore path|ua|asn regex";
    }
    statd_ignore_t *ig = apr_pcalloc(p, sizeof(*ig));
    if (regcomp(&ig->re, pattern, REG_EXTENDED | REG_ICASE | REG_NOSUB) != 0) {
        return "invalid regular expression";
    }
    apr_pool_cleanup_register(p, ig, freeIgnore, apr_pool_cleanup_null);
    ig->type = type;
    ig->pattern = apr_pstrdup(p, pattern);
    APR_ARRAY_PUSH(statd_cfg.suggestIgnore, statd_ignore_t *) = ig;
    return NULL;
}

static const char *parseDirective(apr_pool_t *p, char **args, const int argc) {
    const char *key = args[0];
    if (strcasecmp(key, "SuggestIgnore") == 0) {
        if (argc != 3) {
            return "expected SuggestIgnore path|ua|asn regex";
        }
        return addIgnore(p, args[1], args[2]);
    }
    if (strcasecmp(key, "SuggestWeights") == 0) {
        if (argc != 4) {
            return "expected SuggestWeights high medium low";
        }
        for (int i = 0; i < 3; ++i) {
            if (parseDouble(args[i + 1], -1e6, 0.0, &statd_cfg.suggestWeights[i]) != NULL) {
                return "expected three reputation values from -1000000 to 0";
            }
        }
        return NULL;
    }
    if (strcasecmp(key, "Node") == 0) {
        if (argc != 3) {
            return "expected Node name secret";
        }
        if (strlen(args[1]) > STATS_BATCH_MAX_NODE) {
            return "node name too long";
        }
        if (strlen(args[2]) < STATD_MIN_SECRET) {
            return apr_psprintf(p, "secret needs at least %d characters", STATD_MIN_SECRET);
        }
        if (findNode(args[1], strlen(args[1])) != NULL) {
            return "node configured twice";
        }
        statd_node_t *node = apr_array_push(statd_cfg.nodes);
        memset(node, 0, sizeof(*node));
        node->name = apr_pstrdup(p, args[1]);
        node->secret = apr_pstrdup(p, args[2]);
        return NULL;
    }

    if (argc != 2) {
        return "expected one value";
    }
    const char *value = args[1];
    if (strcasecmp(key, "Listen") == 0) {
        return parseListen(p, value, &statd_cfg.listen, &statd_cfg.listenName);
    }
    if (strcasecmp(key, "ApiListen") == 0) {
        return parseListen(p, value, &statd_cfg.apiListen, &statd_cfg.apiListenName);
    }
    if (strcasecmp(key, "Database") == 0) {
        statd_cfg.database = apr_pstrdup(p, value);
        return NULL;
    }
    if (strcasecmp(key, "RawRetention") == 0) {
        return parseInt(value, 1, 3650, &statd_cfg.rawRetention);
    }
    if (strcasecmp(key, "MinuteRetention") == 0) {
        return parseInt(value, 1, 365, &statd_cfg.minuteRetention);
    }
    if (strcasecmp(key, "HourRetention") == 0) {
        return parseInt(value, 1, 3650, &statd_cfg.hourRetention);
    }
    if (strcasecmp(key, "MaxConnections") == 0) {
        return parseInt(value, 1, 4096, &statd_cfg.maxConnections);
    }
    if (strcasecmp(key, "SuggestDays") == 0) {
        return parseInt(value, 1, 3650, &statd_cfg.suggestDays);
    }
    if (strcasecmp(key, "SuggestMinCount") == 0) {
        return parseDouble(value, 1.0, 1e12, &statd_cfg.suggestMinCount);
    }
    if (strcasecmp(key, "SuggestMinHours") == 0) {
        return parseInt(value, 1, 87600, &statd_cfg.suggestMinHours);
    }
    if (strcasecmp(key, "SuggestMinAddresses") == 0) {
        return parseInt(value, 1, 1000000, &statd_cfg.suggestMinAddresses);
    }
    if (strcasecmp(key, "SuggestMinShare") == 0) {
        return parseDouble(value, 0.5, 1.0, &statd_cfg.suggestMinShare);
    }
    if (strcasecmp(key, "SuggestMinGroup") == 0) {
        return parseInt(value, 2, 1000, &statd_cfg.suggestMinGroup);
    }
    if (strcasecmp(key, "RawSample") == 0) {
        char *end;
        errno = 0;
        const double v = strtod(value, &end);
        if (errno || *end != '\0' || !(v >= 0.0 && v <= 1.0)) {
            return "expected 0 to 1";
        }
        statd_cfg.rawSample = v;
        return NULL;
    }
    return "unknown directive";
}

// Reads the configuration. Returns NULL or an error message.
static const char *loadConfig(apr_pool_t *p, const char *path) {
    memset(&statd_cfg, 0, sizeof(statd_cfg));
    statd_cfg.path = path;
    statd_cfg.database = STATD_DEFAULT_DATABASE;
    statd_cfg.rawRetention = 7;
    statd_cfg.minuteRetention = 7;
    statd_cfg.hourRetention = 90;
    statd_cfg.rawSample = 0.01;
    statd_cfg.maxConnections = 64;
    statd_cfg.suggestDays = 7;
    statd_cfg.suggestMinCount = 50;
    statd_cfg.suggestMinHours = 3;
    statd_cfg.suggestMinAddresses = 5;
    statd_cfg.suggestMinShare = 0.95;
    statd_cfg.suggestMinGroup = 3;
    statd_cfg.suggestWeights[0] = -1000.0;
    statd_cfg.suggestWeights[1] = -400.0;
    statd_cfg.suggestWeights[2] = -150.0;
    statd_cfg.nodes = apr_array_make(p, 8, sizeof(statd_node_t));
    statd_cfg.suggestIgnore = apr_array_make(p, 4, sizeof(statd_ignore_t *));
    addIgnore(p, "path", STATD_DEFAULT_IGNORE);

    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return apr_psprintf(p, "%s: %s", path, strerror(errno));
    }

    char line[4096];
    int lineNo = 0;
    const char *err = NULL;
    while (err == NULL && fgets(line, sizeof(line), f) != NULL) {
        ++lineNo;
        char *hash = strchr(line, '#');
        if (hash != NULL) {
            *hash = '\0';
        }
        char *args[4];
        int argc = 0;
        char *save = NULL;
        for (char *tok = strtok_r(line, " \t\r\n", &save); tok != NULL; tok = strtok_r(NULL, " \t\r\n", &save)) {
            if (argc == 4) {
                argc = 5;
                break;
            }
            args[argc++] = tok;
        }
        if (argc == 0) {
            continue;
        }
        const char *msg = argc > 4 ? "too many values" : parseDirective(p, args, argc);
        if (msg != NULL) {
            err = apr_psprintf(p, "%s:%d: %s: %s", path, lineNo, args[0], msg);
        }
    }
    fclose(f);

    if (err == NULL && statd_cfg.listen == NULL) {
        err = parseListen(p, STATD_DEFAULT_LISTEN, &statd_cfg.listen, &statd_cfg.listenName);
    }
    if (err == NULL && statd_cfg.apiListen == NULL) {
        err = parseListen(p, STATD_DEFAULT_API_LISTEN, &statd_cfg.apiListen, &statd_cfg.apiListenName);
    }
    if (err == NULL && statd_cfg.suggestDays > statd_cfg.hourRetention) {
        err = apr_psprintf(p, "%s: SuggestDays (%d) is longer than HourRetention (%d)", path, statd_cfg.suggestDays,
                           statd_cfg.hourRetention);
    }
    if (err == NULL && statd_cfg.nodes->nelts == 0) {
        err = apr_psprintf(p, "%s: no Node configured", path);
    }
    return err;
}
