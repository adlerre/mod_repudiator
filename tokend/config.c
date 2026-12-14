// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Configuration file of repudiator-tokend: one directive per line, "#" starts a comment

#define TOKEND_DEFAULT_CONFIG       "/etc/repudiator-tokend.conf"
#define TOKEND_DEFAULT_API_LISTEN   "127.0.0.1:9610"
#define TOKEND_DEFAULT_DATABASE     "/var/lib/repudiator-tokend/tokend.db"
#define TOKEND_MIN_SECRET           32
#define TOKEND_MAX_KID              32

// A key of the tokens: the same kid and secret as RepudiatorTokenSecret on the proxies
typedef struct {
    const char *kid;
    const char *secret;
} tokend_key_t;

typedef struct {
    const char *path;
    const char *apiListenName;
    apr_sockaddr_t *apiListen;
    const char *database;
    apr_array_header_t *keys; // tokend_key_t
    const tokend_key_t *signKey; // signs new tokens: SignKey, or the first TokenSecret
} tokend_config_t;

static tokend_config_t tokend_cfg;

static const tokend_key_t *findKey(const char *kid) {
    for (int i = 0; i < tokend_cfg.keys->nelts; ++i) {
        const tokend_key_t *key = &APR_ARRAY_IDX(tokend_cfg.keys, i, tokend_key_t);
        if (strcmp(key->kid, kid) == 0) {
            return key;
        }
    }
    return NULL;
}

// Letters, digits, '_' and '-', 1 to max characters (and '.' if dot): the characters of key and token ids
static int validName(const char *s, const size_t max, const int dot) {
    const size_t len = strlen(s);
    if (len == 0 || len > max) {
        return 0;
    }
    for (const char *p = s; *p != '\0'; ++p) {
        if (!apr_isalnum(*p) && *p != '_' && *p != '-' && !(dot && *p == '.')) {
            return 0;
        }
    }
    return 1;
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

static const char *parseDirective(apr_pool_t *p, char **args, const int argc, const char **signKid) {
    const char *key = args[0];
    if (strcasecmp(key, "TokenSecret") == 0) {
        if (argc != 3) {
            return "expected TokenSecret kid secret";
        }
        if (!validName(args[1], TOKEND_MAX_KID, 0)) {
            return "invalid key id (letters, digits, '_' and '-', at most 32)";
        }
        if (strlen(args[2]) < TOKEND_MIN_SECRET) {
            return apr_psprintf(p, "secret needs at least %d characters", TOKEND_MIN_SECRET);
        }
        if (findKey(args[1]) != NULL) {
            return "key id configured twice";
        }
        tokend_key_t *k = apr_array_push(tokend_cfg.keys);
        k->kid = apr_pstrdup(p, args[1]);
        k->secret = apr_pstrdup(p, args[2]);
        return NULL;
    }

    if (argc != 2) {
        return "expected one value";
    }
    const char *value = args[1];
    if (strcasecmp(key, "ApiListen") == 0) {
        return parseListen(p, value, &tokend_cfg.apiListen, &tokend_cfg.apiListenName);
    }
    if (strcasecmp(key, "Database") == 0) {
        tokend_cfg.database = apr_pstrdup(p, value);
        return NULL;
    }
    if (strcasecmp(key, "SignKey") == 0) {
        *signKid = apr_pstrdup(p, value);
        return NULL;
    }
    return "unknown directive";
}

// Reads the configuration. Returns NULL or an error message.
static const char *loadConfig(apr_pool_t *p, const char *path) {
    memset(&tokend_cfg, 0, sizeof(tokend_cfg));
    tokend_cfg.path = path;
    tokend_cfg.database = TOKEND_DEFAULT_DATABASE;
    tokend_cfg.keys = apr_array_make(p, 4, sizeof(tokend_key_t));

    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return apr_psprintf(p, "%s: %s", path, strerror(errno));
    }

    const char *signKid = NULL;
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
        const char *msg = argc > 4 ? "too many values" : parseDirective(p, args, argc, &signKid);
        if (msg != NULL) {
            err = apr_psprintf(p, "%s:%d: %s: %s", path, lineNo, args[0], msg);
        }
    }
    fclose(f);

    if (err == NULL && tokend_cfg.apiListen == NULL) {
        err = parseListen(p, TOKEND_DEFAULT_API_LISTEN, &tokend_cfg.apiListen, &tokend_cfg.apiListenName);
    }
    if (err == NULL && tokend_cfg.keys->nelts == 0) {
        err = apr_psprintf(p, "%s: no TokenSecret configured", path);
    }
    if (err == NULL) {
        tokend_cfg.signKey = signKid != NULL ? findKey(signKid) : &APR_ARRAY_IDX(tokend_cfg.keys, 0, tokend_key_t);
        if (tokend_cfg.signKey == NULL) {
            err = apr_psprintf(p, "%s: SignKey %s is no TokenSecret", path, signKid);
        }
    }
    return err;
}
