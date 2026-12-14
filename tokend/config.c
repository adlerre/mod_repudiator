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
#define TOKEND_DEFAULT_SENDMAIL     "/usr/sbin/sendmail"
#define TOKEND_DEFAULT_TEMPLATES    "/etc/repudiator-tokend/mail"
#define TOKEND_MIN_SECRET           32
#define TOKEND_MAX_KID              32
#define TOKEND_MAX_PROXIES          8
#define TOKEND_DEFAULT_TOKEN_HEADER "X-Repudiator-Token"
#define TOKEND_DEFAULT_ADMIN_HEADER "X-Remote-User"

// A key of the tokens: the same kid and secret as RepudiatorTokenSecret on the proxies
typedef struct {
    const char *kid;
    const char *secret;
} tokend_key_t;

typedef struct {
    const char *path;
    const char *apiListenName;
    apr_sockaddr_t *apiListen;
    const char *revokeListenName; // RevokeListen: the revocation list for the proxies, NULL = off
    apr_sockaddr_t *revokeListen;
    const char *database;
    apr_array_header_t *keys; // tokend_key_t
    const tokend_key_t *signKey; // signs new tokens: SignKey, or the first TokenSecret
    const char *publicUrl;       // base of the links in the mails, ends with '/'
    const char *mailFrom;
    const char *adminMail;       // notified of confirmed requests; NULL: no notification
    const char *sendmail;
    const char *templates;       // directory of the mail templates
    apr_ipsubnet_t *proxies[TOKEND_MAX_PROXIES]; // X-Forwarded-For is only taken from these addresses
    int numProxies;
    int maxOpenPerEmail;         // unconfirmed and pending requests of one e-mail address
    int maxOpenPerIp;            // ... of one client address
    int confirmHours;            // validity of the confirmation link
    int retrieveDays;            // validity of the retrieval link
    int tokenDays;               // validity of a new token proposed in the admin view
    const char *tokenHeader;     // RepudiatorTokenHeader of the proxies, shown on the retrieval page
    const char *adminHeader;     // header with the login of the admin, set by the web server in front
    const char *statsApi;        // StatsApi http://host:port of repudiator-statd (quotas), NULL = no quotas
    const char *statsHost;       // its host (without brackets), port and Host header
    apr_port_t statsPort;
    const char *statsHostHeader;
    int reminderDays;            // reminder mail this many days before the expiry, 0 = off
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

// An e-mail address as the form and the mails accept it: local@domain with a dot in the domain, printable ASCII
// without spaces, quotes, angle brackets, commas or semicolons (no header injection, no lists of addresses)
static int validEmail(const char *s) {
    const size_t len = strlen(s);
    const char *at = strchr(s, '@');
    if (len < 6 || len > 254 || at == NULL || at == s || strchr(at + 1, '@') != NULL || strchr(at + 1, '.') == NULL
        || at[1] == '.' || s[len - 1] == '.') {
        return 0;
    }
    for (const char *p = s; *p != '\0'; ++p) {
        if (*p <= ' ' || *p >= 0x7f || strchr("\"<>(),;:[]\\", *p) != NULL) {
            return 0;
        }
    }
    return 1;
}

static const char *parseDirective(apr_pool_t *p, char **args, const int argc, const char **signKid) {
    const char *key = args[0];
    if (strcasecmp(key, "TrustedProxy") == 0) {
        for (int i = 1; i < argc; ++i) {
            if (tokend_cfg.numProxies == TOKEND_MAX_PROXIES) {
                return apr_psprintf(p, "at most %d addresses", TOKEND_MAX_PROXIES);
            }
            if (apr_ipsubnet_create(&tokend_cfg.proxies[tokend_cfg.numProxies++], args[i], NULL, p) != APR_SUCCESS) {
                return apr_psprintf(p, "invalid address %s", args[i]);
            }
        }
        return argc > 1 ? NULL : "expected one or more addresses";
    }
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
    if (strcasecmp(key, "RevokeListen") == 0) {
        return parseListen(p, value, &tokend_cfg.revokeListen, &tokend_cfg.revokeListenName);
    }
    if (strcasecmp(key, "Database") == 0) {
        tokend_cfg.database = apr_pstrdup(p, value);
        return NULL;
    }
    if (strcasecmp(key, "SignKey") == 0) {
        *signKid = apr_pstrdup(p, value);
        return NULL;
    }
    if (strcasecmp(key, "PublicUrl") == 0) {
        if (strncmp(value, "https://", 8) != 0 && strncmp(value, "http://", 7) != 0) {
            return "expected an http(s) URL";
        }
        const size_t len = strlen(value);
        tokend_cfg.publicUrl = value[len - 1] == '/' ? apr_pstrdup(p, value) : apr_pstrcat(p, value, "/", NULL);
        return NULL;
    }
    if (strcasecmp(key, "MailFrom") == 0 || strcasecmp(key, "AdminMail") == 0) {
        if (!validEmail(value)) {
            return "invalid e-mail address";
        }
        *(strcasecmp(key, "MailFrom") == 0 ? &tokend_cfg.mailFrom : &tokend_cfg.adminMail) = apr_pstrdup(p, value);
        return NULL;
    }
    if (strcasecmp(key, "Sendmail") == 0) {
        tokend_cfg.sendmail = apr_pstrdup(p, value);
        return NULL;
    }
    if (strcasecmp(key, "MailTemplates") == 0) {
        tokend_cfg.templates = apr_pstrdup(p, value);
        return NULL;
    }
    if (strcasecmp(key, "MaxOpenPerEmail") == 0) {
        return parseInt(value, 1, 1000, &tokend_cfg.maxOpenPerEmail);
    }
    if (strcasecmp(key, "MaxOpenPerIp") == 0) {
        return parseInt(value, 1, 100000, &tokend_cfg.maxOpenPerIp);
    }
    if (strcasecmp(key, "ConfirmHours") == 0) {
        return parseInt(value, 1, 720, &tokend_cfg.confirmHours);
    }
    if (strcasecmp(key, "StatsApi") == 0) {
        if (strncasecmp(value, "http://", 7) != 0) {
            return "expected http://host:port";
        }
        const char *hostport = apr_pstrdup(p, value + 7);
        char *slash = strchr(hostport, '/');
        if (slash != NULL) {
            if (slash[1] != '\0') {
                return "expected http://host:port (without a path)";
            }
            *slash = '\0';
        }
        char *host = NULL;
        char *scope = NULL;
        apr_port_t port = 0;
        if (apr_parse_addr_port(&host, &scope, &port, hostport, p) != APR_SUCCESS || host == NULL || scope != NULL) {
            return "expected http://host:port";
        }
        tokend_cfg.statsApi = apr_pstrdup(p, value);
        tokend_cfg.statsHost = host;
        tokend_cfg.statsPort = port != 0 ? port : 80;
        tokend_cfg.statsHostHeader = hostport;
        return NULL;
    }
    if (strcasecmp(key, "ReminderDays") == 0) {
        return parseInt(value, 0, 365, &tokend_cfg.reminderDays);
    }
    if (strcasecmp(key, "RetrieveDays") == 0) {
        return parseInt(value, 1, 90, &tokend_cfg.retrieveDays);
    }
    if (strcasecmp(key, "TokenDays") == 0) {
        return parseInt(value, 1, 3650, &tokend_cfg.tokenDays);
    }
    if (strcasecmp(key, "TokenHeader") == 0 || strcasecmp(key, "AdminUserHeader") == 0) {
        for (const char *c = value; *c != '\0'; ++c) {
            if (!apr_isalnum(*c) && *c != '-' && *c != '_') {
                return "invalid header name";
            }
        }
        *(strcasecmp(key, "TokenHeader") == 0 ? &tokend_cfg.tokenHeader : &tokend_cfg.adminHeader) =
            apr_pstrdup(p, value);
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
    tokend_cfg.sendmail = TOKEND_DEFAULT_SENDMAIL;
    tokend_cfg.templates = TOKEND_DEFAULT_TEMPLATES;
    tokend_cfg.maxOpenPerEmail = 3;
    tokend_cfg.maxOpenPerIp = 10;
    tokend_cfg.confirmHours = 24;
    tokend_cfg.retrieveDays = 7;
    tokend_cfg.reminderDays = 14;
    tokend_cfg.tokenDays = 365;
    tokend_cfg.tokenHeader = TOKEND_DEFAULT_TOKEN_HEADER;
    tokend_cfg.adminHeader = TOKEND_DEFAULT_ADMIN_HEADER;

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
        char *args[TOKEND_MAX_PROXIES + 2];
        int argc = 0;
        char *save = NULL;
        for (char *tok = strtok_r(line, " \t\r\n", &save); tok != NULL; tok = strtok_r(NULL, " \t\r\n", &save)) {
            if (argc == TOKEND_MAX_PROXIES + 1) {
                argc = TOKEND_MAX_PROXIES + 2;
                break;
            }
            args[argc++] = tok;
        }
        if (argc == 0) {
            continue;
        }
        const char *msg = argc > TOKEND_MAX_PROXIES + 1 ? "too many values" : parseDirective(p, args, argc, &signKid);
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
    if (err == NULL && (tokend_cfg.publicUrl == NULL || tokend_cfg.mailFrom == NULL)) {
        err = apr_psprintf(p, "%s: PublicUrl and MailFrom are needed for the links and mails", path);
    }
    if (err == NULL && tokend_cfg.numProxies == 0) {
        // Default: the web server in front on the same host
        apr_ipsubnet_create(&tokend_cfg.proxies[tokend_cfg.numProxies++], "127.0.0.1", NULL, p);
        apr_ipsubnet_create(&tokend_cfg.proxies[tokend_cfg.numProxies++], "::1", NULL, p);
    }
    if (err == NULL) {
        tokend_cfg.signKey = signKid != NULL ? findKey(signKid) : &APR_ARRAY_IDX(tokend_cfg.keys, 0, tokend_key_t);
        if (tokend_cfg.signKey == NULL) {
            err = apr_psprintf(p, "%s: SignKey %s is no TokenSecret", path, signKid);
        }
    }
    return err;
}
