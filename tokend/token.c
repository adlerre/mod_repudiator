// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Creates tokens in the format of the module (src/token.c) and of tools/repudiator-token:
//
//   v1.<kid>.<base64url(json)>.<hex HMAC-SHA256(secret of kid, "token|v1.<kid>.<base64url(json)>")>
//
// The fields of the payload are written in the order of tools/repudiator-token (id, exp, nets, damp, rate, burst,
// conc), so both create the same token for the same values.

#define TOKEN_MAX_ID    64
#define TOKEN_MAX_NETS  32
#define TOKEN_MAX_LIMIT 1000000

// The values of a token; a negative damp, rate, burst or conc is left out of the payload
typedef struct {
    const char *id;
    apr_int64_t exp;
    apr_array_header_t *nets; // const char *, CIDR
    double damp;
    double rate;
    double burst;
    double conc;
} token_spec_t;

static void tokenSpecInit(apr_pool_t *p, token_spec_t *spec) {
    memset(spec, 0, sizeof(*spec));
    spec->nets = apr_array_make(p, 4, sizeof(const char *));
    spec->damp = spec->rate = spec->burst = spec->conc = -1.0;
}

// Is net an address with an optional prefix length ("203.0.113.0/24", "2001:db8::/32", "198.51.100.7")?
static int tokenValidNet(apr_pool_t *p, const char *net) {
    if (strlen(net) > 64) {
        return 0;
    }
    char *ip = apr_pstrdup(p, net);
    char *bits = strchr(ip, '/');
    if (bits != NULL) {
        *bits++ = '\0';
    }
    apr_ipsubnet_t *sub;
    return apr_ipsubnet_create(&sub, ip, bits, p) == APR_SUCCESS;
}

// Checks the values. Returns NULL or an error message.
static const char *tokenSpecCheck(apr_pool_t *p, const token_spec_t *spec) {
    if (spec->id == NULL || !validName(spec->id, TOKEN_MAX_ID, 1)) {
        return "invalid id (letters, digits, '.', '_' and '-', at most 64)";
    }
    if (spec->exp <= 0) {
        return "invalid expiry";
    }
    if (spec->nets->nelts > TOKEN_MAX_NETS) {
        return apr_psprintf(p, "at most %d networks", TOKEN_MAX_NETS);
    }
    for (int i = 0; i < spec->nets->nelts; ++i) {
        const char *net = APR_ARRAY_IDX(spec->nets, i, const char *);
        if (!tokenValidNet(p, net)) {
            return apr_psprintf(p, "invalid network %s", net);
        }
    }
    if (spec->damp > 1.0) {
        return "damp must be 0 to 1";
    }
    if (spec->rate > TOKEN_MAX_LIMIT || spec->burst > TOKEN_MAX_LIMIT || spec->conc > TOKEN_MAX_LIMIT) {
        return apr_psprintf(p, "rate, burst and conc must be 0 to %d", TOKEN_MAX_LIMIT);
    }
    return NULL;
}

// A number of the payload: integers without a decimal point, others with up to 15 significant digits. snprintf, not
// apr_psprintf: the APR formatter writes 0.1 as ".1".
static const char *tokenNumber(apr_pool_t *p, const double v) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%.15g", v);
    return apr_pstrdup(p, buf);
}

// The JSON payload of the token
static const char *tokenPayload(apr_pool_t *p, const token_spec_t *spec) {
    // The id has no characters that need escaping (validName), the networks were checked
    char *json = apr_psprintf(p, "{\"id\":\"%s\",\"exp\":%" APR_INT64_T_FMT, spec->id, spec->exp);
    if (spec->nets->nelts > 0) {
        json = apr_pstrcat(p, json, ",\"nets\":[", NULL);
        for (int i = 0; i < spec->nets->nelts; ++i) {
            json = apr_pstrcat(p, json, i > 0 ? ",\"" : "\"", APR_ARRAY_IDX(spec->nets, i, const char *), "\"", NULL);
        }
        json = apr_pstrcat(p, json, "]", NULL);
    }
    static const char *const names[] = {"damp", "rate", "burst", "conc"};
    const double values[] = {spec->damp, spec->rate, spec->burst, spec->conc};
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        if (values[i] >= 0.0) {
            json = apr_pstrcat(p, json, ",\"", names[i], "\":", tokenNumber(p, values[i]), NULL);
        }
    }
    return apr_pstrcat(p, json, "}", NULL);
}

// base64url without padding (RFC 4648 section 5)
static char *base64url(apr_pool_t *p, const unsigned char *in, const size_t len) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    char *out = apr_palloc(p, (len + 2) / 3 * 4 + 1);
    char *o = out;
    size_t i = 0;
    for (; i + 2 < len; i += 3) {
        *o++ = alphabet[in[i] >> 2];
        *o++ = alphabet[((in[i] & 0x03) << 4) | (in[i + 1] >> 4)];
        *o++ = alphabet[((in[i + 1] & 0x0f) << 2) | (in[i + 2] >> 6)];
        *o++ = alphabet[in[i + 2] & 0x3f];
    }
    if (i + 1 == len) {
        *o++ = alphabet[in[i] >> 2];
        *o++ = alphabet[(in[i] & 0x03) << 4];
    } else if (i + 2 == len) {
        *o++ = alphabet[in[i] >> 2];
        *o++ = alphabet[((in[i] & 0x03) << 4) | (in[i + 1] >> 4)];
        *o++ = alphabet[(in[i + 1] & 0x0f) << 2];
    }
    *o = '\0';
    return out;
}

static void hexEncode(const unsigned char *in, const size_t len, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = digits[in[i] >> 4];
        out[i * 2 + 1] = digits[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

// The token of a payload (JSON), signed with key: also recreates the token of a stored payload
static const char *tokenFromPayload(apr_pool_t *p, const tokend_key_t *key, const char *json) {
    const char *head = apr_pstrcat(p, "v1.", key->kid, ".",
                                   base64url(p, (const unsigned char *) json, strlen(json)), NULL);
    const char *msg = apr_pstrcat(p, "token|", head, NULL);
    uint8_t mac[SHA256_BYTES_SIZE];
    hmacSha256((const unsigned char *) key->secret, strlen(key->secret), (const unsigned char *) msg, strlen(msg),
               mac);
    char hex[SHA256_BYTES_SIZE * 2 + 1];
    hexEncode(mac, sizeof(mac), hex);
    return apr_pstrcat(p, head, ".", hex, NULL);
}

// Creates the token of spec, signed with key. Returns NULL and sets *err if a value is invalid.
static const char *tokenCreate(apr_pool_t *p, const tokend_key_t *key, const token_spec_t *spec, const char **err) {
    *err = tokenSpecCheck(p, spec);
    if (*err != NULL) {
        return NULL;
    }
    return tokenFromPayload(p, key, tokenPayload(p, spec));
}

// SHA-256 of a token or a link value as hex: stored instead of the value itself
static const char *tokenHash(apr_pool_t *p, const char *value) {
    char *hex = apr_palloc(p, 65);
    sha256_hex(value, strlen(value), hex);
    return hex;
}

// Parses "key=value" arguments (repudiator-tokend -g) into spec: id, exp or days, nets (comma separated), damp, rate,
// burst, conc, kid. Returns NULL or an error message; *kid is set if a kid was given.
static const char *tokenSpecParse(apr_pool_t *p, token_spec_t *spec, const char *const *args, const int argc,
                                  const char **kid) {
    *kid = NULL;
    for (int i = 0; i < argc; ++i) {
        const char *eq = strchr(args[i], '=');
        if (eq == NULL || eq == args[i]) {
            return apr_psprintf(p, "expected key=value: %s", args[i]);
        }
        const char *name = apr_pstrmemdup(p, args[i], (apr_size_t) (eq - args[i]));
        const char *value = eq + 1;
        char *end;
        errno = 0;
        if (strcmp(name, "id") == 0) {
            spec->id = value;
        } else if (strcmp(name, "kid") == 0) {
            *kid = value;
        } else if (strcmp(name, "nets") == 0) {
            char *save = NULL;
            for (char *net = apr_strtok(apr_pstrdup(p, value), ",", &save); net != NULL;
                 net = apr_strtok(NULL, ",", &save)) {
                APR_ARRAY_PUSH(spec->nets, const char *) = net;
            }
        } else if (strcmp(name, "exp") == 0 || strcmp(name, "days") == 0) {
            const long long v = strtoll(value, &end, 10);
            if (errno || *end != '\0' || v <= 0) {
                return apr_psprintf(p, "invalid %s", name);
            }
            spec->exp = strcmp(name, "exp") == 0 ? (apr_int64_t) v : apr_time_sec(apr_time_now()) + v * 86400;
        } else if (strcmp(name, "damp") == 0 || strcmp(name, "rate") == 0 || strcmp(name, "burst") == 0
                   || strcmp(name, "conc") == 0) {
            const double v = strtod(value, &end);
            if (errno || *end != '\0' || !(v >= 0.0)) {
                return apr_psprintf(p, "invalid %s", name);
            }
            double *field = strcmp(name, "damp") == 0 ? &spec->damp : strcmp(name, "rate") == 0 ? &spec->rate
                            : strcmp(name, "burst") == 0 ? &spec->burst : &spec->conc;
            *field = v;
        } else {
            return apr_psprintf(p, "unknown value %s", name);
        }
    }
    return NULL;
}
