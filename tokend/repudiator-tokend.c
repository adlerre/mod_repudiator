// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// repudiator-tokend: self-service for the tokens of mod_repudiator. Users apply for a token through a form, the admin
// approves it, the user retrieves it once; the proxies fetch the list of revoked tokens. Built as one translation
// unit from the files below.

#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>

#include <microhttpd.h>
#include <sqlite3.h>

#include "apr.h"
#include "apr_general.h"
#include "apr_getopt.h"
#include "apr_hash.h"
#include "apr_lib.h"
#include "apr_network_io.h"
#include "apr_pools.h"
#include "apr_signal.h"
#include "apr_strings.h"
#include "apr_tables.h"
#include "apr_time.h"

#include "../src/sha256.c"
#include "../src/hmac.c"
#include "../src/json.c"
#include "../src/api_buf.c"

#ifndef TOKEND_VERSION
#define TOKEND_VERSION "dev"
#endif

static apr_pool_t *tokend_pool = NULL;
static int tokend_log_level = LOG_INFO;
static int tokend_journal = 0; // stderr goes to the journal: prefix the lines with the syslog level
static volatile sig_atomic_t tokend_stop = 0;

static void logMsg(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void logMsg(const int level, const char *fmt, ...) {
    if (level > tokend_log_level) {
        return;
    }
    static const char *const names[] = {"emerg", "alert", "crit", "error", "warning", "notice", "info", "debug"};
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    if (tokend_journal) {
        fprintf(stderr, "<%d>%s\n", level, msg);
    } else {
        fprintf(stderr, "[%s] %s\n", names[level & 7], msg);
    }
}

#include "config.c"
#include "token.c"
#include "store.c"
#include "mail.c"
#include "api.c"

static void onSignal(__attribute__((unused)) int sig) {
    tokend_stop = 1;
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [-c config] [-t] [-d] [-v]\n"
            "       %s [-c config] -g id=ID (exp=TIME | days=N) [nets=CIDR,...] [damp=F] [rate=R] [burst=B] [conc=C]"
            " [kid=KID]\n"
            "  -c config  configuration file (default " TOKEND_DEFAULT_CONFIG ")\n"
            "  -t         check the configuration and exit\n"
            "  -d         log debug messages\n"
            "  -v         print the version and exit\n"
            "  -g         print a token signed with the SignKey (or kid) of the configuration; not stored\n",
            prog, prog);
}

// -g: creates a token from the key=value arguments
static int generate(const char *const *args, const int argc) {
    token_spec_t spec;
    tokenSpecInit(tokend_pool, &spec);
    const char *kid = NULL;
    const char *err = tokenSpecParse(tokend_pool, &spec, args, argc, &kid);
    const tokend_key_t *key = tokend_cfg.signKey;
    if (err == NULL && kid != NULL && (key = findKey(kid)) == NULL) {
        err = apr_psprintf(tokend_pool, "unknown kid %s", kid);
    }
    const char *token = err == NULL ? tokenCreate(tokend_pool, key, &spec, &err) : NULL;
    if (token == NULL) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }
    printf("%s\n", token);
    return 0;
}

int main(int argc, const char *const argv[]) {
    apr_app_initialize(&argc, &argv, NULL);
    atexit(apr_terminate);
    apr_pool_create(&tokend_pool, NULL);

    const char *configPath = TOKEND_DEFAULT_CONFIG;
    int testOnly = 0;
    int gen = 0;

    apr_getopt_t *opt;
    apr_getopt_init(&opt, tokend_pool, argc, argv);
    char ch;
    const char *arg;
    apr_status_t rv;
    while ((rv = apr_getopt(opt, "c:tdvgh", &ch, &arg)) == APR_SUCCESS) {
        switch (ch) {
            case 'c':
                configPath = arg;
                break;
            case 't':
                testOnly = 1;
                break;
            case 'd':
                tokend_log_level = LOG_DEBUG;
                break;
            case 'v':
                printf("repudiator-tokend %s\n", TOKEND_VERSION);
                return 0;
            case 'g':
                gen = 1;
                break;
            default:
                usage(argv[0]);
                return 2;
        }
    }
    if (rv != APR_EOF || (opt->ind != argc && !gen)) {
        usage(argv[0]);
        return 2;
    }

    tokend_journal = getenv("JOURNAL_STREAM") != NULL;

    const char *err = loadConfig(tokend_pool, configPath);
    if (err != NULL) {
        logMsg(LOG_ERR, "%s", err);
        return 1;
    }
    if (gen) {
        return generate(argv + opt->ind, argc - opt->ind);
    }
    err = mailLoadTemplates(tokend_pool);
    if (err != NULL) {
        logMsg(LOG_ERR, "%s", err);
        return 1;
    }
    if (testOnly) {
        printf("%s: OK (%d keys, sign key %s, api %s, revocation list %s, database %s)\n", configPath,
               tokend_cfg.keys->nelts, tokend_cfg.signKey->kid, tokend_cfg.apiListenName,
               tokend_cfg.revokeListenName != NULL ? tokend_cfg.revokeListenName : "off", tokend_cfg.database);
        return 0;
    }

    if (storeOpen(tokend_cfg.database) != 0 || apiStart() != 0) {
        return 1;
    }

    apr_signal(SIGTERM, onSignal);
    apr_signal(SIGINT, onSignal);
    apr_signal(SIGPIPE, SIG_IGN);

    logMsg(LOG_NOTICE, "repudiator-tokend %s started (%d keys, database %s)", TOKEND_VERSION, tokend_cfg.keys->nelts,
           tokend_cfg.database);

    while (!tokend_stop) {
        apiPoll(apr_time_from_msec(500));
        requestTick(apr_time_now());
        maintainTick(apr_time_now());
    }

    apiStop();
    storeClose();
    logMsg(LOG_NOTICE, "repudiator-tokend stopped");
    return 0;
}
