// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// repudiator-statd: statistics server of mod_repudiator. Receives the signed event batches of the nodes and stores
// them in SQLite as raw events and aggregates, and serves them over an HTTP API. Built as one translation unit from the files below.

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <regex.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <netinet/in.h>
#include <sys/socket.h>

#include <microhttpd.h>
#include <sqlite3.h>

#include "apr.h"
#include "apr_general.h"
#include "apr_getopt.h"
#include "apr_hash.h"
#include "apr_network_io.h"
#include "apr_poll.h"
#include "apr_pools.h"
#include "apr_signal.h"
#include "apr_strings.h"
#include "apr_tables.h"
#include "apr_time.h"

#include "../src/sha256.c"
#include "../src/hmac.c"
#include "../src/stats_batch.c"
#include "../src/json.c"
#include "../src/api_buf.c"

#ifndef STATD_VERSION
#define STATD_VERSION "dev"
#endif

static apr_pool_t *statd_pool = NULL;
static int statd_log_level = LOG_INFO;
static int statd_journal = 0; // stderr goes to the journal: prefix the lines with the syslog level
static volatile sig_atomic_t statd_stop = 0;

static void logMsg(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void logMsg(const int level, const char *fmt, ...) {
    if (level > statd_log_level) {
        return;
    }
    static const char *const names[] = {"emerg", "alert", "crit", "error", "warning", "notice", "info", "debug"};
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    if (statd_journal) {
        fprintf(stderr, "<%d>%s\n", level, msg);
    } else {
        fprintf(stderr, "[%s] %s\n", names[level & 7], msg);
    }
}

#include "config.c"
#include "hll.c"
#include "store.c"
#include "topk.c"
#include "aggregate.c"
#include "receive.c"
#include "suggest.c"
#include "api.c"

static void onSignal(__attribute__((unused)) int sig) {
    statd_stop = 1;
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [-c config] [-t] [-d] [-v] [--suggest [--days n] [--show-handled]]\n"
            "  -c config  configuration file (default " STATD_DEFAULT_CONFIG ")\n"
            "  -t         check the configuration and exit\n"
            "  -d         log debug messages\n"
            "  -v         print the version and exit\n"
            "  --suggest  print rule suggestions of the last SuggestDays days (or --days n) and exit;\n"
            "             --show-handled also lists the rules the module handles already\n",
            prog);
}

int main(int argc, const char *const argv[]) {
    apr_app_initialize(&argc, &argv, NULL);
    atexit(apr_terminate);
    apr_pool_create(&statd_pool, NULL);

    const char *configPath = STATD_DEFAULT_CONFIG;
    int testOnly = 0;
    int suggest = 0;
    int days = 0;
    int showHandled = 0;

    static const apr_getopt_option_t options[] = {
        {"config", 'c', 1, "configuration file"},
        {"test", 't', 0, "check the configuration"},
        {"debug", 'd', 0, "log debug messages"},
        {"version", 'v', 0, "print the version"},
        {"help", 'h', 0, "usage"},
        {"suggest", 's', 0, "print rule suggestions"},
        {"days", 'D', 1, "days of the suggestions"},
        {"show-handled", 'H', 0, "list the suggestions handled already"},
        {NULL, 0, 0, NULL},
    };
    apr_getopt_t *opt;
    apr_getopt_init(&opt, statd_pool, argc, argv);
    int ch;
    const char *arg;
    apr_status_t rv;
    while ((rv = apr_getopt_long(opt, options, &ch, &arg)) == APR_SUCCESS) {
        switch (ch) {
            case 's':
                suggest = 1;
                break;
            case 'H':
                showHandled = 1;
                break;
            case 'D': {
                char *end;
                const long v = strtol(arg, &end, 10);
                if (*end != '\0' || v < 1 || v > 3650) {
                    fprintf(stderr, "--days: expected 1 to 3650\n");
                    return 2;
                }
                days = (int) v;
                break;
            }
            case 'c':
                configPath = arg;
                break;
            case 't':
                testOnly = 1;
                break;
            case 'd':
                statd_log_level = LOG_DEBUG;
                break;
            case 'v':
                printf("repudiator-statd %s\n", STATD_VERSION);
                return 0;
            default:
                usage(argv[0]);
                return 2;
        }
    }
    if (rv != APR_EOF || opt->ind != argc) {
        usage(argv[0]);
        return 2;
    }

    statd_journal = getenv("JOURNAL_STREAM") != NULL;

    const char *err = loadConfig(statd_pool, configPath);
    if (err != NULL) {
        logMsg(LOG_ERR, "%s", err);
        return 1;
    }
    if (suggest) {
        if (days > statd_cfg.hourRetention) {
            fprintf(stderr, "--days: at most HourRetention (%d)\n", statd_cfg.hourRetention);
            return 2;
        }
        return suggestCommand(days > 0 ? days : statd_cfg.suggestDays, showHandled);
    }
    if (testOnly) {
        printf("%s: OK (%d nodes, listen %s, api %s, database %s)\n", configPath, statd_cfg.nodes->nelts,
               statd_cfg.listenName, statd_cfg.apiListenName, statd_cfg.database);
        return 0;
    }

    if (storeOpen(statd_cfg.database) != 0 || aggregateOpen() != 0 || receiveOpen() != 0 || apiStart() != 0) {
        return 1;
    }

    apr_signal(SIGTERM, onSignal);
    apr_signal(SIGINT, onSignal);
    apr_signal(SIGPIPE, SIG_IGN);
    srand((unsigned int) (apr_time_now() ^ getpid()));

    logMsg(LOG_NOTICE, "repudiator-statd %s started (%d nodes, database %s)", STATD_VERSION, statd_cfg.nodes->nelts,
           statd_cfg.database);

    while (!statd_stop) {
        receivePoll(apr_time_from_msec(500));
        const apr_time_t now = apr_time_now();
        aggregateTick(now);
        storeTick(now);
    }

    apiStop();
    receiveShutdown();
    aggregateShutdown(apr_time_now());
    storeClose();
    logMsg(LOG_NOTICE, "repudiator-statd stopped");
    return 0;
}
