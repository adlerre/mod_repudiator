#!/bin/bash
# Tests of the statistics export and repudiator-statd in a Rocky Linux container (run as root).
#
# Every test starts from a clean state: httpd and repudiator-statd are stopped, the database and the logs are emptied,
# the configuration is written anew and both are started again. The load comes from 127.x.y.z source addresses (the
# whole 127.0.0.0/8 network is local on Linux), so each test uses its own clients.
#
#   tests/stats-test.sh setup        install packages, build module and statd (once)
#   tests/stats-test.sh build        build module and statd again
#   tests/stats-test.sh list         list the tests
#   tests/stats-test.sh run ST-15    run tests (several possible, or "all")
#   tests/stats-test.sh reset        clean state with the default configuration
#   tests/stats-test.sh summary      what is in the database, and the export counters
#
# Overrides as environment variables, e.g. REPO=/src/mod_repudiator tests/stats-test.sh run ST-14

set -u

REPO=${REPO:-/root/mod_repudiator}
MOD_CONF=/etc/httpd/conf.d/mod_repudiator.conf
MOD_CONF_BACKUP=/root/mod_repudiator.conf.before-stats-test
STATD=$REPO/statd/repudiator-statd
STATD_CONF=/etc/repudiator-statd.conf
STATD_LOG=/var/log/repudiator-statd.log
STATD_PID=/run/repudiator-statd.pid
DB=/var/lib/repudiator-statd/stats.db
SECRET_FILE=/etc/repudiator-stats-test.secret
LOAD=/tmp/repudiator-load.py
RATE_LOAD=/tmp/repudiator-rate-load.py
HANDLER=http://127.0.0.1/repudiator-stats
API=http://127.0.0.1:9601
DASH_CONF=/etc/httpd/conf.d/repudiator-stats-dashboard.conf
DASH_DIR=/var/www/repudiator-stats-dashboard
DASH_USER=stats
DASH_PASSWORD=stats-test
SUGGEST_CONF=/etc/httpd/conf.d/zz-repudiator-suggestions.conf
NODE=$(hostname)

PASSED=0
FAILED=0

# --------------------------------------------------------------------------------------------------------------------
# Output and checks
# --------------------------------------------------------------------------------------------------------------------

title() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
info() { printf '   %s\n' "$*"; }
pass() { printf '   \033[32mPASS\033[0m %s\n' "$*"; PASSED=$((PASSED + 1)); }
fail() { printf '   \033[31mFAIL\033[0m %s\n' "$*"; FAILED=$((FAILED + 1)); }
die() { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

# check_eq what expected actual
check_eq() {
  if [[ "$2" == "$3" ]]; then pass "$1: $3"; else fail "$1: expected $2, got $3"; fi
}

# check_true what condition-result(0/1) detail
check_true() {
  if [[ "$2" == 1 ]]; then pass "$1 ($3)"; else fail "$1 ($3)"; fi
}

sql() { sqlite3 -batch "$DB" "$@"; }

# --------------------------------------------------------------------------------------------------------------------
# Setup and build
# --------------------------------------------------------------------------------------------------------------------

cmd_build() {
  title "Build"
  cd "$REPO" || die "$REPO not found (set REPO)"
  apxs -ic -DPCRE2 -lmaxminddb -lpcre2-8 src/mod_repudiator.c > /tmp/stats-test-build.log 2>&1 \
    || { tail -20 /tmp/stats-test-build.log; die "module build failed (log: /tmp/stats-test-build.log)"; }
  info "module installed"
  make -B -C statd > /tmp/stats-test-statd.log 2>&1 \
    || { tail -20 /tmp/stats-test-statd.log; die "statd build failed"; }
  info "statd built: $STATD"
}

cmd_setup() {
  title "Setup"
  dnf -y install epel-release > /dev/null
  crb enable > /dev/null 2>&1
  dnf -y install gcc httpd-devel httpd libmaxminddb-devel pcre2-devel redhat-rpm-config procps-ng netcat jq \
    sqlite sqlite-devel apr-devel libmicrohttpd-devel httpd-tools python3 > /dev/null || die "dnf failed"
  info "packages installed (sqlite $(sqlite3 --version | cut -d' ' -f1))"
  if [[ ! -s $SECRET_FILE ]]; then
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$SECRET_FILE"
    chmod 600 "$SECRET_FILE"
  fi
  [[ -f /var/www/html/index.html ]] || echo "stats test" > /var/www/html/index.html
  if [[ -f $MOD_CONF && ! -f $MOD_CONF_BACKUP ]]; then
    cp "$MOD_CONF" "$MOD_CONF_BACKUP"
    info "previous $MOD_CONF saved as $MOD_CONF_BACKUP"
  fi
  cmd_build
}

# --------------------------------------------------------------------------------------------------------------------
# Configuration, start and stop
# --------------------------------------------------------------------------------------------------------------------

# Writes the configurations. Variables: SAMPLE, SAMPLE_POW, PER_IP, QUERY, ANONYMIZE, RAW_SAMPLE, EMERGENCY
# (RepudiatorEmergencyRate), STATD_EXTRA (more lines for the statd configuration)
write_config() {
  [[ -s $SECRET_FILE ]] || die "no secret, run setup first"
  local secret
  secret=$(cat "$SECRET_FILE")
  if [[ -f $MOD_CONF && ! -f $MOD_CONF_BACKUP ]]; then
    cp "$MOD_CONF" "$MOD_CONF_BACKUP"
  fi
  cat > "$MOD_CONF" <<EOF
# Written by tests/stats-test.sh, the previous file is $MOD_CONF_BACKUP
LoadModule repudiator_module modules/mod_repudiator.so

<IfModule mod_repudiator.c>
    <Location /repudiator-stats>
        SetHandler repudiator-stats
        Require local
    </Location>

    RepudiatorEnabled               true
    RepudiatorWarnReputation        -200
    RepudiatorBlockReputation       -400
    # -1 per request: POW from 150, BLOCK from 300 requests of an address in the scan window
    RepudiatorPerIPReputation       ${PER_IP:--1}
    RepudiatorPOWBelowReputation    -300
    RepudiatorPerNetReputation      0
    RepudiatorPerASNReputation      0
    RepudiatorScanTime              60
    RepudiatorWarnHttpReply         429
    RepudiatorBlockHttpReply        403

    RepudiatorStatsServer           127.0.0.1:9600
    RepudiatorStatsSecret           $secret
    RepudiatorStatsSample           ${SAMPLE:-1}
    RepudiatorStatsSamplePOW        ${SAMPLE_POW:-1}
    RepudiatorStatsQuery            ${QUERY:-Off}
    RepudiatorStatsAnonymize        ${ANONYMIZE:-Off}
    ${EMERGENCY:+RepudiatorEmergencyRate         $EMERGENCY}
</IfModule>
EOF
  # Dashboard from the working tree (built with npm run dashboard; copied, /root isn't readable for apache), behind
  # Basic Auth
  rm -rf "$DASH_DIR"
  [[ -d $REPO/dist/dashboard ]] && cp -r "$REPO/dist/dashboard" "$DASH_DIR"
  htpasswd -bc /etc/httpd/stats-test.htpasswd "$DASH_USER" "$DASH_PASSWORD" 2> /dev/null
  cat > "$DASH_CONF" <<EOF
# Written by tests/stats-test.sh
Alias /stats/ $DASH_DIR/
ProxyPass /stats/api/ http://127.0.0.1:9601/api/

<Location /stats/>
    AuthType Basic
    AuthName "Statistics"
    AuthUserFile /etc/httpd/stats-test.htpasswd
    Require valid-user
</Location>
<Directory $DASH_DIR>
    Require all granted
    <IfModule mod_headers.c>
        <Files "index.html">
            Header set Cache-Control "no-cache"
        </Files>
        <FilesMatch "\\.[0-9a-f]{8}\\.(js|css|svg)\$">
            Header set Cache-Control "max-age=31536000, immutable"
        </FilesMatch>
    </IfModule>
</Directory>
EOF
  cat > "$STATD_CONF" <<EOF
# Written by tests/stats-test.sh
Listen 127.0.0.1:9600
Database $DB
Node $NODE $secret
RawSample ${RAW_SAMPLE:-0.01}
${STATD_EXTRA:-}
EOF
  rm -f "$SUGGEST_CONF"
}

statd_running() { pgrep -f "$STATD( |\$)" > /dev/null; }

stop_statd() {
  local pids
  pids=$(pgrep -f "$STATD( |\$)")
  [[ -z $pids ]] && return 0
  kill -TERM $pids
  for _ in $(seq 50); do statd_running || break; sleep 0.2; done
  statd_running && { kill -9 $pids; info "statd killed (did not stop within 10 s)"; }
  rm -f "$STATD_PID"
}

start_statd() {
  mkdir -p "$(dirname "$DB")"
  nohup "$STATD" -c "$STATD_CONF" >> "$STATD_LOG" 2>&1 &
  echo $! > "$STATD_PID"
  sleep 0.5
  statd_running || { tail -5 "$STATD_LOG"; die "statd did not start"; }
}

stop_httpd() {
  pgrep -x httpd > /dev/null || return 0
  httpd -k stop 2> /dev/null
  for _ in $(seq 75); do pgrep -x httpd > /dev/null || return 0; sleep 0.2; done
  pkill -9 -x httpd
  sleep 0.5
}

start_httpd() {
  httpd -t > /tmp/stats-test-httpd.log 2>&1 || { cat /tmp/stats-test-httpd.log; die "httpd configuration invalid"; }
  httpd > /tmp/stats-test-httpd.log 2>&1 || { cat /tmp/stats-test-httpd.log; die "httpd did not start"; }
}

# Waits until the node's first batch (heartbeat) is in the database
wait_connected() {
  for _ in $(seq 60); do
    [[ "$(sql "SELECT count(*) FROM nodes" 2> /dev/null)" == 1 ]] && return 0
    sleep 0.5
  done
  tail -5 "$STATD_LOG"
  die "node did not connect within 30 s"
}

# Clean state: stop everything, empty database and logs, write the configuration, start
reset_all() {
  stop_httpd
  stop_statd
  rm -f "$DB" "$DB-wal" "$DB-shm"
  : > /var/log/httpd/access_log
  : > /var/log/httpd/error_log
  : > "$STATD_LOG"
  write_config
  start_statd
  start_httpd
  wait_connected
}

# --------------------------------------------------------------------------------------------------------------------
# Load and measurements
# --------------------------------------------------------------------------------------------------------------------

write_load() {
  cat > "$LOAD" <<'EOF'
#!/usr/bin/env python3
# Reads "ip count [path [user agent]]" lines from stdin and sends count GET requests from source address ip
# (keep-alive). {i} in path is replaced by the request number. Prints the status codes received as JSON.
import collections, http.client, json, sys
status = collections.Counter()
errors = 0
for line in sys.stdin:
    parts = line.split()
    if not parts:
        continue
    ip, n, path = parts[0], int(parts[1]), parts[2] if len(parts) > 2 else '/'
    ua = ' '.join(parts[3:]) if len(parts) > 3 else 'repudiator-stats-test'
    conn = None
    for i in range(n):
        try:
            if conn is None:
                conn = http.client.HTTPConnection('127.0.0.1', 80, source_address=(ip, 0), timeout=10)
            conn.request('GET', path.replace('{i}', str(i)), headers={'User-Agent': ua})
            r = conn.getresponse()
            r.read()
            status[str(r.status)] += 1
            if r.will_close:
                conn.close()
                conn = None
        except Exception:
            errors += 1
            if conn is not None:
                conn.close()
            conn = None
    if conn is not None:
        conn.close()
print(json.dumps({'status': status, 'errors': errors, 'total': sum(status.values())}))
EOF
}

# load < specs (not in a pipe, the results are variables): runs the load, sets LOAD_RESULT (JSON) and LOAD_TOTAL
load() {
  write_load
  LOAD_RESULT=$(python3 "$LOAD")
  LOAD_TOTAL=$(jq '.total' <<< "$LOAD_RESULT")
  info "load: $(jq -c '.status' <<< "$LOAD_RESULT"), errors $(jq '.errors' <<< "$LOAD_RESULT")"
}

# rate_load rate seconds prefix: rate requests per second for seconds, each on a new connection from another address
# prefix.a.b; sets LOAD_RESULT and LOAD_TOTAL like load
rate_load() {
  cat > "$RATE_LOAD" <<'EOF'
#!/usr/bin/env python3
import collections, http.client, json, sys, time
rate, secs, prefix = float(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
status = collections.Counter()
errors = 0
start = time.time()
for i in range(int(rate * secs)):
    delay = start + i / rate - time.time()
    if delay > 0:
        time.sleep(delay)
    try:
        conn = http.client.HTTPConnection('127.0.0.1', 80, source_address=('%s.%d.%d' % (prefix, i // 250, i % 250 + 1), 0),
                                          timeout=10)
        conn.request('GET', '/', headers={'User-Agent': 'repudiator-stats-test'})
        r = conn.getresponse()
        r.read()
        status[str(r.status)] += 1
        conn.close()
    except Exception:
        errors += 1
print(json.dumps({'status': status, 'errors': errors, 'total': sum(status.values())}))
EOF
  LOAD_RESULT=$(python3 "$RATE_LOAD" "$1" "$2" "$3")
  LOAD_TOTAL=$(jq '.total' <<< "$LOAD_RESULT")
  info "load: $(jq -c '.status' <<< "$LOAD_RESULT"), errors $(jq '.errors' <<< "$LOAD_RESULT")"
}

# ips prefix n count [path [user agent]]: n addresses prefix.a.b with count requests each
ips() {
  local prefix=$1 n=$2 count=$3 path=${4:-/} ua=${5:-}
  for ((k = 0; k < n; ++k)); do
    echo "$prefix.$((k / 250)).$((k % 250 + 1)) $count $path $ua"
  done
}

# Waits until the database has at least n events (every request of an unsampled load is one), at most 120 s: after
# an outage of statd the node reconnects with its backoff (up to 60 s)
wait_events() {
  local n=$1 now
  for _ in $(seq 240); do
    now=$(sql "SELECT coalesce(sum(events), 0) FROM counts_minute")
    ((now >= n)) && return 0
    sleep 0.5
  done
  info "only $now of $n events after 120 s"
}

# Waits until the events in the database stop growing (3 s unchanged, not 0), at most 60 s
wait_settled() {
  local last=-1 same=0 now
  for _ in $(seq 120); do
    now=$(sql "SELECT coalesce(sum(events), 0) FROM counts_minute")
    if [[ $now == "$last" && $now != 0 ]]; then
      same=$((same + 1))
      [[ $same -ge 6 ]] && return 0
    else
      same=0
      last=$now
    fi
    sleep 0.5
  done
  info "events still growing after 60 s"
}

# Waits until the top lists of the current minute are written (5 s after its end)
wait_minute_written() {
  local s
  s=$(date +%S)
  s=${s#0}
  info "waiting $((67 - s)) s for the top lists of this minute"
  sleep $((67 - s))
}

# Export counters of the module (the handler request itself becomes an event afterwards)
export_json() { curl -s -H 'Accept: application/x-rep-stats' "$HANDLER" | jq -c '.export'; }

# Compares the status codes the load received with the requests counted in counts_minute (scaled)
check_status_counts() {
  local st expected actual
  for st in $(jq -r '(.status | keys[])' <<< "$LOAD_RESULT"); do
    expected=$(jq ".status[\"$st\"]" <<< "$LOAD_RESULT")
    actual=$(sql "SELECT coalesce(CAST(round(sum(count)) AS INTEGER), 0) FROM counts_minute
                  WHERE kind = 'request' AND status = $st")
    check_eq "requests with status $st (counts_minute)" "$expected" "$actual"
  done
  for st in $(sql "SELECT DISTINCT status FROM counts_minute WHERE kind = 'request'"); do
    jq -e ".status[\"$st\"]" <<< "$LOAD_RESULT" > /dev/null || fail "status $st in counts_minute, not sent by the load"
  done
}

# sum(events) of counts_minute = nodes.events = eventsSent of the module, nothing lost
check_event_totals() {
  local events nodeEvents ex
  events=$(sql "SELECT coalesce(sum(events), 0) FROM counts_minute")
  nodeEvents=$(sql "SELECT events FROM nodes WHERE name = '$NODE'")
  ex=$(export_json)
  check_eq "sum(events) = nodes.events" "$nodeEvents" "$events"
  check_eq "nodes.events = eventsSent" "$(jq '.eventsSent' <<< "$ex")" "$nodeEvents"
  check_eq "eventsDropped" 0 "$(jq '.eventsDropped' <<< "$ex")"
  check_eq "eventsDiscarded" 0 "$(jq '.eventsDiscarded' <<< "$ex")"
}

show_states() {
  info "counts_minute by state (count, events):"
  sql "SELECT kind, state, round(sum(count)), sum(events) FROM counts_minute GROUP BY kind, state" | sed 's/^/      /'
}

check_statd_log_clean() {
  local errors
  errors=$(grep -cE '\[(error|warning)\]|^<[0-4]>' "$STATD_LOG")
  if [[ $errors == 0 ]]; then pass "statd log without errors or warnings"; else
    fail "statd log has $errors errors/warnings:"
    grep -E '\[(error|warning)\]|^<[0-4]>' "$STATD_LOG" | head -5 | sed 's/^/      /'
  fi
}

# --------------------------------------------------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------------------------------------------------

declare -A TESTS=(
  [ST-14]="RepudiatorStatsSample 0.1: OK requests are scaled up"
  [ST-15]="Load: counts_minute per status = responses, totals = nodes.events = eventsSent"
  [ST-16]="Top lists with 3000 addresses: <= 50 rows per minute, the heavy addresses on top"
  [ST-17]="Paths with ids are normalized, no query string"
  [ST-18]="Hours summed up (check only: needs data of a full hour, 2 minutes after it ended)"
  [ST-19]="Backlog: statd down for a minute, the events arrive afterwards"
  [ST-20]="SIGTERM within a minute: top lists of the open minute written, database consistent"
  [ST-21]="Schema version 2 and the aggregate tables (check only)"
  [ST-22]="API: nodes, timeseries, top and events agree with the database"
  [ST-23]="API: /metrics in the Prometheus format"
  [ST-24]="API: invalid requests, and queries during load don't disturb the receiving"
  [ST-25]="Dashboard behind Apache: login required, hashed file names and cache headers, API through the proxy"
  [ST-30]="Emergency mode: flagged events in emergency_minute, /api/emergency, /api/nodes and /metrics"
  [ST-32]="Rule suggestions from scanner load: ok/fail/addresses, patterns, counter check, rules work in Apache"
  [ST-33]="Rule suggestions from top list rows: ASN, covered, thresholds, invalid parameters"
  [ST-34]="Database of an older version: the columns ok, fail and ips are added at the start"
  [ST-37]="Rule suggestions: SuggestIgnore (challenge URI by default), handled rules only counted in the CLI"
)

test_ST-14() {
  SAMPLE=0.1 reset_all
  load < <(ips 127.14 20 100)
  wait_settled
  local count events
  count=$(sql "SELECT round(sum(count)) FROM counts_minute WHERE kind = 'request' AND state = 'OK'")
  events=$(sql "SELECT sum(events) FROM counts_minute WHERE kind = 'request' AND state = 'OK'")
  count=${count%.0}
  info "OK: count $count, events $events, responses $LOAD_TOTAL"
  check_eq "count = 10 x events" "$((events * 10))" "$count"
  check_true "count within 20 % of the responses" "$(( count >= LOAD_TOTAL * 8 / 10 && count <= LOAD_TOTAL * 12 / 10 ))" \
    "$count of $LOAD_TOTAL"
  check_statd_log_clean
}

test_ST-15() {
  reset_all
  load < <(ips 127.15 20 100; ips 127.16 2 600)
  wait_events "$LOAD_TOTAL"
  wait_settled
  show_states
  check_status_counts
  check_event_totals
  check_statd_log_clean
}

test_ST-16() {
  reset_all
  load < <(ips 127.17 3 300; ips 127.18 3000 1)
  wait_events "$LOAD_TOTAL"
  wait_minute_written
  local maxRows top rss
  maxRows=$(sql "SELECT coalesce(max(n), 0) FROM (SELECT count(*) AS n FROM top_minute WHERE dim = 'ip' GROUP BY time)")
  check_true "at most 50 addresses per minute in top_minute" "$((maxRows <= 50 && maxRows > 0))" "max $maxRows"
  top=$(sql "SELECT key FROM top_minute WHERE dim = 'ip' GROUP BY key ORDER BY sum(count) DESC LIMIT 3" | sort | tr '\n' ' ')
  check_eq "top 3 addresses" "127.17.0.1 127.17.0.2 127.17.0.3 " "$top"
  info "top 5 (key, count, acted, error):"
  sql "SELECT key, sum(count), sum(acted), sum(error) FROM top_minute WHERE dim = 'ip' GROUP BY key
       ORDER BY sum(count) DESC LIMIT 5" | sed 's/^/      /'
  rss=$(ps -o rss= -p "$(pgrep -f "$STATD( |\$)" | head -1)")
  info "statd memory (RSS): $((rss / 1024)) MB"
  check_event_totals
  check_statd_log_clean
}

test_ST-17() {
  RAW_SAMPLE=1 reset_all
  load <<EOF
127.19.0.1 5 /user/{i}
127.19.0.1 5 /user/{i}/edit
127.19.0.1 5 /api/items/550e8400-e29b-41d4-a716-44665544000{i}
127.19.0.1 5 /static/0123456789abcdef012{i}
127.19.0.1 5 /search?q=user{i}@example.org
127.19.0.1 5 /blog/2026/12/post-{i}
127.19.0.1 5 /accessibility/
EOF
  wait_minute_written
  local paths
  paths=$(sql "SELECT key FROM top_minute WHERE dim = 'path' GROUP BY key ORDER BY key" | tr '\n' ' ')
  info "paths: $paths"
  check_eq "normalized paths" \
    "/accessibility/ /api/items/{id} /blog/{id}/{id}/post-0 /blog/{id}/{id}/post-1 /blog/{id}/{id}/post-2 /blog/{id}/{id}/post-3 /blog/{id}/{id}/post-4 /search /static/{id} /user/{id} /user/{id}/edit " \
    "$paths"
  check_eq "raw events with a query string" 0 "$(sql "SELECT count(*) FROM events WHERE uri LIKE '%?%'")"
  check_statd_log_clean
}

test_ST-18() {
  # No reset: needs data that spans a full hour
  local hours pending
  hours=$(sql "SELECT count(*) FROM counts_hour")
  pending=$(sql "SELECT count(*) FROM rollup_pending WHERE hour <= strftime('%s', 'now') - 3600 - 120")
  check_eq "overdue hours in rollup_pending" 0 "$pending"
  if [[ $hours == 0 ]]; then
    fail "counts_hour is empty: leave statd running across a full hour (until 2 minutes after it) and repeat"
    return
  fi
  info "hour, count, sum of its minutes, top list rows:"
  sql "SELECT datetime(h.time, 'unixepoch'), round(sum(h.count)),
         (SELECT round(sum(m.count)) FROM counts_minute m WHERE m.time >= h.time AND m.time < h.time + 3600),
         (SELECT count(*) FROM top_hour t WHERE t.time = h.time)
       FROM counts_hour h GROUP BY h.time ORDER BY h.time" | sed 's/^/      /'
  local diff
  diff=$(sql "SELECT count(*) FROM (SELECT h.time, sum(h.count) AS c,
                (SELECT sum(m.count) FROM counts_minute m WHERE m.time >= h.time AND m.time < h.time + 3600) AS mc
              FROM counts_hour h GROUP BY h.time) WHERE abs(c - mc) > 0.001")
  check_eq "hours whose sum differs from their minutes" 0 "$diff"
  diff=$(sql "SELECT count(*) FROM (SELECT h.time, h.node, h.events AS e,
                (SELECT sum(m.events) FROM emergency_minute m WHERE m.node = h.node AND m.time >= h.time
                 AND m.time < h.time + 3600) AS me
              FROM emergency_hour h) WHERE e != me")
  check_eq "emergency hours whose sum differs from their minutes" 0 "$diff"
}

test_ST-19() {
  reset_all
  stop_statd
  info "statd stopped, load while it is down"
  load < <(ips 127.20 20 100)
  local s
  s=$(date +%S)
  s=${s#0}
  info "waiting $((65 - s)) s (into the next minute)"
  sleep $((65 - s))
  start_statd
  info "statd started again, waiting for the node (backoff up to 60 s)"
  wait_events "$LOAD_TOTAL"
  wait_settled
  show_states
  check_status_counts
  check_event_totals
  info "rollup_pending: $(sql "SELECT group_concat(datetime(hour, 'unixepoch'), ', ') FROM rollup_pending")"
  info "for the hour part: run this test so that the load falls into the hour before the restart of statd and"
  info "check with ST-18 after the next full hour + 2 minutes"
  check_statd_log_clean
}

test_ST-20() {
  reset_all
  local s
  s=$(date +%S)
  s=${s#0}
  if ((s > 40)); then
    info "waiting $((62 - s)) s for the next minute"
    sleep $((62 - s))
  fi
  load < <(ips 127.21 20 25)
  wait_events "$LOAD_TOTAL"
  sleep 1
  local minute
  minute=$(sql "SELECT max(time) FROM counts_minute")
  check_eq "top lists of the open minute before SIGTERM" 0 "$(sql "SELECT count(*) FROM top_minute WHERE time = $minute")"
  stop_statd
  check_true "statd stopped cleanly" "$(grep -cE 'repudiator-statd stopped' "$STATD_LOG")" "log"
  local ipSum
  ipSum=$(sql "SELECT round(sum(count)) FROM top_minute WHERE time = $minute AND dim = 'ip'")
  check_eq "top_minute of the open minute written (sum over addresses)" "$LOAD_TOTAL" "${ipSum%.0}"
  check_eq "integrity_check" ok "$(sql "PRAGMA integrity_check")"
  start_statd
  check_statd_log_clean
}

test_ST-21() {
  check_eq "user_version" 2 "$(sql "PRAGMA user_version")"
  check_eq "tables" "counts_hour counts_minute emergency_hour emergency_minute events nodes rollup_pending top_hour top_minute " \
    "$(sql "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name" | tr '\n' ' ')"
  local t
  for t in top_minute top_hour; do
    check_eq "$t: columns ok, fail, ips" "ok fail ips " \
      "$(sql "SELECT name FROM pragma_table_info('$t') WHERE name IN ('ok', 'fail', 'ips') ORDER BY cid" | tr '\n' ' ')"
  done
}

# api path: body of a GET request to the API
api() { curl -s "$API$1"; }

# api_status path [curl options]: HTTP status of a request to the API
api_status() { curl -s -o /dev/null -w '%{http_code}' "${@:2}" "$API$1"; }

test_ST-22() {
  reset_all
  load < <(ips 127.22 3 100 '/user/{i}'; ips 127.23 2 500)
  wait_events "$LOAD_TOTAL"
  wait_settled
  wait_minute_written

  local nodes
  nodes=$(api /api/nodes)
  check_eq "nodes: name" "$NODE" "$(jq -r '.nodes[0].name' <<< "$nodes")"
  check_eq "nodes: connected" true "$(jq -r '.nodes[0].connected' <<< "$nodes")"
  check_eq "nodes: events = nodes table" "$(sql "SELECT events FROM nodes")" "$(jq '.nodes[0].events' <<< "$nodes")"

  local ts dbStates apiStates
  ts=$(api "/api/timeseries?from=$(($(date +%s) - 600))")
  dbStates=$(sql "SELECT state || '=' || CAST(round(sum(count)) AS INTEGER) FROM counts_minute GROUP BY state
                  ORDER BY state" | tr '\n' ' ')
  apiStates=$(jq -r '.series[] | "\(.key)=\([.points[][1]] | add | round)"' <<< "$ts" | tr '\n' ' ')
  check_eq "timeseries by state = counts_minute" "$dbStates" "$apiStates"
  check_eq "timeseries step" 60 "$(jq '.step' <<< "$ts")"
  local hourly
  hourly=$(api "/api/timeseries?from=$(($(date +%s) - 86400))&by=none")
  check_eq "timeseries over a day: hours (current hour from the minutes)" "3600 $LOAD_TOTAL" \
    "$(jq -r '"\(.step) \([.series[].points[][1]] | add | round)"' <<< "$hourly")"
  check_eq "timeseries filtered by state=BLOCK" "$(sql "SELECT coalesce(CAST(round(sum(count)) AS INTEGER), 0) FROM counts_minute
    WHERE state = 'BLOCK'")" "$(api "/api/timeseries?state=BLOCK&by=none&from=$(($(date +%s) - 600))" \
    | jq '[.series[].points[][1]] | add // 0 | round')"

  local top
  top=$(api "/api/top?dim=ip&limit=2&from=$(($(date +%s) - 600))")
  check_eq "top ip: the two heavy addresses" "127.23.0.1 127.23.0.2" \
    "$(jq -r '[.entries[].key] | sort | join(" ")' <<< "$top")"
  check_eq "top path /user/{id} (ids normalized)" 300 "$(api "/api/top?dim=path&from=$(($(date +%s) - 600))" \
    | jq '[.entries[] | select(.key == "/user/{id}") | .count] | add // 0')"

  local events
  events=$(api "/api/events?state=BLOCK&limit=1000&from=$(($(date +%s) - 600))")
  check_true "events state=BLOCK = raw events (> 0)" \
    "$(( $(jq '.events | length' <<< "$events") == $(sql "SELECT count(*) FROM events WHERE state = 'BLOCK'") \
      && $(jq '.events | length' <<< "$events") > 0 ))" "$(jq '.events | length' <<< "$events")"
  check_eq "events: newest first" true "$(jq '[.events[].time] | . == (sort | reverse)' <<< "$events")"
  check_eq "events ip filter" "127.23.0.1" "$(api "/api/events?ip=127.23.0.1&limit=5&from=$(($(date +%s) - 600))" \
    | jq -r '[.events[].ip] | unique | join(" ")')"
  check_statd_log_clean
}

test_ST-23() {
  reset_all
  load < <(ips 127.24 2 50)
  wait_events "$LOAD_TOTAL"
  wait_minute_written
  local metrics
  metrics=$(api /metrics)
  check_eq "content type" "text/plain; version=0.0.4" \
    "$(curl -s -o /dev/null -w '%{content_type}' "$API/metrics")"
  check_eq "node connected" 1 "$(awk -v n="repudiator_statd_node_connected{node=\"$NODE\"}" '$1 == n {print $2}' \
    <<< "$metrics")"
  check_eq "node events_total = nodes table" "$(sql "SELECT events FROM nodes")" \
    "$(awk -v n="repudiator_statd_node_events_total{node=\"$NODE\"}" '$1 == n {print $2}' <<< "$metrics")"
  check_true "events_last_minute present" "$(grep -c '^repudiator_statd_events_last_minute{kind="request",state="OK"}' \
    <<< "$metrics")" "$(grep '^repudiator_statd_events_last_minute' <<< "$metrics" | tr '\n' ' ')"
  if command -v promtool > /dev/null; then
    check_eq "promtool check metrics" 0 "$(promtool check metrics <<< "$metrics" > /dev/null 2>&1; echo $?)"
  fi
}

test_ST-24() {
  reset_all
  local u
  for u in "/api/top 400" "/api/top?dim=x 400" "/api/timeseries?by=foo 400" "/api/timeseries?from=abc 400" \
    "/api/timeseries?from=2000000000&to=1 400" "/api/events?limit=5000 400" "/nope 404"; do
    check_eq "GET ${u% *}" "${u#* }" "$(api_status "${u% *}")"
  done
  check_eq "POST /api/nodes" 405 "$(api_status /api/nodes -X POST)"
  check_eq "error body is JSON" "dim must be ip, asn, country, path or ua" "$(api /api/top | jq -r '.error')"

  info "load with API queries in parallel"
  (for _ in $(seq 200); do
    api "/api/timeseries?by=node" > /dev/null
    api "/api/top?dim=ip&step=hour" > /dev/null
    api /metrics > /dev/null
  done) &
  local queries=$!
  load < <(ips 127.25 20 100)
  wait $queries
  wait_events "$LOAD_TOTAL"
  wait_settled
  check_status_counts
  check_event_totals
  check_eq "API still answers" 200 "$(api_status /api/nodes)"
  check_statd_log_clean
}

# cache_control curl-args...: the Cache-Control header of the response
cache_control() { curl -s -o /dev/null -D - "$@" | tr -d '\r' | sed -n 's/^[Cc]ache-[Cc]ontrol: //p'; }

test_ST-25() {
  [[ -f $REPO/dist/dashboard/index.html ]] || { fail "$REPO/dist/dashboard missing: run npm run dashboard"; return; }
  reset_all
  load < <(ips 127.26 2 50)
  wait_events "$LOAD_TOTAL"
  local base=http://127.0.0.1/stats
  check_eq "page without login" 401 "$(curl -s -o /dev/null -w '%{http_code}' "$base/")"
  check_eq "API without login" 401 "$(curl -s -o /dev/null -w '%{http_code}' "$base/api/nodes")"
  check_eq "wrong password" 401 "$(curl -s -o /dev/null -w '%{http_code}' -u "$DASH_USER:wrong" "$base/")"
  local auth=(-u "$DASH_USER:$DASH_PASSWORD")
  check_eq "page" 200 "$(curl -s -o /dev/null -w '%{http_code}' "${auth[@]}" "$base/")"
  # Script and style sheet with a content hash in the name; index.html never cached, they for a year
  local page js css
  page=$(curl -s "${auth[@]}" "$base/")
  js=$(grep -o 'dashboard\.[0-9a-f]\{8\}\.js' <<< "$page" | head -1)
  css=$(grep -o 'dashboard\.[0-9a-f]\{8\}\.css' <<< "$page" | head -1)
  check_true "page names dashboard.<hash>.js and .css" "$([[ -n $js && -n $css ]] && echo 1 || echo 0)" "$js $css"
  check_eq "$js" 200 "$(curl -s -o /dev/null -w '%{http_code}' "${auth[@]}" "$base/$js")"
  check_eq "$css" 200 "$(curl -s -o /dev/null -w '%{http_code}' "${auth[@]}" "$base/$css")"
  check_eq "Cache-Control of the page" "no-cache" "$(cache_control "${auth[@]}" "$base/")"
  check_eq "Cache-Control of index.html" "no-cache" "$(cache_control "${auth[@]}" "$base/index.html")"
  check_eq "Cache-Control of $js" "max-age=31536000, immutable" "$(cache_control "${auth[@]}" "$base/$js")"
  check_eq "API through the proxy: node" "$NODE" "$(curl -s "${auth[@]}" "$base/api/nodes" | jq -r '.nodes[0].name')"
  check_eq "API through the proxy: events" "$LOAD_TOTAL" \
    "$(curl -s "${auth[@]}" "$base/api/timeseries?by=none&from=$(($(date +%s) - 600))" \
      | jq '[.series[].points[][1]] | add | round')"
  check_eq "API through the proxy: emergency" 200 \
    "$(curl -s -o /dev/null -w '%{http_code}' "${auth[@]}" "$base/api/emergency")"
  info "open http://<container>/stats/ in a browser (user $DASH_USER, password $DASH_PASSWORD) for ST-26 - ST-28"
}

test_ST-30() {
  EMERGENCY=30 RAW_SAMPLE=1 reset_all
  info "60 requests/s for 12 s (RepudiatorEmergencyRate 30: starts after about 5 s)"
  rate_load 60 12 127.30
  wait_events "$LOAD_TOTAL"
  wait_settled
  local flagged counted
  flagged=$(sql "SELECT count(*) FROM events WHERE ',' || flags || ',' LIKE '%,emergency,%'")
  counted=$(sql "SELECT coalesce(sum(events), 0) FROM emergency_minute WHERE node = '$NODE'")
  info "events with the flag: $flagged of $LOAD_TOTAL"
  check_true "part of the load flagged (not the first seconds)" "$((flagged > 0 && flagged < LOAD_TOTAL))" \
    "$flagged of $LOAD_TOTAL"
  check_eq "emergency_minute = flagged raw events" "$flagged" "$counted"
  check_eq "nodes: emergency" true "$(api /api/nodes | jq '.nodes[0].emergency')"
  local em
  em=$(api "/api/emergency?from=$(($(date +%s) - 600))")
  check_eq "api/emergency: node and events" "$NODE $flagged" \
    "$(jq -r '"\(.nodes[0].node) \([.nodes[0].points[][1]] | add)"' <<< "$em")"
  check_eq "api/emergency over a day: hours" "3600 $flagged" \
    "$(api "/api/emergency?from=$(($(date +%s) - 86400))" | jq -r '"\(.step) \([.nodes[].points[][1]] | add)"')"
  wait_minute_written
  local minute metric
  minute=$(( $(date +%s) / 60 * 60 - 60 ))
  metric=$(api /metrics | awk -v n="repudiator_emergency_events{node=\"$NODE\"}" '$1 == n {print $2}')
  check_eq "metrics: emergency events of the last complete minute" \
    "$(sql "SELECT coalesce(sum(events), 0) FROM emergency_minute WHERE time = $minute")" "$metric"
  check_statd_log_clean
}

# suggestions [days]: the JSON of /api/suggestions
suggestions() { api "/api/suggestions${1:+?days=$1}"; }

# has_pattern json pattern: 1 if a suggestion has exactly this pattern
has_pattern() { jq --arg p "$2" '[.suggestions[] | select(.pattern == $p)] | length > 0 | if . then 1 else 0 end' <<< "$1"; }

# status_from ip path [user agent]: HTTP status of one request from source address ip
status_from() {
  curl -s -o /dev/null -w '%{http_code}' --interface "$1" -A "${3:-repudiator-stats-test}" "http://127.0.0.1$2"
}

test_ST-32() {
  # Thresholds for a short test: one hour, 20 requests, 5 addresses; every confidence blocks (-1000)
  STATD_EXTRA=$'SuggestMinHours 1\nSuggestMinCount 20\nSuggestMinAddresses 5\nSuggestWeights -1000 -1000 -1000' \
    RAW_SAMPLE=1 reset_all
  # Successful requests that must stop broader patterns: a .php file and a page under /app/
  echo "info" > /var/www/html/info.php
  mkdir -p /var/www/html/app
  echo "ok" > /var/www/html/app/ok.html
  local legit="Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
  load < <(
    for p in /wp-admin/setup-config.php /wp-admin/install.php /wp-admin/admin-ajax.php /wp-includes/wlwmanifest.xml \
      /wp-includes/x.js /wp-includes/y.js /wp-login.php /.env /.git/config /api/.env /app/missing1 /app/missing2 /app/missing3 /shell.php /test.php; do
      ips 127.31 10 2 "$p" "python-requests/2.31.0"
      ips 127.32 10 2 "$p" "python-requests/2.28.1"
    done
    ips 127.33 10 5 / "$legit"
    ips 127.33 10 2 /info.php "$legit"
    ips 127.33 10 2 /app/ok.html "$legit"
  )
  wait_events "$LOAD_TOTAL"
  wait_settled
  wait_minute_written

  local top
  top=$(api "/api/top?dim=path&limit=100&from=$(($(date +%s) - 600))")
  check_eq "top: /wp-login.php ok, fail" "0 40" \
    "$(jq -r '.entries[] | select(.key == "/wp-login.php") | "\(.ok) \(.fail)"' <<< "$top")"
  check_eq "top: / ok, fail" "50 0" "$(jq -r '.entries[] | select(.key == "/") | "\(.ok) \(.fail)"' <<< "$top")"
  check_eq "top: ip without ok and fail" "null" \
    "$(api "/api/top?dim=ip&from=$(($(date +%s) - 600))" | jq -r '.entries[0].ok')"

  local sug
  sug=$(suggestions 1)
  info "suggestions:"
  jq -r '.suggestions[] | "      \(.confidence) \(.directive) (\(.count) requests, \(.addresses) addresses)"' <<< "$sug"
  check_eq 'directories merged: ^/wp-(admin|includes)/' 1 "$(has_pattern "$sug" '^/wp-(admin|includes)/')"
  check_eq 'hidden segments: /\.(env|git)(/|$|\?)' 1 "$(has_pattern "$sug" '/\.(env|git)(/|$|\?)')"
  check_eq 'exact path: ^/wp-login\.php($|\?)' 1 "$(has_pattern "$sug" '^/wp-login\.php($|\?)')"
  check_eq "no extension rule (/info.php succeeded)" 0 "$(has_pattern "$sug" '\.php($|\?)')"
  check_eq "no directory rule ^/app/ (/app/ok.html succeeded)" 0 "$(has_pattern "$sug" '^/app/')"
  check_eq "exact path under /app/" 1 "$(has_pattern "$sug" '^/app/missing1($|\?)')"
  check_eq 'product: ^python-requests([/ ;(]|$)' 1 "$(has_pattern "$sug" '^python-requests([/ ;(]|$)')"
  check_eq "no rule for / or the browser" 0 \
    "$(jq '[.suggestions[] | select(.pattern == "^/($|\\?)" or (.type == "ua" and (.pattern | test("Firefox"))))] | length' <<< "$sug")"
  check_eq "no suggestion with ok > 0" 0 "$(jq '[.suggestions[] | select(.ok > 0)] | length' <<< "$sug")"
  local addr
  addr=$(jq '[.suggestions[] | select(.pattern == "^/wp-login\\.php($|\\?)") | .addresses][0] // 0' <<< "$sug")
  check_true "addresses of /wp-login.php about 20" "$((addr >= 15 && addr <= 25))" "$addr"

  local cli
  cli=$("$STATD" -c "$STATD_CONF" --suggest --days 1)
  check_true "CLI prints the rule with Apache quoting" \
    "$(grep -qxF 'RepudiatorURIReputation "^/wp-login\\.php($|\\?)" -1000.0' <<< "$cli" && echo 1 || echo 0)" \
    "$(grep -c '^Repudiator' <<< "$cli") rules"

  # The suggested rules in Apache: they must parse and match like the counter check expects
  grep '^Repudiator' <<< "$cli" > "$SUGGEST_CONF"
  if httpd -t > /tmp/stats-test-httpd.log 2>&1; then pass "httpd -t with the suggested rules"; else
    fail "httpd -t with the suggested rules: $(tail -3 /tmp/stats-test-httpd.log)"
  fi
  httpd -k graceful > /dev/null 2>&1
  sleep 2
  check_eq "new address, /wp-login.php?x=1 blocked" 403 "$(status_from 127.34.0.1 '/wp-login.php?x=1')"
  check_eq "new address, /wp-admin/upgrade.php blocked" 403 "$(status_from 127.34.0.2 /wp-admin/upgrade.php)"
  check_eq "new address, /.git/HEAD blocked" 403 "$(status_from 127.34.0.3 /.git/HEAD)"
  check_eq "new address, python-requests/2.32.0 blocked" 403 "$(status_from 127.34.0.4 / python-requests/2.32.0)"
  check_eq "new address, /info.php not blocked" 200 "$(status_from 127.34.0.5 /info.php "$legit")"
  check_eq "new address, /app/ok.html not blocked" 200 "$(status_from 127.34.0.6 /app/ok.html "$legit")"
  rm -f "$SUGGEST_CONF" /var/www/html/info.php
  rm -rf /var/www/html/app
  httpd -k graceful > /dev/null 2>&1
  check_statd_log_clean
}

test_ST-33() {
  STATD_EXTRA=$'SuggestMinHours 3\nSuggestMinCount 50\nSuggestMinAddresses 5' reset_all
  # 12 complete hours of top list rows (high confidence needs 4 x SuggestMinHours); X'01..' (all 32 registers 1)
  # estimates about 45 addresses, X'01 00..' 1
  local many one
  many="X'$(printf '01%.0s' $(seq 32))'"
  one="X'01$(printf '00%.0s' $(seq 31))'"
  sql "WITH RECURSIVE h(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM h WHERE n < 12),
         r(dim, key, count, acted, ok, fail, ips) AS (VALUES
           ('asn', '64496', 100, 60, 0, 38, $many),
           ('asn', '64497', 1000, 10, 900, 90, $many),
           ('path', '/blocked-mostly', 30, 29, 0, 1, $many),
           ('path', '/single-address', 30, 0, 0, 30, $one),
           ('path', '/few-requests', 4, 0, 0, 4, $many),
           ('path', '/sometimes-ok', 30, 0, 1, 29, $many),
           ('path', '/raw-ok', 30, 0, 0, 30, $many),
           ('ua', 'scanner/1.0', 30, 0, 0, 30, $many))
       INSERT INTO top_hour (time, dim, key, count, acted, error, ok, fail, ips)
       SELECT strftime('%s', 'now') / 3600 * 3600 - n * 3600, dim, key, count, acted, 0, ok, fail, ips FROM h, r"
  # A successful raw event: the counter check also reads the raw events (full URI with query string)
  sql "INSERT INTO events (time, node, kind, state, uri, status)
       VALUES ((strftime('%s', 'now') - 7200) * 1000000, '$NODE', 'request', 'OK', '/raw-ok?page=2', 200)"
  local sug
  sug=$(suggestions)
  info "suggestions:"
  jq -r '.suggestions[] | "      \(.confidence) \(.directive) covered=\(.covered)"' <<< "$sug"
  check_eq "ASN 64496: medium (never high), -400" "RepudiatorASNReputation 64496 -400.0 medium" \
    "$(jq -r '.suggestions[] | select(.type == "asn") | "\(.directive) \(.confidence)"' <<< "$sug")"
  check_eq "/blocked-mostly covered" true \
    "$(jq -r '.suggestions[] | select(.pattern == "^/blocked-mostly($|\\?)") | .covered' <<< "$sug")"
  check_eq "UA scanner/1.0 exact, high" '^scanner/1\.0$ high' \
    "$(jq -r '.suggestions[] | select(.type == "ua") | "\(.pattern) \(.confidence)"' <<< "$sug")"
  check_eq "not suggested: one address, few requests, sometimes ok" 0 \
    "$(jq '[.suggestions[] | select(.pattern | test("single|few|sometimes"))] | length' <<< "$sug")"
  check_eq "/raw-ok dropped by the raw events" "0 1" \
    "$(jq -r '"\([.suggestions[] | select(.pattern | test("raw-ok"))] | length) \(.dropped)"' <<< "$sug")"
  check_eq "checked: keys and raw events" "1 1" "$(jq -r '"\(.checked.keys) \(.checked.raw)"' <<< "$sug")"
  check_eq "days=0" 400 "$(api_status '/api/suggestions?days=0')"
  check_eq "days=91 (HourRetention 90)" 400 "$(api_status '/api/suggestions?days=91')"
  "$STATD" -c "$STATD_CONF" --suggest --days 91 > /dev/null 2>&1
  check_eq "CLI --days 91" 2 "$?"
  check_true "CLI --show-handled: covered rules commented out" \
    "$("$STATD" -c "$STATD_CONF" --suggest --show-handled \
      | grep -qxF '# RepudiatorURIReputation "^/blocked-mostly($|\\?)" -1000.0' && echo 1 || echo 0)" "covered section"
  check_statd_log_clean
}

test_ST-37() {
  STATD_EXTRA=$'SuggestMinHours 3\nSuggestMinCount 50\nSuggestMinAddresses 5\nSuggestIgnore ua ^ignored-bot/\nSuggestIgnore asn ^64499$' \
    reset_all
  local many
  many="X'$(printf '01%.0s' $(seq 32))'"
  sql "WITH RECURSIVE h(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM h WHERE n < 12),
         r(dim, key, count, acted, ok, fail, ips) AS (VALUES
           ('path', '/rep-pow-challenge', 30, 30, 0, 0, $many),
           ('path', '/scanned', 30, 0, 0, 30, $many),
           ('path', '/handled', 30, 30, 0, 0, $many),
           ('ua', 'ignored-bot/2.0', 30, 0, 0, 30, $many),
           ('asn', '64499', 100, 100, 0, 0, $many),
           ('asn', '64498', 100, 100, 0, 0, $many))
       INSERT INTO top_hour (time, dim, key, count, acted, error, ok, fail, ips)
       SELECT strftime('%s', 'now') / 3600 * 3600 - n * 3600, dim, key, count, acted, 0, ok, fail, ips FROM h, r"
  local sug cli all
  sug=$(suggestions)
  info "suggestions:"
  jq -r '.suggestions[] | "      \(.confidence) \(.directive) covered=\(.covered)"' <<< "$sug"
  check_eq "ignored: challenge URI, UA, ASN" 3 "$(jq '.ignored' <<< "$sug")"
  check_eq "JSON: /scanned, /handled and ASN 64498, nothing ignored" \
    '64498 ^/handled($|\?) ^/scanned($|\?)' "$(jq -r '[.suggestions[].pattern] | sort | join(" ")' <<< "$sug")"
  cli=$("$STATD" -c "$STATD_CONF" --suggest --days 1)
  all=$("$STATD" -c "$STATD_CONF" --suggest --days 1 --show-handled)
  check_true "CLI: 1 day" "$(grep -qF ' UTC (1 day)' <<< "$cli" && echo 1 || echo 0)" "$(head -1 <<< "$cli")"
  check_true "CLI: ignored keys counted" \
    "$(grep -qxF '# 3 keys ignored because of SuggestIgnore.' <<< "$cli" && echo 1 || echo 0)" "header"
  check_true "CLI: /scanned suggested" \
    "$(grep -qF 'RepudiatorURIReputation "^/scanned($|\\?)"' <<< "$cli" && echo 1 || echo 0)" "exact rule"
  check_eq "CLI: handled rules not listed" 0 "$(grep -c 'handled(\|64498' <<< "$cli")"
  check_true "CLI: handled rules counted" "$(grep -qF '1 path, 0 User-Agents, 1 ASN;' <<< "$cli" && echo 1 || echo 0)" \
    "$(tail -1 <<< "$cli")"
  check_eq "CLI --show-handled: both listed commented out" 2 \
    "$(grep -cE '^# Repudiator(URIReputation "\^/handled|ASNReputation 64498 )' <<< "$all")"
  check_eq "CLI: challenge URI nowhere" 0 "$(grep -c 'rep-pow-challenge' <<< "$all")"
  check_statd_log_clean
}

test_ST-34() {
  reset_all
  stop_statd
  rm -f "$DB" "$DB-wal" "$DB-shm"
  # The top lists as version 1.31.0 created them
  sql "CREATE TABLE top_minute (time INTEGER NOT NULL, dim TEXT NOT NULL, key TEXT NOT NULL, count REAL NOT NULL,
         acted REAL NOT NULL, error REAL NOT NULL, PRIMARY KEY (time, dim, key)) WITHOUT ROWID;
       CREATE TABLE top_hour (time INTEGER NOT NULL, dim TEXT NOT NULL, key TEXT NOT NULL, count REAL NOT NULL,
         acted REAL NOT NULL, error REAL NOT NULL, PRIMARY KEY (time, dim, key)) WITHOUT ROWID;
       INSERT INTO top_hour VALUES (strftime('%s', 'now') / 3600 * 3600 - 3600, 'path', '/old', 10, 1, 0);
       PRAGMA user_version = 2;"
  : > "$STATD_LOG"
  start_statd
  sleep 1
  check_eq "log: columns added" 6 "$(grep -c 'added the column' "$STATD_LOG")"
  test_ST-21
  check_eq "old row kept, ok and fail 0" "/old|10.0|0.0|0.0" \
    "$(sql "SELECT key, count, ok, fail FROM top_hour WHERE key = '/old'")"
  check_eq "top with the old row" "/old" \
    "$(api "/api/top?dim=path&step=hour&from=$(($(date +%s) - 86400))" | jq -r '.entries[0].key')"
  stop_statd
  : > "$STATD_LOG"
  start_statd
  sleep 1
  check_eq "second start: nothing to add" 0 "$(grep -c 'added the column' "$STATD_LOG")"
  check_statd_log_clean
}

# --------------------------------------------------------------------------------------------------------------------

cmd_summary() {
  title "Database $DB"
  sql "SELECT 'schema version', (SELECT user_version FROM pragma_user_version)"
  sql "SELECT 'raw events', count(*) FROM events"
  show_states
  info "nodes (name, seq, batches, events, rejected, last seen):"
  sql "SELECT name, seq, batches, events, rejected, datetime(last_seen / 1000000, 'unixepoch') FROM nodes" \
    | sed 's/^/      /'
  info "export: $(export_json)"
}

cmd_list() {
  for t in $(printf '%s\n' "${!TESTS[@]}" | sort -V); do printf '%-6s %s\n' "$t" "${TESTS[$t]}"; done
}

cmd_run() {
  [[ $# -gt 0 ]] || die "which test? (list shows them)"
  local list=("$@")
  [[ $1 == all ]] && mapfile -t list < <(printf '%s\n' "${!TESTS[@]}" | grep -v -e ST-18 -e ST-21 | sort -V)
  command -v curl > /dev/null || die "curl missing"
  for t in "${list[@]}"; do
    t=${t^^}
    [[ -n ${TESTS[$t]:-} ]] || die "unknown test $t"
    title "$t: ${TESTS[$t]}"
    "test_$t"
  done
  title "Result: $PASSED passed, $FAILED failed"
  [[ $FAILED == 0 ]]
}

case "${1:-}" in
  setup) cmd_setup ;;
  build) cmd_build ;;
  list) cmd_list ;;
  run) shift; cmd_run "$@" ;;
  reset) reset_all; info "clean state, configuration: $MOD_CONF, $STATD_CONF" ;;
  summary) cmd_summary ;;
  *) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
