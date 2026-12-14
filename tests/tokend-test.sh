#!/bin/bash
# Tests of repudiator-tokend and of the revocation list in the module, in a Rocky Linux container (run as root).
#
# Every test starts from a clean state: repudiator-tokend is stopped, its database and the mails are deleted and it is
# started again. The mails go to a sendmail stub ($WORK/mails), the quotas are read from a stub of the statd API
# (answer in $WORK/answer.json). tokend is built with short maintenance intervals (quotas and reminders every 2
# seconds). The RV tests start httpd with the module from the working tree (RepudiatorTokenRevokeURL).
#
#   tests/tokend-test.sh setup        install packages, build module and tokend (once)
#   tests/tokend-test.sh build        build module and tokend again
#   tests/tokend-test.sh list         list the tests
#   tests/tokend-test.sh run TS-11    run tests (several possible, or "all")
#   tests/tokend-test.sh reset        stop tokend, httpd and the stubs, delete the state
#
# Overrides as environment variables, e.g. REPO=/src/mod_repudiator tests/tokend-test.sh run all

set -u

REPO=${REPO:-/root/mod_repudiator}
WORK=/tmp/tokend-test
TOKEND=$WORK/repudiator-tokend
CONF=$WORK/tokend.conf
DB=$WORK/tokend.db
MAILS=$WORK/mails
LOG=$WORK/tokend.log
SECRET_FILE=/etc/repudiator-tokend-test.secret
API=http://127.0.0.1:9610/api
REVOKE_URL=http://127.0.0.1:9611/revoked
STATS_PORT=9699
FAKE_PORT=9612
MOD_CONF=/etc/httpd/conf.d/mod_repudiator.conf
MOD_CONF_BACKUP=/root/mod_repudiator.conf.before-tokend-test
TOK_LOG=/var/log/httpd/tokend_test_log
REVOKE_CACHE=/var/lib/mod_repudiator/revoked-url.txt
JSON='Content-Type: application/json'
ADMIN='X-Remote-User: tester'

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

# check_has what needle haystack
check_has() {
  if [[ "$3" == *"$2"* ]]; then pass "$1"; else fail "$1: '$2' not in: $3"; fi
}

sql() { sqlite3 -batch "$DB" "$@"; }

# --------------------------------------------------------------------------------------------------------------------
# Setup and build
# --------------------------------------------------------------------------------------------------------------------

cmd_build() {
  title "Build"
  cd "$REPO" || die "$REPO not found (set REPO)"
  apxs -ic -DPCRE2 -lmaxminddb -lpcre2-8 src/mod_repudiator.c > /tmp/tokend-test-build.log 2>&1 \
    || { tail -20 /tmp/tokend-test-build.log; die "module build failed (log: /tmp/tokend-test-build.log)"; }
  info "module installed"
  make -B -C tokend > /tmp/tokend-test-make.log 2>&1 || { tail -20 /tmp/tokend-test-make.log; die "tokend build failed"; }
  grep -i "warning" /tmp/tokend-test-make.log | sed 's/^/   /'
  mkdir -p "$WORK"
  # shellcheck disable=SC2046
  cc $(pkg-config --cflags apr-1 sqlite3 libmicrohttpd) -std=gnu11 -O2 -g -DTOKEND_VERSION='"test"' \
    -DQUOTA_INTERVAL=2 -DQUOTA_FIRST_DELAY=1 -DREMINDER_INTERVAL=2 -DREMINDER_FIRST_DELAY=1 \
    -o "$TOKEND" tokend/repudiator-tokend.c $(pkg-config --libs apr-1 sqlite3 libmicrohttpd) \
    || die "tokend test build failed"
  info "tokend built: tokend/repudiator-tokend, with short intervals: $TOKEND"
}

cmd_setup() {
  title "Setup"
  dnf -y install epel-release > /dev/null
  crb enable > /dev/null 2>&1 || dnf config-manager --set-enabled powertools > /dev/null 2>&1
  dnf -y install gcc make httpd-devel httpd libmaxminddb-devel pcre2-devel redhat-rpm-config procps-ng sqlite \
    sqlite-devel apr-devel libmicrohttpd-devel python3 > /dev/null || die "dnf failed"
  if [[ ! -s $SECRET_FILE ]]; then
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$SECRET_FILE"
    chmod 600 "$SECRET_FILE"
  fi
  [[ -f /var/www/html/index.html ]] || echo "tokend test" > /var/www/html/index.html
  if [[ -f $MOD_CONF && ! -f $MOD_CONF_BACKUP ]]; then
    cp "$MOD_CONF" "$MOD_CONF_BACKUP"
    info "previous $MOD_CONF saved as $MOD_CONF_BACKUP"
  fi
  cmd_build
}

# --------------------------------------------------------------------------------------------------------------------
# tokend, stubs and httpd
# --------------------------------------------------------------------------------------------------------------------

secret() { [[ -s $SECRET_FILE ]] || die "no secret, run setup first"; cat "$SECRET_FILE"; }

write_stubs() {
  mkdir -p "$MAILS"
  printf '#!/bin/sh\ncat > %s/$(date +%%s%%N).eml\n' "$MAILS" > "$WORK/sendmail"
  chmod 755 "$WORK/sendmail"
  cat > "$WORK/fakestatd.py" <<'EOF'
# Answers every GET with the file given (the series of /api/timeseries)
import http.server, sys
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            body, code = open(sys.argv[1], 'rb').read(), 200
        except OSError:
            body, code = b'{}', 500
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
http.server.HTTPServer(('127.0.0.1', int(sys.argv[2])), Handler).serve_forever()
EOF
}

write_config() {
  cat > "$CONF" <<EOF
# Written by tests/tokend-test.sh
ApiListen 127.0.0.1:9610
RevokeListen 127.0.0.1:9611
Database $DB
TokenSecret k1 $(secret)
PublicUrl https://tokens.example.org/tokens/
MailFrom tokens@example.org
AdminMail admin@example.org
Sendmail $WORK/sendmail
MailTemplates $REPO/conf/tokend-mail
StatsApi http://127.0.0.1:$STATS_PORT
EOF
}

# stop_pid name: stops the process of $WORK/<name>.pid
stop_pid() {
  local f=$WORK/$1.pid
  [[ -s $f ]] || return 0
  local pid
  pid=$(cat "$f")
  if kill "$pid" 2> /dev/null; then
    for _ in $(seq 50); do kill -0 "$pid" 2> /dev/null || break; sleep 0.1; done
  fi
  rm -f "$f"
}

start_tokend() {
  [[ -x $TOKEND ]] || die "$TOKEND missing, run build"
  "$TOKEND" -c "$CONF" >> "$LOG" 2>&1 &
  echo $! > "$WORK/tokend.pid"
  for _ in $(seq 30); do curl -s -o /dev/null "$API/status" && return 0; sleep 0.1; done
  tail -5 "$LOG"
  die "tokend did not start"
}

start_fake_statd() {
  stop_pid fakestatd
  python3 "$WORK/fakestatd.py" "$WORK/answer.json" "$STATS_PORT" > /dev/null 2>&1 &
  echo $! > "$WORK/fakestatd.pid"
  sleep 0.5
}

# answer id:count ...: statd answer with the requests of today (UTC) per token
answer() {
  python3 - "$@" > "$WORK/answer.json" <<'EOF'
import json, sys, time
now = int(time.time())
day = now - now % 86400
series = [{"key": a.split(":")[0], "points": [[day, float(a.split(":")[1]), 1, 0, 0]]} for a in sys.argv[1:]]
print(json.dumps({"series": series}))
EOF
}

# Clean state: tokend with a new database, no mails
reset_tokend() {
  stop_pid tokend
  stop_pid fakestatd
  mkdir -p "$WORK"
  rm -f "$DB" "$DB-wal" "$DB-shm" "$LOG"
  rm -rf "$MAILS"
  write_stubs
  write_config
  answer
  start_fake_statd
  start_tokend
}

stop_httpd() {
  pgrep -x httpd > /dev/null || return 0
  httpd -k stop 2> /dev/null
  for _ in $(seq 75); do pgrep -x httpd > /dev/null || return 0; sleep 0.2; done
  pkill -9 -x httpd
  sleep 0.5
}

# write_mod_config url: the module with the revocation list of url
write_mod_config() {
  if [[ -f $MOD_CONF && ! -f $MOD_CONF_BACKUP ]]; then
    cp "$MOD_CONF" "$MOD_CONF_BACKUP"
  fi
  cat > "$MOD_CONF" <<EOF
# Written by tests/tokend-test.sh, the previous file is $MOD_CONF_BACKUP
LoadModule repudiator_module modules/mod_repudiator.so

<IfModule mod_repudiator.c>
    LogFormat "%h %>s tok=%{REPUDIATOR_TOKEN_ID}e" tokend_test
    CustomLog $TOK_LOG tokend_test
    RepudiatorEnabled               true
    RepudiatorTokenSecret           k1 $(secret)
    RepudiatorTokenRevokeURL        $1
</IfModule>
EOF
}

# restart_httpd [seconds to wait]: with an empty error log and without the cache of an earlier run
restart_httpd() {
  stop_httpd
  : > /var/log/httpd/error_log
  mkdir -p "$(dirname "$REVOKE_CACHE")"
  chown apache: "$(dirname "$REVOKE_CACHE")"
  httpd -t > /tmp/tokend-test-httpd.log 2>&1 || { cat /tmp/tokend-test-httpd.log; die "httpd configuration invalid"; }
  httpd > /tmp/tokend-test-httpd.log 2>&1 || { cat /tmp/tokend-test-httpd.log; die "httpd did not start"; }
  sleep "${1:-1.5}"
}

# tokid token: the token id the module accepted for a request with token, or "-"
tokid() {
  curl -s -o /dev/null -H "X-Repudiator-Token: $1" http://127.0.0.1/
  sleep 0.2
  tail -1 "$TOK_LOG" | sed 's/.*tok=//'
}

revoke_log() { grep "revocation list" /var/log/httpd/error_log | grep -v started | sed 's/^\[[^]]*\] //'; }

# --------------------------------------------------------------------------------------------------------------------
# Requests and tokens
# --------------------------------------------------------------------------------------------------------------------

# code address: the code of the newest mail to address (confirmation, retrieval or renewal link)
code() {
  local f
  f=$(grep -l "^To: $1\$" "$MAILS"/*.eml 2> /dev/null | sort | tail -1)
  [[ -n $f ]] && grep -o '#\(renew=\)\{0,1\}[A-Za-z0-9_-]\{43\}' "$f" | head -1 | sed 's/^#\(renew=\)\{0,1\}//'
}

# subject address: the subject of the newest mail to address, decoded
subject() {
  local f
  f=$(grep -l "^To: $1\$" "$MAILS"/*.eml 2> /dev/null | sort | tail -1)
  [[ -n $f ]] && python3 -c 'import email.header, sys; print(str(email.header.make_header(email.header.decode_header(sys.argv[1]))))' \
    "$(grep -m1 '^Subject:' "$f" | sed 's/^Subject: //')"
}

mails() { find "$MAILS" -name '*.eml' 2> /dev/null | wc -l; }

# post path json [admin]: answers "<status> <body>"
post() {
  local h=()
  [[ ${3:-} == admin ]] && h=(-H "$ADMIN")
  curl -s -w ' %{http_code}' -H "$JSON" "${h[@]}" -d "$2" "$API/$1" | sed 's/^\(.*\) \([0-9]*\)$/\2 \1/'
}

# request user [lang]: request and confirm for user@example.org
request() {
  post request "{\"name\":\"N\",\"email\":\"$1@example.org\",\"organization\":\"O\",\"purpose\":\"p\",\"lang\":\"${2:-en}\"}" > /dev/null
  post confirm "{\"code\":\"$(code "$1@example.org")\"}" > /dev/null
}

request_id() { sql "SELECT max(id) FROM requests WHERE email = '$1@example.org'"; }
token_row() { sql "SELECT id FROM tokens WHERE token_id = '$1'"; }

# issue id [days] [extra json fields]: request, approve and retrieve the token id for id@example.org; prints the token
issue() {
  request "$1"
  post admin/approve "{\"request\":$(request_id "$1"),\"id\":\"$1\",\"exp\":$(( $(date +%s) + ${2:-30} * 86400 ))${3:+,$3}}" admin > /dev/null
  post retrieve "{\"code\":\"$(code "$1@example.org")\"}" | sed 's/.*"token": "\([^"]*\)".*/\1/'
}

# --------------------------------------------------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------------------------------------------------

declare -A TESTS=(
  [TS-4]="status, unknown path, wrong method"
  [TS-5]="request: row unconfirmed, confirmation mail"
  [TS-8]="confirmation: pending, admin mail, code used once"
  [TS-10]="admin API without login or without JSON"
  [TS-11]="approve and reject with mails"
  [TS-12]="retrieval once, token equal to -g"
  [TS-13]="renew, new retrieval link, revoke with mail"
  [RV-1]="revocation list: format, other path, other method"
  [RV-2]="module fetches the list at the start, cache, tokens valid"
  [RV-3]="revoked token refused by all processes within 60 + 10 s"
  [RV-4]="tokend stopped, httpd restarted: revocation kept"
  [RV-5]="forged lists refused"
  [RV-6]="newer valid list applied"
  [QU-3]="over the quota: suspended until midnight, mail once"
  [QU-6]="suspension ends with the period and with a new quota"
  [RM-1]="reminder for a retrieved token close to its expiry, once"
)

test_TS-4() {
  reset_tokend
  check_has "status" '"version": "test"' "$(curl -s "$API/status")"
  check_eq "unknown path" 404 "$(curl -s -o /dev/null -w '%{http_code}' "$API/nothing")"
  check_eq "POST on status" 405 "$(curl -s -o /dev/null -w '%{http_code}' -H "$JSON" -d '{}' "$API/status")"
}

test_TS-5() {
  reset_tokend
  check_eq "request" '200 {"status": "sent"}' \
    "$(post request '{"name":"Jörg","email":"Joerg@Example.org","organization":"O","purpose":"p","lang":"de"}')"
  check_eq "row" "unconfirmed|joerg@example.org" "$(sql "SELECT status, email FROM requests")"
  check_eq "confirmation code" 43 "$(code joerg@example.org | tr -d '\n' | wc -c)"
  check_has "German mail" "Bitte" "$(subject joerg@example.org)"
}

test_TS-8() {
  reset_tokend
  post request '{"name":"N","email":"a@example.org","organization":"O","purpose":"p","lang":"en"}' > /dev/null
  local c
  c=$(code a@example.org)
  check_eq "confirm" '200 {"status": "confirmed"}' "$(post confirm "{\"code\":\"$c\"}")"
  check_eq "status" pending "$(sql "SELECT status FROM requests")"
  check_has "admin mail" "request" "$(subject admin@example.org)"
  check_eq "code again" 404 "$(post confirm "{\"code\":\"$c\"}" | cut -d' ' -f1)"
}

test_TS-10() {
  reset_tokend
  check_eq "without login" 403 "$(curl -s -o /dev/null -w '%{http_code}' "$API/admin/requests")"
  check_eq "with login" 200 "$(curl -s -o /dev/null -w '%{http_code}' -H "$ADMIN" "$API/admin/requests")"
  check_eq "POST without JSON" 415 \
    "$(curl -s -o /dev/null -w '%{http_code}' -H "$ADMIN" -d '{"request":1}' "$API/admin/reject")"
}

test_TS-11() {
  reset_tokend
  request a
  local exp=$(( $(date +%s) + 86400 ))
  check_eq "approve" "200" "$(post admin/approve "{\"request\":$(request_id a),\"id\":\"partner-a\",\"exp\":$exp}" admin | cut -d' ' -f1)"
  check_eq "token" "issued|tester" "$(sql "SELECT status, created_by FROM tokens")"
  check_eq "retrieval code" 43 "$(code a@example.org | tr -d '\n' | wc -c)"
  check_eq "same id again" 409 "$(post admin/approve "{\"request\":$(request_id a),\"id\":\"partner-a\",\"exp\":$exp}" admin | cut -d' ' -f1)"
  request b
  check_eq "reject" 200 "$(post admin/reject "{\"request\":$(request_id b),\"reason\":\"no purpose given\"}" admin | cut -d' ' -f1)"
  check_has "reason in the mail" "no purpose given" "$(cat "$(grep -l '^To: b@example.org$' "$MAILS"/*.eml | sort | tail -1)")"
}

test_TS-12() {
  reset_tokend
  request a
  local exp=$(( $(date +%s) + 86400 ))
  post admin/approve "{\"request\":$(request_id a),\"id\":\"partner-a\",\"exp\":$exp,\"rate\":5}" admin > /dev/null
  local c token
  c=$(code a@example.org)
  token=$(post retrieve "{\"code\":\"$c\"}" | sed 's/.*"token": "\([^"]*\)".*/\1/')
  check_eq "token equal to -g" "$("$TOKEND" -c "$CONF" -g id=partner-a exp=$exp rate=5)" "$token"
  check_eq "status" delivered "$(sql "SELECT status FROM tokens")"
  check_eq "retrieval again" 404 "$(post retrieve "{\"code\":\"$c\"}" | cut -d' ' -f1)"
}

test_TS-13() {
  reset_tokend
  issue partner-a > /dev/null
  check_eq "renew" 200 "$(post admin/renew "{\"token\":$(token_row partner-a),\"exp\":$(( $(date +%s) + 172800 ))}" admin | cut -d' ' -f1)"
  check_eq "successor" "partner-a.2" "$(sql "SELECT token_id FROM tokens WHERE replaces IS NOT NULL")"
  local first
  first=$(code partner-a@example.org)
  post admin/link "{\"token\":$(token_row partner-a.2)}" admin > /dev/null
  check_eq "old link after a new one" 404 "$(post retrieve "{\"code\":\"$first\"}" | cut -d' ' -f1)"
  post retrieve "{\"code\":\"$(code partner-a@example.org)\"}" > /dev/null
  check_eq "predecessor revoked at the retrieval" "revoked" "$(sql "SELECT status FROM tokens WHERE token_id = 'partner-a'")"
  check_eq "revoke with mail" '200 {"status": "revoked", "mailed": true}' \
    "$(post admin/revoke "{\"token\":$(token_row partner-a.2),\"notify\":true,\"reason\":\"test\"}" admin)"
  check_has "revocation mail" "revoked" "$(subject partner-a@example.org)"
}

test_RV-1() {
  reset_tokend
  issue partner-a > /dev/null
  post admin/revoke "{\"token\":$(token_row partner-a),\"notify\":false}" admin > /dev/null
  local list
  list=$(curl -s "$REVOKE_URL")
  check_has "header" "# repudiator-tokend revoked tokens" "$list"
  check_eq "ids" "partner-a" "$(grep -v '^#' <<< "$list")"
  check_eq "signature" 1 "$(grep -c '^#mac [0-9a-f]\{64\}$' <<< "$list")"
  check_eq "other path" 404 "$(curl -s -o /dev/null -w '%{http_code}' "${REVOKE_URL%/revoked}/x")"
  check_eq "POST" 405 "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$REVOKE_URL")"
}

# Tokens partner-a and partner-b, httpd with the list of tokend
rv_setup() {
  reset_tokend
  TA=$(issue partner-a)
  TB=$(issue partner-b)
  rm -f "$REVOKE_CACHE"
  write_mod_config "$REVOKE_URL"
  restart_httpd
}

test_RV-2() {
  rv_setup
  check_eq "partner-a valid" partner-a "$(tokid "$TA")"
  check_eq "partner-b valid" partner-b "$(tokid "$TB")"
  check_eq "cache owned by apache" apache "$(stat -c %U "$REVOKE_CACHE" 2> /dev/null)"
  check_has "fetched at the start" "updated, 0 token ids" "$(revoke_log)"
}

test_RV-3() {
  rv_setup
  post admin/revoke "{\"token\":$(token_row partner-a),\"notify\":false}" admin > /dev/null
  local start elapsed refused=0
  start=$(date +%s)
  while [[ $(tokid "$TA") == partner-a && $(( $(date +%s) - start )) -lt 100 ]]; do sleep 2; done
  elapsed=$(( $(date +%s) - start ))
  # The other processes check the cache every 10 s: all of them refuse it 10 s after the first one
  sleep 11
  for _ in $(seq 8); do [[ $(tokid "$TA") == - ]] && refused=$((refused + 1)); done
  check_eq "partner-a refused by all processes (first after ${elapsed} s)" 8 "$refused"
  check_eq "partner-b valid" partner-b "$(tokid "$TB")"
}

test_RV-4() {
  rv_setup
  post admin/revoke "{\"token\":$(token_row partner-a),\"notify\":false}" admin > /dev/null
  # A restart fetches the list at once
  restart_httpd
  check_eq "partner-a refused" - "$(tokid "$TA")"
  stop_pid tokend
  restart_httpd
  check_eq "partner-a still refused (cache)" - "$(tokid "$TA")"
  check_eq "partner-b valid" partner-b "$(tokid "$TB")"
  check_has "error logged" "revocation list" "$(revoke_log)"
}

# sign time kid secret id...: a revocation list
sign() {
  python3 - "$@" <<'EOF'
import hashlib, hmac, sys
t, kid, secret, ids = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
body = "# test\n#time %s\n#kid %s\n%s" % (t, kid, "".join(i + "\n" for i in ids))
print(body + "#mac " + hmac.new(secret.encode(), ("revoke|" + body).encode(), hashlib.sha256).hexdigest())
EOF
}

# Lists from a file server on FAKE_PORT; partner-a is revoked in the cache before
rv_fake_setup() {
  rv_setup
  post admin/revoke "{\"token\":$(token_row partner-a),\"notify\":false}" admin > /dev/null
  restart_httpd
  stop_pid fake
  mkdir -p "$WORK/fake"
  (cd "$WORK/fake" && exec python3 -m http.server "$FAKE_PORT" --bind 127.0.0.1 > /dev/null 2>&1) &
  echo $! > "$WORK/fake.pid"
  sleep 0.5
  write_mod_config "http://127.0.0.1:$FAKE_PORT/list.txt"
}

# try what expected-log: restarts httpd with the list in $WORK/fake/list.txt, the cache must stay in force
try_list() {
  : > /var/log/httpd/error_log
  stop_httpd
  httpd > /dev/null 2>&1
  sleep 2
  local msg
  msg=$(revoke_log | head -1)
  if [[ $msg == *"$2"* && $(tokid "$TA") == - && $(tokid "$TB") == partner-b ]]; then
    pass "$1: $msg"
  else
    fail "$1: $msg, partner-a $(tokid "$TA"), partner-b $(tokid "$TB")"
  fi
}

test_RV-5() {
  rv_fake_setup
  local now s
  now=$(date +%s)
  s=$(secret)
  sign "$now" k1 0000000000000000000000000000000000 partner-b > "$WORK/fake/list.txt"
  try_list "wrong secret" "wrong signature"
  sign "$now" k9 "$s" partner-b > "$WORK/fake/list.txt"
  try_list "unknown key id" "key id 'k9'"
  sign $(( now - 3600 )) k1 "$s" > "$WORK/fake/list.txt"
  try_list "older list" "older than"
  sign $(( now + 3600 )) k1 "$s" > "$WORK/fake/list.txt"
  try_list "list from the future" "future"
  sign "$now" k1 "$s" partner-a | sed 's/^partner-a$/partner-b/' > "$WORK/fake/list.txt"
  try_list "changed id" "wrong signature"
  printf 'partner-b\n' > "$WORK/fake/list.txt"
  try_list "unsigned" "no signature"
  stop_pid fake
}

test_RV-6() {
  rv_fake_setup
  sign $(( $(date +%s) + 10 )) k1 "$(secret)" partner-b > "$WORK/fake/list.txt"
  restart_httpd 2
  check_eq "partner-a valid again" partner-a "$(tokid "$TA")"
  check_eq "partner-b refused" - "$(tokid "$TB")"
  stop_pid fake
}

# wait_sql query expected [seconds]: waits until query answers expected
wait_sql() {
  for _ in $(seq $(( ${3:-10} * 5 ))); do [[ $(sql "$1") == "$2" ]] && return 0; sleep 0.2; done
  return 1
}

test_QU-3() {
  reset_tokend
  issue qd 30 '"quota":100,"quotaPeriod":"day"' > /dev/null
  local now midnight
  now=$(date +%s)
  midnight=$(( now - now % 86400 + 86400 ))
  answer qd:150
  wait_sql "SELECT suspended_until IS NOT NULL FROM tokens" 1
  check_eq "suspended until midnight, status kept" "$midnight|delivered" "$(sql "SELECT suspended_until, status FROM tokens")"
  check_eq "in the revocation list" qd "$(curl -s "$REVOKE_URL" | grep -v '^#')"
  check_has "mail to the holder" "suspended until" "$(subject qd@example.org)"
  check_has "mail to the admin" "suspended until" "$(subject admin@example.org)"
  local n
  n=$(mails)
  sleep 4
  check_eq "no second mail" "$n" "$(mails)"
}

test_QU-6() {
  reset_tokend
  issue qd 30 '"quota":100,"quotaPeriod":"day"' > /dev/null
  issue qm 30 '"quota":100,"quotaPeriod":"month"' > /dev/null
  answer qd:150 qm:150
  wait_sql "SELECT count(*) FROM tokens WHERE suspended_until IS NOT NULL" 2
  # The day is over: the next count is below the quota
  answer qd:0 qm:150
  sql "UPDATE tokens SET suspended_until = $(( $(date +%s) + 1 )) WHERE token_id = 'qd'"
  wait_sql "SELECT suspended_until IS NULL FROM tokens WHERE token_id = 'qd'" 1
  check_eq "qd resumed" "1|0.0" "$(sql "SELECT suspended_until IS NULL, quota_used FROM tokens WHERE token_id = 'qd'")"
  check_eq "audit resume" 1 "$(sql "SELECT count(*) FROM audit WHERE action = 'resume'")"
  check_eq "revocation list" qm "$(curl -s "$REVOKE_URL" | grep -v '^#')"
  check_eq "new quota for qm" 200 "$(post admin/quota "{\"token\":$(token_row qm),\"quota\":1000,\"quotaPeriod\":\"month\"}" admin | cut -d' ' -f1)"
  check_eq "qm resumed at once" "" "$(curl -s "$REVOKE_URL" | grep -v '^#')"
  sleep 3
  check_eq "qm not suspended again" "" "$(sql "SELECT suspended_until FROM tokens WHERE token_id = 'qm'")"
}

test_RM-1() {
  reset_tokend
  issue soon 10 > /dev/null
  request later
  post admin/approve "{\"request\":$(request_id later),\"id\":\"later\",\"exp\":$(( $(date +%s) + 10 * 86400 ))}" admin > /dev/null
  issue far 20 > /dev/null
  wait_sql "SELECT count(*) FROM tokens WHERE reminded IS NOT NULL" 1
  sleep 3
  check_eq "reminded" "soon" "$(sql "SELECT token_id FROM tokens WHERE reminded IS NOT NULL")"
  check_eq "renewal code" 43 "$(code soon@example.org | tr -d '\n' | wc -c)"
  check_eq "one reminder" 1 "$(grep -l '#renew=' "$MAILS"/*.eml | wc -l)"
}

# --------------------------------------------------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------------------------------------------------

reset_all() {
  stop_pid tokend
  stop_pid fakestatd
  stop_pid fake
  stop_httpd
  rm -f "$DB" "$DB-wal" "$DB-shm" "$REVOKE_CACHE"
  rm -rf "$MAILS"
}

cmd_list() {
  for t in $(printf '%s\n' "${!TESTS[@]}" | sort -V); do printf '%-6s %s\n' "$t" "${TESTS[$t]}"; done
}

cmd_run() {
  [[ $# -gt 0 ]] || die "which test? (list shows them)"
  local list=("$@")
  [[ $1 == all ]] && mapfile -t list < <(printf '%s\n' "${!TESTS[@]}" | sort -V)
  command -v curl > /dev/null || die "curl missing"
  for t in "${list[@]}"; do
    t=${t^^}
    [[ -n ${TESTS[$t]:-} ]] || die "unknown test $t"
    title "$t: ${TESTS[$t]}"
    "test_$t"
  done
  reset_all
  title "Result: $PASSED passed, $FAILED failed"
  [[ $FAILED == 0 ]]
}

case "${1:-}" in
  setup) cmd_setup ;;
  build) cmd_build ;;
  list) cmd_list ;;
  run) shift; cmd_run "$@" ;;
  reset) reset_all; info "stopped, state deleted; the module configuration is $MOD_CONF" ;;
  *) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
