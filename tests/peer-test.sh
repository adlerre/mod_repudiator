#!/bin/bash
# Tests of the peer exchange (RepudiatorPeerMode verdict and counters) in a Rocky Linux container (run as root).
#
# Two httpd instances on one host play the nodes: A on 127.0.0.1:8081 (peer port 7946) and B on 127.0.0.1:8082
# (peer port 7947), each with its own configuration under /etc/httpd-peer-{a,b}. The httpd of the container (port 80)
# is not touched. Every test stops both nodes, writes their configuration anew and starts them again. The load comes
# from 127.x.y.z source addresses (the whole 127.0.0.0/8 network is local on Linux).
#
# Reputation: -1 per request (per IP, or per network/ASN in PC-9 and PC-10), WARN (429) from 200 requests, BLOCK (403)
# from 300, no POW range. A small ASN database (written by setup) puts 127.20.0.0/16 and 127.21.0.0/16 into AS64500;
# other addresses are not in it (network = the address, no ASN). Tokens (PC-13 to PC-15) are signed with the key id
# "test"; /cgi-bin/slow answers after 3 seconds (concurrency). The emergency mode tests (EM-1 to EM-4) use a threshold
# of 60 requests/s and a background load of 40 requests/s per node from 127.30.x.y (A) and 127.31.x.y (B).
#
#   tests/peer-test.sh setup        install packages and build the module (once)
#   tests/peer-test.sh build        build the module again
#   tests/peer-test.sh list         list the tests
#   tests/peer-test.sh run PC-2     run tests (several possible, or "all")
#   tests/peer-test.sh stop         stop both nodes
#
# Overrides as environment variables, e.g. REPO=/src/mod_repudiator tests/peer-test.sh run all

set -u

REPO=${REPO:-/root/mod_repudiator}
SECRET=0123456789abcdef0123456789abcdef-peer-test
LOAD=/tmp/repudiator-peer-load.py
RATE_LOAD=/tmp/repudiator-peer-rate.py
SEND_PACKET=/tmp/repudiator-peer-packet.py
ASN_DB=/etc/httpd-peer-test-asn.mmdb
TOKEN_SECRET=peer-test-token-secret-0123456789abcdef
SLOW_CGI=/var/www/cgi-bin/slow

PASSED=0
FAILED=0

declare -A HTTP_PORT=([a]=8081 [b]=8082)
declare -A PEER_PORT=([a]=7946 [b]=7947)

# --------------------------------------------------------------------------------------------------------------------
# Output and checks
# --------------------------------------------------------------------------------------------------------------------

title() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
info() { printf '   %s\n' "$*"; }
pass() { printf '   \033[32mPASS\033[0m %s\n' "$*"; PASSED=$((PASSED + 1)); }
fail() { printf '   \033[31mFAIL\033[0m %s\n' "$*"; FAILED=$((FAILED + 1)); }
die() { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

# check_true description command...
check_true() {
  if "${@:2}"; then pass "$1"; else fail "$1"; fi
}

# check_range description value min max
check_range() {
  if (($2 >= $3 && $2 <= $4)); then pass "$1: $2 (expected $3 to $4)"; else fail "$1: $2 (expected $3 to $4)"; fi
}

# --------------------------------------------------------------------------------------------------------------------
# Setup and build
# --------------------------------------------------------------------------------------------------------------------

cmd_build() {
  title "Build"
  cd "$REPO" || die "$REPO not found (set REPO)"
  apxs -ic -DPCRE2 -lmaxminddb -lpcre2-8 src/mod_repudiator.c > /tmp/peer-test-build.log 2>&1 \
    || { tail -20 /tmp/peer-test-build.log; die "module build failed (log: /tmp/peer-test-build.log)"; }
  info "module installed"
}

cmd_setup() {
  title "Setup"
  dnf -y install epel-release > /dev/null
  crb enable > /dev/null 2>&1
  dnf -y install gcc httpd-devel httpd libmaxminddb-devel pcre2-devel redhat-rpm-config procps-ng jq python3 \
    python3-pip openssl > /dev/null || die "dnf failed"
  pip3 install -q mmdb-writer netaddr 2> /dev/null || die "pip failed"
  info "packages installed"
  python3 - "$ASN_DB" <<'EOF' || die "ASN database not written"
import sys
from mmdb_writer import MMDBWriter, MmdbU32
from netaddr import IPSet
w = MMDBWriter(ip_version=4, database_type='GeoLite2-ASN')
for net in ('127.20.0.0/16', '127.21.0.0/16'):
    w.insert_network(IPSet([net]), {'autonomous_system_number': MmdbU32(64500),
                                    'autonomous_system_organization': 'peer test'})
w.to_db_file(sys.argv[1])
EOF
  chmod 644 "$ASN_DB"
  info "ASN database $ASN_DB"
  mkdir -p "$(dirname "$SLOW_CGI")"
  printf '#!/bin/sh\nsleep 3\nprintf "Content-Type: text/plain\\r\\n\\r\\nslow\\n"\n' > "$SLOW_CGI"
  chmod 755 "$SLOW_CGI"
  [[ -f /var/www/html/index.html ]] || echo "peer test" > /var/www/html/index.html
  cmd_build
}

# --------------------------------------------------------------------------------------------------------------------
# Nodes
# --------------------------------------------------------------------------------------------------------------------

# write_node a|b: configuration of a node. Variables: MODE_A/MODE_B (verdict|counters), WEIGHT_B, SCAN_TIME, PER_IP,
# PER_NET, PER_ASN, EMERGENCY (RepudiatorEmergencyRate), EMERGENCY_POW (RepudiatorEmergencyPOWAbove), EARLY
# (RepudiatorEarlyReject)
write_node() {
  local n=$1 dir=/etc/httpd-peer-$1 mode weight
  if [[ $n == a ]]; then mode=${MODE_A:-verdict}; weight=1.0; else mode=${MODE_B:-verdict}; weight=${WEIGHT_B:-1.0}; fi
  mkdir -p "$dir" "/run/httpd-peer-$n"
  cat > "$dir/httpd.conf" <<EOF
# Written by tests/peer-test.sh: node ${n^^}
ServerRoot /etc/httpd
ServerName peer-$n.test
Listen 127.0.0.1:${HTTP_PORT[$n]}
Include conf.modules.d/*.conf
User apache
Group apache
PidFile /run/httpd-peer-$n/httpd.pid
DefaultRuntimeDir /run/httpd-peer-$n
ErrorLog /var/log/httpd/peer-${n}_error_log
LogLevel info
CustomLog /var/log/httpd/peer-${n}_access_log "%a %>s %r"
TypesConfig /etc/mime.types
DocumentRoot /var/www/html
<Directory /var/www/html>
    Require all granted
</Directory>
ScriptAlias /cgi-bin/ /var/www/cgi-bin/
<Directory /var/www/cgi-bin>
    Require all granted
</Directory>

LoadModule repudiator_module modules/mod_repudiator.so

<Location /repudiator-stats>
    SetHandler repudiator-stats
    Require local
</Location>

RepudiatorEnabled               true
RepudiatorWarnReputation        -200
RepudiatorBlockReputation       -300
RepudiatorASNDatabase           $ASN_DB
RepudiatorPerIPReputation       ${PER_IP:--1}
RepudiatorPerNetReputation      ${PER_NET:-0}
RepudiatorPerASNReputation      ${PER_ASN:-0}
# No POW range
RepudiatorPOWAboveReputation    -100000
RepudiatorPOWBelowReputation    -100000
RepudiatorPOWCookiePassphrase   peer-test-passphrase
RepudiatorScanTime              ${SCAN_TIME:-60}
RepudiatorWarnHttpReply         429
RepudiatorBlockHttpReply        403

RepudiatorPeerListen            127.0.0.1:${PEER_PORT[$n]}
RepudiatorPeer                  127.0.0.1:${PEER_PORT[a]} 127.0.0.1:${PEER_PORT[b]}
RepudiatorPeerSecret            $SECRET
RepudiatorPeerMode              $mode
RepudiatorPeerWeight            $weight
RepudiatorTokenSecret           test $TOKEN_SECRET
RepudiatorEarlyReject           ${EARLY:-false}
${EMERGENCY:+RepudiatorEmergencyRate         $EMERGENCY}
${EMERGENCY_POW:+RepudiatorEmergencyPOWAbove     $EMERGENCY_POW}
EOF
}

node_running() { [[ -f /run/httpd-peer-$1/httpd.pid ]] && kill -0 "$(cat "/run/httpd-peer-$1/httpd.pid")" 2> /dev/null; }

stop_node() {
  node_running "$1" || return 0
  httpd -f "/etc/httpd-peer-$1/httpd.conf" -k stop 2> /dev/null
  for _ in $(seq 75); do node_running "$1" || return 0; sleep 0.2; done
  kill -9 "$(cat "/run/httpd-peer-$1/httpd.pid")" 2> /dev/null
  sleep 0.5
}

start_node() {
  local conf=/etc/httpd-peer-$1/httpd.conf
  httpd -t -f "$conf" > /tmp/peer-test-httpd.log 2>&1 || { cat /tmp/peer-test-httpd.log; die "node $1: configuration invalid"; }
  httpd -f "$conf" > /tmp/peer-test-httpd.log 2>&1 || { cat /tmp/peer-test-httpd.log; die "node $1: did not start"; }
}

# Clean state: both nodes stopped, logs emptied, configuration written, both started
reset_nodes() {
  stop_node a
  stop_node b
  for n in a b; do
    : > "/var/log/httpd/peer-${n}_error_log"
    : > "/var/log/httpd/peer-${n}_access_log"
    write_node "$n"
  done
  start_node a
  start_node b
  for n in a b; do
    for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:${HTTP_PORT[$n]}/repudiator-stats" && break; sleep 0.2; done
  done
  # The daemons need a moment for their first loop
  sleep 1
}

cmd_stop() {
  stop_node a
  stop_node b
  info "both nodes stopped"
}

# peers a|b: the peers object of the node's statistics handler
peers() { curl -s -H 'Accept: application/x-rep-stats' "http://127.0.0.1:${HTTP_PORT[$1]}/repudiator-stats" | jq -c '.peers'; }
# emergency a|b: the emergency object of the node's statistics handler
emergency() {
  curl -s -H 'Accept: application/x-rep-stats' "http://127.0.0.1:${HTTP_PORT[$1]}/repudiator-stats" | jq -c '.emergency'
}

# --------------------------------------------------------------------------------------------------------------------
# Load
# --------------------------------------------------------------------------------------------------------------------

write_load() {
  cat > "$LOAD" <<'EOF'
#!/usr/bin/env python3
# Usage: load.py port count ip... Sends count GET requests from each source address ip in turn (keep-alive), prints
# the status codes received as JSON, and the number of the first request with each code.
import collections, http.client, json, os, sys
port, n, ips = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3:]
status = collections.Counter()
seq = []
errors = 0
for ip in ips:
    conn = None
    for i in range(n):
        try:
            if conn is None:
                conn = http.client.HTTPConnection('127.0.0.1', port, source_address=(ip, 0), timeout=10)
            headers = {'User-Agent': 'repudiator-peer-test'}
            if os.environ.get('TOKEN'):
                headers['X-Repudiator-Token'] = os.environ['TOKEN']
            conn.request('GET', os.environ.get('URI', '/'), headers=headers)
            r = conn.getresponse()
            r.read()
            status[str(r.status)] += 1
            seq.append(r.status)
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
first = {}
for i, s in enumerate(seq):
    first.setdefault(str(s), i + 1)
print(json.dumps({'status': status, 'first': first, 'errors': errors}))
EOF
}

# load a|b ip count: sets RESULT (JSON)
load() {
  write_load
  RESULT=$(python3 "$LOAD" "${HTTP_PORT[$1]}" "$3" "$2")
  info "node ${1^^}, $2 x $3: $(jq -c '.status' <<< "$RESULT"), first: $(jq -c '.first' <<< "$RESULT")"
}

# load_net a|b prefix n count: count requests from each of the addresses prefix.1 to prefix.n in turn
load_net() {
  write_load
  local ips=()
  for ((k = 1; k <= $3; ++k)); do ips+=("$2.$k"); done
  RESULT=$(python3 "$LOAD" "${HTTP_PORT[$1]}" "$4" "${ips[@]}")
  info "node ${1^^}, $3 addresses $2.x x $4: $(jq -c '.status' <<< "$RESULT"), first: $(jq -c '.first' <<< "$RESULT")"
}

# status code count of the last load
got() { jq ".status[\"$1\"] // 0" <<< "$RESULT"; }
# number of the first request with the status code, 0 if none
first() { jq ".first[\"$1\"] // 0" <<< "$RESULT"; }

# token id [repudiator-token options...]: prints a token signed with the test key
token() {
  local id=$1
  shift
  REPUDIATOR_TOKEN_SECRET=$TOKEN_SECRET sh "$REPO/tools/repudiator-token" -k test -i "$id" -d 1 "$@"
}

# parallel a|b ip n: n concurrent requests to /cgi-bin/slow (3 s each) with $TOKEN, in the background; the status codes
# go to /tmp/peer-test-parallel-<node>
parallel() {
  local node=$1 ip=$2 n=$3 k
  : > "/tmp/peer-test-parallel-$node"
  for ((k = 0; k < n; ++k)); do
    curl -s -o /dev/null -w '%{http_code}\n' --interface "$ip" -H "X-Repudiator-Token: $TOKEN" \
      "http://127.0.0.1:${HTTP_PORT[$node]}/cgi-bin/slow" >> "/tmp/peer-test-parallel-$node" &
  done
}

# rate_load a|b rate seconds prefix: rate requests per second for seconds, each on a new connection from another
# address prefix.x.y (few requests per address); prints the status codes as JSON
rate_load() {
  cat > "$RATE_LOAD" <<'EOF'
#!/usr/bin/env python3
import collections, http.client, json, sys, time
port, rate, secs, prefix = int(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
status = collections.Counter()
start = time.time()
for i in range(int(rate * secs)):
    delay = start + i / rate - time.time()
    if delay > 0:
        time.sleep(delay)
    ip = '%s.%d.%d' % (prefix, (i // 250) % 250 + 1, i % 250 + 1)
    try:
        conn = http.client.HTTPConnection('127.0.0.1', port, source_address=(ip, 0), timeout=10)
        conn.request('GET', '/', headers={'User-Agent': 'repudiator-peer-test'})
        r = conn.getresponse()
        r.read()
        status[str(r.status)] += 1
        conn.close()
    except Exception:
        status['error'] += 1
print(json.dumps(status))
EOF
  python3 "$RATE_LOAD" "${HTTP_PORT[$1]}" "$2" "$3" "$4"
}

# Background load on both nodes: 40 requests/s each for $1 seconds; wait for it with "wait"
cluster_load() {
  rate_load a 40 "$1" 127.30 > /tmp/peer-test-rate-a &
  rate_load b 40 "$1" 127.31 > /tmp/peer-test-rate-b &
}

# send_packets count offset: count signed packets without entries from A's peer port to B (A must be stopped), with a
# timestamp offset seconds from now
send_packets() {
  cat > "$SEND_PACKET" <<'EOF'
#!/usr/bin/env python3
import hashlib, hmac, os, socket, struct, sys, time
src, dst, secret, n, offset = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', src))
node = int.from_bytes(os.urandom(8), 'big')
for seq in range(1, n + 1):
    # Magic, version 1, type 2 (counters), number of entries, node id, sequence, time
    p = b'REPU' + struct.pack('>BBHQQQ', 1, 2, 0, node, seq, int(time.time()) + offset)
    s.sendto(p + hmac.new(secret.encode(), p, hashlib.sha256).digest(), ('127.0.0.1', dst))
EOF
  python3 "$SEND_PACKET" "${PEER_PORT[a]}" "${PEER_PORT[b]}" "$SECRET" "$1" "$2"
}

# Lets the daemons flush (interval 500 ms) and the peer take the packets over
settle() { sleep 1.5; }

# --------------------------------------------------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------------------------------------------------

declare -A TESTS=(
  [PC-1]="verdict mode: a client spread over both nodes stays below the thresholds on each"
  [PC-2]="counters mode: B adds A's requests (WARN after 200 together)"
  [PC-3]="counters mode: no echo, each node sends only its own counters"
  [PC-4]="counters mode: A's counters end with A's scan window"
  [PC-5]="different modes: packets ignored, counted and logged once"
  [PC-6]="counters mode with RepudiatorPeerWeight 0.5 on B"
  [PC-7]="counters mode: fewer requests than RepudiatorPeerMinCount are not sent"
  [PC-9]="counters mode: requests of a network add up over the nodes (clients below MinCount each)"
  [PC-10]="counters mode: requests of an ASN add up over the nodes (different networks)"
  [PC-11]="verdict mode: networks are not shared"
  [PC-12]="counters mode: network of an address not in the database (the address itself)"
  [PC-13]="counters mode: the rate limit of a token applies to the cluster"
  [PC-14]="verdict mode: the rate limit of a token applies per node"
  [PC-15]="counters mode: the concurrency limit of a token applies to the cluster"
  [PC-16]="different clocks: packets ignored and the difference logged once"
  [EM-1]="emergency mode: starts from the total rate of both nodes (also with different peer modes)"
  [EM-2]="emergency mode: ends when the rate stayed low for 60 s"
  [EM-3]="emergency mode: RepudiatorEmergencyPOWAbove sends clients to the POW challenge earlier"
  [EM-4]="emergency mode: RepudiatorEarlyReject rejects connections from WARN on"
)

test_PC-1() {
  MODE_A=verdict MODE_B=verdict reset_nodes
  load a 127.10.1.1 120
  settle
  load b 127.10.1.1 120
  check_true "B answers all 120 requests with 200 (own count 120 < 200)" test "$(got 200)" = 120
}

test_PC-2() {
  MODE_A=counters MODE_B=counters reset_nodes
  load a 127.10.2.1 120
  check_true "A answers all 120 requests with 200" test "$(got 200)" = 120
  settle
  load b 127.10.2.1 120
  # 120 from A + 80 on B = 200: WARN from the 80th request on B (the request that reaches -200)
  check_range "first 429 on B at request" "$(first 429)" 79 82
  check_true "no 403 on B" test "$(got 403)" = 0
  info "A: $(peers a)"
  info "B: $(peers b)"
  check_true "mode counters in the statistics" test "$(peers b | jq -r '.mode')" = counters
}

test_PC-3() {
  MODE_A=counters MODE_B=counters reset_nodes
  load a 127.10.3.1 120
  settle
  load b 127.10.3.1 120
  settle
  # A: own 120 + B's own 120 = 240 with the next request: WARN. With an echo of A's counters through B it would be
  # 360: BLOCK.
  load a 127.10.3.1 1
  check_true "A answers with 429 (241 requests), not 403" test "$(got 429)" = 1
}

test_PC-4() {
  MODE_A=counters MODE_B=counters SCAN_TIME=10 reset_nodes
  load a 127.10.4.1 150
  settle
  load b 127.10.4.1 60
  check_true "within A's window: 429 on B" test "$(got 429)" -gt 0
  info "waiting 11 s for the end of A's scan window"
  sleep 11
  load b 127.10.4.1 60
  # B's own window ended as well; A's counters expired with A's window
  check_true "after A's window: B answers all 60 with 200" test "$(got 200)" = 60
}

test_PC-5() {
  MODE_A=counters MODE_B=verdict reset_nodes
  load a 127.10.5.1 120
  settle
  load b 127.10.5.1 120
  check_true "B takes nothing over: all 120 with 200" test "$(got 200)" = 120
  info "A: $(peers a)"
  info "B: $(peers b)"
  check_true "B counts packets of the other mode" test "$(peers b | jq '.packetsWrongMode')" -gt 0
  check_true "B logs the mismatch once" \
    test "$(grep -c 'uses RepudiatorPeerMode counters, this node verdict' /var/log/httpd/peer-b_error_log)" = 1
}

test_PC-6() {
  MODE_A=counters MODE_B=counters WEIGHT_B=0.5 reset_nodes
  load a 127.10.6.1 120
  settle
  load b 127.10.6.1 160
  # 0.5 x 120 = 60 from A: WARN from the 140th request on B
  check_range "first 429 on B at request" "$(first 429)" 139 142
}

test_PC-7() {
  MODE_A=counters MODE_B=counters reset_nodes
  local before
  before=$(peers a | jq '.entriesSent')
  load a 127.10.7.1 4
  settle
  check_true "nothing sent for 4 requests (MinCount 5)" test "$(peers a | jq '.entriesSent')" = "$before"
  load a 127.10.7.1 1
  settle
  check_true "sent with the 5th request" test "$(peers a | jq '.entriesSent')" -gt "$before"
}

test_PC-9() {
  MODE_A=counters MODE_B=counters PER_IP=0 PER_NET=-1 reset_nodes
  # 40 clients with 3 requests each: no client reaches MinCount 5, the network 127.20.0.0/16 does
  load_net a 127.20.0 40 3
  check_true "A answers all 120 with 200" test "$(got 200)" = 120
  settle
  load_net b 127.20.1 40 3
  # 120 of the network on A + 80 on B = 200
  check_range "first 429 on B at request" "$(first 429)" 79 82
}

test_PC-10() {
  MODE_A=counters MODE_B=counters PER_IP=0 PER_ASN=-1 reset_nodes
  load_net a 127.20.0 40 3
  settle
  # Another network of the same ASN
  load_net b 127.21.0 40 3
  check_range "first 429 on B at request" "$(first 429)" 79 82
}

test_PC-11() {
  MODE_A=verdict MODE_B=verdict PER_IP=0 PER_NET=-1 reset_nodes
  load_net a 127.20.0 40 3
  settle
  load_net b 127.20.1 40 3
  check_true "B answers all 120 with 200 (own network count 120)" test "$(got 200)" = 120
}

test_PC-12() {
  MODE_A=counters MODE_B=counters PER_IP=0 PER_NET=-1 reset_nodes
  # Not in the database: the network is the address; it is not sent as a network, B takes the client's count
  load a 127.10.12.1 120
  settle
  load b 127.10.12.1 120
  check_range "first 429 on B at request" "$(first 429)" 79 82
  local pa
  pa=$(peers a)
  check_true "one entry per packet, no extra network entry ($(jq -c '{packetsSent, entriesSent}' <<< "$pa"))" \
    test "$(jq '.entriesSent' <<< "$pa")" = "$(jq '.packetsSent' <<< "$pa")"
}

test_PC-13() {
  MODE_A=counters MODE_B=counters reset_nodes
  # 1 request per second, 40 at once: the bucket is (almost) only drained within the test
  TOKEN=$(token pc13 -r 1 -b 40) || die "no token (tools/repudiator-token)"
  export TOKEN
  load a 127.10.13.1 30
  check_true "A admits all 30" test "$(got 200)" = 30
  settle
  load b 127.10.13.2 30
  # B's bucket: 40 - 30 from A + about 2 refilled = 12 or so
  check_range "B admits" "$(got 200)" 9 15
  check_true "B answers the rest with 429" test "$(($(got 200) + $(got 429)))" = 30
  unset TOKEN
}

test_PC-14() {
  MODE_A=verdict MODE_B=verdict reset_nodes
  TOKEN=$(token pc14 -r 1 -b 40) || die "no token (tools/repudiator-token)"
  export TOKEN
  load a 127.10.14.1 30
  settle
  load b 127.10.14.2 30
  check_true "B admits all 30 (own bucket)" test "$(got 200)" = 30
  unset TOKEN
}

test_PC-15() {
  MODE_A=counters MODE_B=counters reset_nodes
  TOKEN=$(token pc15 -c 4) || die "no token (tools/repudiator-token)"
  # 3 slow requests in progress on A, then 2 on B: one more fits (4)
  parallel a 127.10.15.1 3
  sleep 1.5
  parallel b 127.10.15.2 2
  wait
  local a b
  a=$(sort /tmp/peer-test-parallel-a | uniq -c | tr -s ' ' | tr '\n' ',')
  b=$(sort /tmp/peer-test-parallel-b | uniq -c | tr -s ' ' | tr '\n' ',')
  info "A: $a B: $b"
  check_true "A admits its 3" test "$(grep -c '^200$' /tmp/peer-test-parallel-a)" = 3
  check_true "B admits 1, rejects 1 with 429" \
    test "$(grep -c '^200$' /tmp/peer-test-parallel-b),$(grep -c '^429$' /tmp/peer-test-parallel-b)" = "1,1"
}

test_PC-16() {
  local offset word rejected received log=/var/log/httpd/peer-b_error_log
  for offset in 120 -120; do
    if ((offset > 0)); then word="ahead of"; else word=behind; fi
    MODE_A=counters MODE_B=counters reset_nodes
    stop_node a
    rejected=$(peers b | jq '.packetsRejected')
    received=$(peers b | jq '.packetsReceived')
    send_packets 3 $((offset / 6))
    settle
    check_true "20 s $word: 3 packets accepted" test "$(($(peers b | jq '.packetsReceived') - received))" = 3
    check_true "20 s $word: nothing logged" test "$(grep -c 'the clock of peer' "$log")" = 0
    send_packets 3 "$offset"
    settle
    check_true "120 s $word: 3 packets rejected" test "$(($(peers b | jq '.packetsRejected') - rejected))" = 3
    info "$(grep 'the clock of peer' "$log")"
    check_true "120 s $word: logged once" test "$(grep -c 'the clock of peer' "$log")" = 1
    check_true "the message names peer, difference and direction" \
      grep -qE "the clock of peer 127\.0\.0\.1 is 1(19|20|21) seconds $word the clock of this node" "$log"
  done
}

test_EM-1() {
  MODE_A=verdict MODE_B=counters PER_IP=0 EMERGENCY=60 reset_nodes
  info "40 requests/s on A only for 8 s"
  rate_load a 40 8 127.30 > /tmp/peer-test-rate-a &
  sleep 7
  local ea
  ea=$(emergency a)
  info "A: $ea"
  check_true "A alone (40/s) below the threshold: not active" test "$(jq '.active' <<< "$ea")" = false
  check_range "A's total rate" "$(jq '.totalRate' <<< "$ea")" 30 50
  wait
  sleep 6
  info "40 requests/s on each node for 10 s"
  cluster_load 10
  sleep 8
  ea=$(emergency a)
  local eb
  eb=$(emergency b)
  info "A: $ea"
  info "B: $eb"
  wait
  info "load A: $(cat /tmp/peer-test-rate-a) B: $(cat /tmp/peer-test-rate-b)"
  check_true "A active" test "$(jq '.active' <<< "$ea")" = true
  check_true "B active" test "$(jq '.active' <<< "$eb")" = true
  check_range "A's total rate" "$(jq '.totalRate' <<< "$ea")" 65 95
  check_range "A's own rate" "$(jq '.localRate' <<< "$ea")" 30 50
  check_true "A logs the start once" \
    test "$(grep -c 'emergency mode started' /var/log/httpd/peer-a_error_log)" = 1
  check_true "B logs the start once" \
    test "$(grep -c 'emergency mode started' /var/log/httpd/peer-b_error_log)" = 1
}

test_EM-2() {
  MODE_A=counters MODE_B=counters PER_IP=0 EMERGENCY=60 reset_nodes
  cluster_load 8
  wait
  check_true "active after the load" test "$(emergency a | jq '.active')" = true
  info "waiting 50 s"
  sleep 50
  check_true "still active 50 s after the load" test "$(emergency a | jq '.active')" = true
  info "waiting 18 s more"
  sleep 18
  local ea
  ea=$(emergency a)
  info "A: $ea"
  check_true "ended 68 s after the load" test "$(jq '.active' <<< "$ea")" = false
  check_true "activations 1" test "$(jq '.activations' <<< "$ea")" = 1
  check_true "A logs the end" test "$(grep -c 'emergency mode ended' /var/log/httpd/peer-a_error_log)" = 1
}

test_EM-3() {
  MODE_A=counters MODE_B=counters EMERGENCY=60 EMERGENCY_POW=-50 reset_nodes
  load a 127.10.17.1 60
  check_true "without the emergency mode: all 60 with 200 (no POW range)" test "$(got 200)" = 60
  cluster_load 12
  sleep 8
  check_true "active" test "$(emergency a | jq '.active')" = true
  load a 127.10.17.2 60
  # The POW range now reaches up to -50: the 51st request is redirected to the challenge
  check_range "first redirect to the challenge at request" "$(first 302)" 50 52
  wait
}

test_EM-4() {
  MODE_A=counters MODE_B=counters EMERGENCY=60 EARLY=true reset_nodes
  load a 127.10.18.1 205
  check_range "WARN (429) from request" "$(first 429)" 199 201
  load a 127.10.18.1 2
  check_true "without the emergency mode: WARN is answered (429), not rejected early" test "$(got 429)" = 2
  cluster_load 12
  sleep 8
  check_true "active" test "$(emergency a | jq '.active')" = true
  load a 127.10.18.1 2
  check_true "in the emergency mode: both connections rejected early (no response)" \
    test "$(jq '.errors' <<< "$RESULT"),$(got 429)" = "2,0"
  check_true "A logs the early reject" \
    test "$(grep -c 'connection rejected (emergency mode)' /var/log/httpd/peer-a_error_log)" -ge 1
  wait
}

# --------------------------------------------------------------------------------------------------------------------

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
  title "Result: $PASSED passed, $FAILED failed"
  [[ $FAILED == 0 ]]
}

case "${1:-}" in
  setup) cmd_setup ;;
  build) cmd_build ;;
  list) cmd_list ;;
  run) shift; cmd_run "$@" ;;
  stop) cmd_stop ;;
  *) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
