#!/bin/bash
# Checks the configurations of generate.mjs with the released packages, as root in a throwaway container:
#
#   node website/tests/generate.mjs /some/dir
#   docker run --rm --platform linux/amd64 -v /some/dir:/conf:ro -v "$PWD/website/tests:/tests:ro" \
#       --hostname proxy1 rockylinux/rockylinux:9 bash /tests/check-config.sh el9 config
#
# With debian:trixie, the first argument is debian13. The second one is config (syntax of all setups) or runtime
# (starts the services and sends requests); both take about a minute and can run at the same time.
#
# The packages are installed with the commands of the wizard (INSTALL.txt of the setup allLocal). With
# -e REPOSITORY=URL, they come from a test build of tools/repository.sh instead of the website.
set -u
OS=$1
MODE=${2:-config}
CONF=/conf/$OS
FAILED=0

# The package commands: up to the first empty line. Skipped in an image that was prepared with the mode "packages"
# (docker commit), which saves most of the time.
if ! command -v repudiator-statd > /dev/null; then
  grep -v '^#' <(sed '/^$/q' "$CONF/allLocal/proxy1/INSTALL.txt") \
    | sed "s|https://mod-repudiator.de/repo|${REPOSITORY:-https://mod-repudiator.de/repo}|" > /tmp/packages.sh
  export DEBIAN_FRONTEND=noninteractive
  bash -e /tmp/packages.sh > /tmp/packages.log 2>&1 || { tail -30 /tmp/packages.log; echo "FAIL packages"; exit 1; }
  echo "PASS packages installed with INSTALL.txt"
fi
[ "$MODE" = packages ] && exit 0

if [ -d /etc/httpd ]; then CTL=httpd; else CTL=apache2ctl; a2enmod remoteip > /dev/null; fi
mkdir -p /run/httpd
# In the container there is no systemd, which starts httpd-init
gencert=$(sed -n 's/^ExecStart=//p' /usr/lib/systemd/system/httpd-init.service 2> /dev/null)
[ -n "$gencert" ] && { $gencert > /tmp/gencert.log 2>&1 || cat /tmp/gencert.log; }

result() { # name status output
  if [ "$2" = 0 ]; then echo "PASS $1"; else echo "FAIL $1"; echo "$3"; FAILED=1; fi
}

# Starts Apache with a setup; the requests get their client address from X-Forwarded-For
start() {
  $CTL -k stop > /dev/null 2>&1; for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1/ || break; sleep 0.2; done
  cp -r "$CONF/$1/proxy1/etc/." /etc/
  if [ -d /etc/httpd ]; then f=/etc/httpd/conf.d/mod_repudiator.conf; else f=/etc/apache2/mods-available/repudiator.conf; fi
  grep -q RemoteIPHeader $f || printf 'RemoteIPHeader X-Forwarded-For\nRemoteIPInternalProxy 127.0.0.1\n' >> $f
  sed -i 's/^RemoteIPInternalProxy.*/RemoteIPInternalProxy 127.0.0.1/' $f
  out=$($CTL -k start 2>&1); result "$1 started" $? "$out"; sleep 1
}
CHROME="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
# expect what "status state" address path [user agent]; a blocked reply has no X-Reputation header
expect() {
  got=$(curl -s -o /dev/null -D - -A "${5:-$CHROME}" -H "X-Forwarded-For: $3" "http://127.0.0.1$4" | tr -d '\r' \
    | awk 'NR == 1 {s = $2} tolower($1) == "x-reputation:" {r = $2} END {print s, r}')
  [ "$got" = "$2" ]; result "$1: $got" $? "     expected $2"
}

if [ "$MODE" = runtime ]; then
  echo ok > /var/www/html/index.html
  start default
  expect "observe: visitor" "200 OK" 198.51.100.1 /
  expect "observe: scanner passes" "404 OK" 198.51.100.2 /.env
  start armed
  expect "armed: visitor" "200 OK" 198.51.100.1 /
  expect "armed: scanner" "403 " 198.51.100.2 /.env
  expect "armed: scanner with a query" "403 " 198.51.100.3 "/?x=alert(1)"
  expect "armed: no WordPress" "403 " 198.51.100.4 /wp-login.php
  expect "armed: ancient browser" "302 BLOCK" 198.51.100.5 / "Mozilla/5.0 (Windows NT 10.0) Chrome/72.0.3626.121 Safari/537.36"
  expect "armed: AI crawler" "302 WARN" 198.51.100.6 / "Mozilla/5.0 (compatible; GPTBot/1.2)"
  expect "armed: trusted network" "404 OK" 203.0.113.9 /.env
  expect "armed: private network" "404 OK" 192.168.1.9 /.env
  start noPow
  expect "no POW: scanner" "403 " 198.51.100.2 /.env
  start cluster
  repudiator-statd > /tmp/statd.log 2>&1 &
  repudiator-tokend > /tmp/tokend.log 2>&1 &
  sleep 5
  stats=$(curl -s http://127.0.0.1/repudiator-stats)
  echo "$stats" | tr -d ' \n' | grep -q '"mode":"counters","daemonAlive":true'; result "cluster: peer exchange runs" $? "$stats"
  for _ in $(seq 40); do nodes=$(curl -s http://127.0.0.1:9601/api/nodes); echo "$nodes" | grep -q '"connected": *true' && break; sleep 1; done
  echo "$nodes" | grep -q '"connected": *true'; result "cluster: proxy1 connected to statd" $? "$nodes $(cat /tmp/statd.log)"
  curl -s http://127.0.0.1:9611/revoked | grep -q '^#kid k1'; result "cluster: revocation list" $? "$(cat /tmp/tokend.log)"
  exit $FAILED
fi

for setup in "$CONF"/*/; do
  for host in "$setup"*/; do
    name=$(basename "$setup")/$(basename "$host")
    [ -d "$host/etc" ] && cp -r "$host/etc/." /etc/
    if ls "$host"/etc/{httpd,apache2} > /dev/null 2>&1 || [ -d "$host/etc/httpd" ] || [ -d "$host/etc/apache2" ]; then
      touch /etc/httpd/repudiator-revoked.txt /etc/apache2/repudiator-revoked.txt 2> /dev/null
      # No MaxMind databases in the container
      out=$($CTL -t 2>&1); rc=$?
      result "$name httpd -t" $rc "$out"
      echo "$out" | grep -iE "repudiator|regex" | grep -viE "mmdb|maxmind|GeoLite" | grep -v 'ModRepudiator version' | sed 's/^/     /'
    fi
    [ -f "$host/etc/repudiator-statd.conf" ] && { out=$(repudiator-statd -t 2>&1); result "$name repudiator-statd -t" $? "$out"; }
    [ -f "$host/etc/repudiator-tokend.conf" ] && { out=$(repudiator-tokend -t 2>&1); result "$name repudiator-tokend -t" $? "$out"; }
  done
done
exit $FAILED
