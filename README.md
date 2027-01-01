# mod_repudiator

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="templates/src/assets/logo-dark.svg">
  <img src="templates/src/assets/logo-light.svg" alt="mod_repudiator logo" width="200" height="200">
</picture>
  
**mod_repudiator** is an Apache HTTP Server module for reputation-based
limiting and blocking of potentially malicious clients.

The module evaluates incoming HTTP requests using several reputation sources:

- client IP address and configured IP/network ranges
- User-Agent regular expressions
- requested URI regular expressions
- Autonomous System Number (ASN)
- country code
- HTTP response status codes
- request frequency per IP, network and ASN

Depending on the resulting reputation score, a client is classified as
`OK`, `WARN` or `BLOCK`. Clients in the configurable intermediate range can
optionally be challenged with a Proof-of-Work (POW) challenge.

The module is implemented as an Apache module in C and uses Apache Portable
Runtime (APR), libmaxminddb and, optionally, PCRE2.

## Features

- Apache HTTP Server module using the Apache module API
- IPv4 and IPv6 support
- configurable reputation rules
- IP/CIDR-based reputation
- User-Agent regex reputation
- URI regex reputation
- ASN-based reputation
- country-based reputation
- HTTP status-based reputation
- optional error ratio penalty per IP (scanners, brute force)
- optional backend outage detection that suspends 5xx penalties
- optional penalty for the backend time used by an IP (expensive requests)
- request counters per IP, network and ASN, shared by all child processes
  (shared memory)
- configurable warning and blocking thresholds
- configurable HTTP response codes
- optional Proof-of-Work challenge
- optional connection level protection: early reject of blocked clients,
  connection limit per IP, penalties for slow requests (Slowloris, slow POST)
- optional reputation exchange between several proxy servers (peers) over
  signed UDP packets
- optional emergency mode under volumetric attacks: a stricter POW range and
  early reject from the WARN state while the request rate of all nodes is high
- optional signed tokens for external services (partners) that dampen their
  reputation
- optional export of request and connection events to a statistics server
  (JSON lines over TCP)
- HMAC-SHA256 signed POW challenge tokens and cookies
- MaxMind database integration for ASN and country lookups
- optional PCRE2 regex engine
- case-insensitive regex matching (POSIX and PCRE2)
- PCRE2 match limit as protection against catastrophic backtracking
- virtual-host aware configuration with inheritance from the global server
  configuration
- `X-Reputation` response header
- optional debug logging
- persistent request statistics
- JSON statistics handler
- fail2ban integration

## How reputation works

For every request, the module determines the client IP and, when configured,
looks up the corresponding ASN and country using MaxMind databases.

The configured reputation components are accumulated and combined with
frequency-based penalties.

Conceptually, the resulting score consists of:

```text
basic reputation
+ per-IP reputation
+ per-network reputation
+ per-ASN reputation
+ HTTP-status reputation
```

The basic reputation is calculated from the configured IP, User-Agent, URI,
ASN and country rules.

For repeated requests, the configured per-IP, per-network and per-ASN
penalties are applied according to the request counters.

By default, negative values represent undesirable behaviour while positive
values can be used to explicitly increase reputation.

### Default thresholds

| Setting                      |    Default | Meaning                              |
|------------------------------|-----------:|--------------------------------------|
| `RepudiatorWarnReputation`   |     `-200` | Warning threshold                    |
| `RepudiatorBlockReputation`  |     `-400` | Blocking threshold                   |
| `RepudiatorPerIPReputation`  |   `-0.033` | Penalty per IP request               |
| `RepudiatorPerNetReputation` |  `-0.0033` | Penalty per network request          |
| `RepudiatorPerASNReputation` | `-0.00033` | Penalty per ASN request              |
| `RepudiatorScanTime`         |       `60` | Request counting interval in seconds |

The module supports both the usual configuration where the block threshold is
lower than the warning threshold and the inverse ordering.

## Proof-of-Work challenge

Requests whose reputation falls into the configured POW range can be redirected
to a challenge endpoint.

The default endpoint is:

```text
/rep-pow-challenge
```

The challenge contains a random token and a difficulty value. The client has
to find a numeric solution whose SHA-256 hash contains at least the required
number of leading zero bits.

A successful solution creates the `REP-PASSED` cookie. The cookie contains the
client IP and is valid for the configured period.

The default POW settings are:

| Setting                         | Default              | Meaning                                     |
|---------------------------------|----------------------|---------------------------------------------|
| `RepudiatorPOWUri`              | `/rep-pow-challenge` | POW challenge URI                           |
| `RepudiatorPOWCookiePassphrase` | `not set`            | Optional HMAC key for POW tokens/cookies    |
| `RepudiatorPOWDifficulty`       | `16`                 | Required leading zero bits                  |
| `RepudiatorPOWCookieMaxAge`     | `3600` seconds       | POW cookie lifetime                         |
| `RepudiatorPOWAboveReputation`  | `-150.0`             | Upper POW reputation boundary               |
| `RepudiatorPOWBelowReputation`  | `-1000.0`            | Lower POW reputation boundary               |

The challenge template is supplied through `RepudiatorPOWTemplateFile`.

### Clients that can't solve the challenge

Only browsers can solve the challenge. A client in the POW range without a valid
cookie is not redirected if it is recognized as a WebDAV client or script:

- any method other than `GET`, `HEAD` and `POST`, e.g. `PROPFIND`, `LOCK`, `PUT`,
  `DELETE` or `OPTIONS`
- a `Translate` or `Depth` request header
- a User-Agent containing `webdav`, `davfs`, `davx5`, `gvfs/`, `cyberduck`,
  `mirall` (Nextcloud/ownCloud) or `rclone` (case-insensitive)

It gets `429` with `Retry-After` (scan time) instead, or the usual block reply if
its reputation reached `RepudiatorBlockReputation`. This is no exemption, so
forging one of these headers gains nothing. To let a known WebDAV client pass,
raise its reputation, e.g. with `RepudiatorIPReputation`, or give it a
[token](#tokens-for-external-services) if it can send one.

The module also performs basic client-information checks. For example,
clients reporting WebDriver/headless operation, disabled cookies, zero
hardware concurrency, a `0x0` screen resolution or zero colour depth are
rejected by the POW validation path.

## Packages

Every release on GitHub carries packages of the module, of the statistics
server [repudiator-statd](#statistics-server-repudiator-statd) and of the token
self-service [repudiator-tokend](#token-self-service-repudiator-tokend), built
with PCRE2:

| Distribution     | Release asset                          | Packages                                                                                      |
|------------------|----------------------------------------|-----------------------------------------------------------------------------------------------|
| Rocky Linux 8, 9, 10 | `*.el8.*.rpm`, `*.el9.*.rpm`, `*.el10.*.rpm` | `mod_repudiator`, `mod_repudiator-selinux`, `repudiator-statd`, `repudiator-tokend` (need EPEL) |
| Debian 13        | `*.debian13_amd64.deb`                 | `libapache2-mod-repudiator`, `repudiator-statd`, `repudiator-tokend`                          |
| Ubuntu 24.04     | `*.ubuntu24.04_amd64.deb`              | `libapache2-mod-repudiator`, `repudiator-statd`, `repudiator-tokend`                          |

The packages of the last five releases are also in signed repositories for DNF
and APT (x86_64), so the normal system update installs new versions.

Rocky Linux 8, 9 and 10, the configuration is
`/etc/httpd/conf.d/mod_repudiator.conf`:

```bash
dnf -y install epel-release
curl -fsSL -o /etc/yum.repos.d/mod_repudiator.repo https://mod-repudiator.de/repo/mod_repudiator.repo
dnf -y install mod_repudiator
```

Debian 13 (on Ubuntu 24.04 with `ubuntu24.04.sources`), the module is enabled on
installation (`a2enmod repudiator`) and its configuration is
`/etc/apache2/mods-available/repudiator.conf`:

```bash
curl -fsSL -o /etc/apt/keyrings/mod-repudiator.asc https://mod-repudiator.de/repo/mod-repudiator.asc
curl -fsSL -o /etc/apt/sources.list.d/mod-repudiator.sources https://mod-repudiator.de/repo/debian13.sources
apt update && apt install libapache2-mod-repudiator
```

## Requirements

The following development packages are required:

- Apache HTTP Server development headers
- GCC or another compatible C compiler
- libmaxminddb development headers
- MaxMind GeoLite2 ASN database
- MaxMind GeoLite2 Country database when country reputation is used
- PCRE2 development headers when PCRE2 support is enabled

`src/mod_repudiator.c` includes the other source files in `src/` directly,
including the templates `pow_template.c` and `state_template.c`, which are
generated from `templates/` with Node.js (see [Build](#build)).

### RHEL / Fedora based systems

```bash
dnf -y install gcc httpd-devel libmaxminddb-devel pcre2-devel redhat-rpm-config
```

### Debian / Ubuntu

```bash
apt -y install gcc apache2-dev libmaxminddb-dev libpcre2-dev
```

## MaxMind databases

The module uses libmaxminddb to obtain:

- ASN information from the `autonomous_system_number` field
- country information from `country.iso_code`

The original project documentation recommends obtaining the ASN database
with `geoipupdate`.

Example configuration:

```apache
RepudiatorASNDatabase /path/to/GeoLite2-ASN.mmdb
RepudiatorCountryDatabase /path/to/GeoLite2-Country.mmdb
```

If no matching MaxMind entry is found, the module falls back to a host-specific
network mask (`/32` for IPv4 or `/128` for IPv6).

The databases are a global setting. Configure them in the global server
context. Virtual hosts always use the databases of the global configuration;
`RepudiatorASNDatabase` and `RepudiatorCountryDatabase` inside a `<VirtualHost>`
are ignored (see [Virtual hosts and configuration
inheritance](#virtual-hosts-and-configuration-inheritance)).

## Build

### Templates

The POW and state pages are built from `templates/` and embedded into the
module as `src/pow_template.c` and `src/state_template.c`:

```bash
npm install
npm run build
npm run pow_template && npm run state_template
```

### Standard build

```bash
apxs -c -lmaxminddb src/mod_repudiator.c
```

The module is written to `src/.libs/mod_repudiator.so`.

### Build with PCRE2

```bash
apxs -c -DPCRE2 -lmaxminddb -lpcre2-8 src/mod_repudiator.c
```

PCRE2 is used instead of the POSIX `regex.h` implementation when the
`PCRE2` preprocessor symbol is defined.

### Debug build

```bash
apxs -c -DPCRE2 -DREP_DEBUG -lmaxminddb -lpcre2-8 src/mod_repudiator.c
```

With `REP_DEBUG`, the module emits extended reputation information to the
Apache error log.

## Apache configuration

A minimal configuration looks like this:

```apache
LoadModule repudiator_module modules/mod_repudiator.so

RepudiatorEnabled true

RepudiatorASNDatabase /path/to/GeoLite2-ASN.mmdb
RepudiatorCountryDatabase /path/to/GeoLite2-Country.mmdb

RepudiatorWarnReputation -200
RepudiatorBlockReputation -400
```

The module configuration commands are restricted to server configuration
contexts (`RSRC_CONF`), i.e. they are intended for the Apache server or
virtual-host configuration. Settings in a `<VirtualHost>` are merged with the
global configuration, see [Virtual hosts and configuration
inheritance](#virtual-hosts-and-configuration-inheritance).

After changing the Apache configuration, validate it before restarting:

```bash
apachectl configtest
```

Then restart Apache using the service mechanism of the operating system, for
example:

```bash
systemctl restart httpd
```

or:

```bash
systemctl restart apache2
```

## Configuration reference

### Module activation

#### `RepudiatorEnabled`

Enables or disables the module.

Default:

```apache
RepudiatorEnabled false
```

Accepted values:

```apache
RepudiatorEnabled true
RepudiatorEnabled false
```

Invalid values disable the module and are logged as warnings.

The directive has three states: not set, `true` and `false`. If it is not set
in a virtual host, the value of the global configuration is inherited. If it
is set neither globally nor in the virtual host, the module is disabled.

### Reputation thresholds

#### `RepudiatorWarnReputation`

Sets the warning threshold.

Default:

```apache
RepudiatorWarnReputation -200
```

#### `RepudiatorBlockReputation`

Sets the blocking threshold.

Default:

```apache
RepudiatorBlockReputation -400
```

The threshold comparison adapts to the ordering of the two configured values.

### Frequency penalties

#### `RepudiatorPerIPReputation`

Reputation penalty per request from the same IP within the scan window.

Default:

```apache
RepudiatorPerIPReputation -0.033
```

#### `RepudiatorPerNetReputation`

Reputation penalty based on request frequency within the network returned by
the MaxMind lookup.

Default:

```apache
RepudiatorPerNetReputation -0.0033
```

#### `RepudiatorPerASNReputation`

Reputation penalty based on request frequency within the ASN.

Default:

```apache
RepudiatorPerASNReputation -0.00033
```

#### `RepudiatorScanTime`

Defines the request counting interval in seconds. Each client IP, network and
ASN counts its requests in a window that starts with its first request and ends
after the scan time; the next request then starts a new window. The frequency
penalties, the error ratio, the backend time and the abuse penalties cover the
current window only, also for clients, networks and ASNs that never pause.

Default:

```apache
RepudiatorScanTime 60
```

Request, network and ASN entries not seen for twice the scan interval expire;
their slots in shared memory are reused.

#### `RepudiatorMaxEntries`

Defines how many client IPs are kept in shared memory. Networks and connection
counters get a quarter and ASNs a sixteenth of it. The values are rounded up to the next power of two.
Global only: the directive is rejected inside a `<VirtualHost>`.

Allowed range: `1024` to `16777216`.

Default:

```apache
RepudiatorMaxEntries 65536
```

The default needs about 13 MB of shared memory (roughly 195 bytes per entry).
When the table is full, the entry seen least recently is replaced, so memory
use stays bounded even under a flood of new client addresses. Size it above the
number of distinct client IPs expected within twice `RepudiatorScanTime`.

All child processes and threads share the tables. Access is serialized by
global mutexes of the type `repudiator-shm`, which can be configured with the
core `Mutex` directive. An in-memory mechanism is recommended over file locks:

```apache
Mutex pthread repudiator-shm
# or: Mutex sysvsem repudiator-shm
```

### IP reputation

#### `RepudiatorIPReputation`

Adds a reputation value for an IP address or CIDR network.

The directive can be specified multiple times.

Example:

```apache
RepudiatorIPReputation 192.168.0.0/16 1000.0
RepudiatorIPReputation 203.0.113.42 -500.0
RepudiatorIPReputation 2001:db8::/32 -100.0
```

Both IPv4 and IPv6 are supported.

Multiple matching IP rules contribute to the resulting reputation.

### User-Agent reputation

#### `RepudiatorUAReputation`

Adds a reputation value when the User-Agent matches a regular expression.

Example:

```apache
RepudiatorUAReputation ".*MSIE [1-9].0.*" -400.0
```

The regular expression engine is:

- PCRE2 when compiled with `-DPCRE2`
- POSIX extended regular expressions otherwise

Matching is case-insensitive with both engines (`REG_ICASE` for POSIX,
`PCRE2_CASELESS` for PCRE2). With PCRE2 a single pattern can be made
case-sensitive again by starting it with the inline flag `(?-i)`.

An invalid regular expression is skipped and reported in the Apache error log
during startup. With PCRE2 the log entry contains the error message and the
offset within the pattern.

With PCRE2 every match is limited to 100000 backtracking steps
(`REGEX_MATCH_LIMIT` in the source) to protect against catastrophic patterns on
attacker-controlled input. If the limit is exceeded or another matching error
occurs, a warning is logged and the rule is treated as a match, i.e. its
reputation value is applied. The POSIX engine has no such limit.

With PCRE2 the patterns are compiled to machine code (JIT) if the system allows
it. With SELinux enforcing, httpd may not allocate the executable memory for it
unless the boolean `httpd_execmem` is on (default: off). The audit log then
shows one denial `{ execmem }` for `httpd_t` per start of httpd. It is harmless:
the patterns are matched by the interpreter of PCRE2, which took about 12
instead of 1 microsecond per request with the patterns of the example
configuration. Leave the boolean off; it would allow executable memory for
everything that runs in httpd.

### URI reputation

#### `RepudiatorURIReputation`

Adds a reputation value when the requested URI matches a regular expression.

Example:

```apache
RepudiatorURIReputation ".*\\.(env|git|bash(rc|_(history|profile))).*" -1000.0
```

Multiple URI rules can be configured. Matching behaviour, case sensitivity and
error handling are the same as for `RepudiatorUAReputation`.

### ASN reputation

#### `RepudiatorASNReputation`

Adds a reputation value for a specific ASN.

Example:

```apache
RepudiatorASNReputation 15169 100.0
```

ASN `0` can be used as a fallback/default ASN rule when no more specific
matching ASN is configured.

An exact ASN match always takes precedence over the `0` fallback rule.

### Country reputation

#### `RepudiatorCountryReputation`

Adds a reputation value for a country identified by its ISO country code.

Example:

```apache
RepudiatorCountryReputation DE 100.0
RepudiatorCountryReputation CN -100.0
```

Country matching is case-insensitive.

### HTTP status reputation

#### `RepudiatorStatusReputation`

Adds a reputation value based on the HTTP response status.

The accepted status range is `99` through `599`.

Example:

```apache
RepudiatorStatusReputation 404 -1.0
RepudiatorStatusReputation 500 -10.0
```

The status contribution is evaluated once per request, after the response was
sent. It uses the final status of the request, after internal redirects and
error documents (the status logged by `%>s`), and applies to the following
requests of the client.

### Error ratio

Clients that mostly receive error responses, such as scanners probing for
vulnerable paths or brute-force logins, are penalized. Error responses (status
`400` through `599`) are counted per IP within the scan window. The module's
own warning and blocking replies are not counted.

Both directives are needed to enable the check. It is **disabled by default**.

#### `RepudiatorErrorRatio`

Share of error responses among the requests of an IP in the scan window above
which `RepudiatorErrorReputation` applies, and the minimum number of requests in
the window before the ratio is evaluated (default `20`). The ratio must be
greater than `0` and at most `1`.

Example:

```apache
RepudiatorErrorRatio 0.5 20
```

#### `RepudiatorErrorReputation`

Reputation added to the client IP for each error response while the error ratio
is exceeded. The value is added as configured: it has to point in the direction
of the thresholds, i.e. negative if `RepudiatorBlockReputation` is lower than
`RepudiatorWarnReputation` and positive with the inverse ordering. `0` disables
the check.

Default:

```apache
RepudiatorErrorReputation 0
```

The penalty goes into the abuse reputation, which a solved POW challenge does
not reset, and is cleared with the other counters when the scan window expires.
It adds up with `RepudiatorStatusReputation`, so a status code configured there
is penalized twice while the ratio is exceeded.

### Backend outage

When a backend behind `mod_proxy` fails, all clients receive `5xx` responses
through no fault of their own. To prevent mass blocking, the module detects
such an outage and suspends the penalties for `5xx` responses while it lasts:
neither `RepudiatorStatusReputation` nor the error ratio count them. `4xx`
responses are still evaluated.

The responses of proxied requests (`ProxyPass`, `RewriteRule [P]`,
`SetHandler "proxy:..."`) of all clients and virtual hosts are counted over the
last 30 seconds. An outage is detected when the share of `502`, `503` and `504`
responses exceeds the configured ratio, and ends when it drops below it again.
Both changes are logged at level `notice`.

The check is **disabled by default**.

#### `RepudiatorBackendOutageRatio`

Share of failed (`502`, `503`, `504`) responses among the proxied requests of
all clients above which `5xx` penalties are suspended, and the minimum number of
proxied responses within the 30 seconds before the ratio is evaluated (default
`20`). The ratio must be greater than `0` and at most `1`. Global only.

Example:

```apache
RepudiatorBackendOutageRatio 0.5 20
```

The counters are not kept per backend: with several backends, the failure of
one of them only counts with its share of the proxied requests.

### Backend time

Clients that keep the backends busy, for example by repeatedly requesting slow
endpoints (expensive searches, reports, uncached pages), are penalized for the
time the backends take to answer them.

For each proxied request (`ProxyPass`, `RewriteRule [P]`,
`SetHandler "proxy:..."`), the time from the start of the handler until the
first response data is measured; the transfer of the response to the client is
not included. The seconds are summed up per IP within the scan window and
multiplied by the configured value, like the per-IP request penalty. During a
backend outage, the time of failed (`502`, `503`, `504`) responses is not
counted.

The check is **disabled by default**.

#### `RepudiatorPerBackendSecondReputation`

Reputation per second the backends took to answer the proxied requests of an IP
within the scan window. The value is applied as configured: it has to point in
the direction of the thresholds, i.e. negative if `RepudiatorBlockReputation` is
lower than `RepudiatorWarnReputation` and positive with the inverse ordering.
`0` disables the check.

Default:

```apache
RepudiatorPerBackendSecondReputation 0
```

Only requests to virtual hosts in which the value is not `0` are measured.
Requests that wait for the backend by design, such as long polling or
server-sent events, count with their full waiting time: set the value to `0` in
virtual hosts that serve them.

### HTTP response codes

#### `RepudiatorWarnHttpReply`

HTTP status returned when the warning threshold is reached.

Default:

```apache
RepudiatorWarnHttpReply 429
```

#### `RepudiatorBlockHttpReply`

HTTP status returned when the blocking threshold is reached.

Default:

```apache
RepudiatorBlockHttpReply 403
```

### State template

#### `RepudiatorStateTemplateFile`

Loads an HTML template used when a request reaches `WARN` or `BLOCK`.

Example:

```apache
RepudiatorStateTemplateFile /path/to/state.html
```

The template can contain the following placeholder:

```text
{JSON}
```

The placeholder is replaced with JSON containing the current reputation
information.

The generated data includes:

```json
{
  "state": "warn",
  "warn": -200.00,
  "block": -400.00,
  "ip": 0.00,
  "asn": 0.00,
  "ua": 0.00,
  "uri": 0.00,
  "country": 0.00,
  "status": 0.00,
  "abuse": 0.00,
  "perIp": 0.00,
  "perNet": 0.00,
  "perASN": 0.00,
  "perBackend": 0.00,
  "peer": 0.00
}
```

The values are the parts as they entered the reputation, so with a token they
are dampened. `peer` is the reputation reported by the peers if it decided
over the own one, otherwise `0`.

The repository is expected to contain example templates in a `templates/`
directory.

### POW configuration

#### `RepudiatorPOWUri`

Sets the POW challenge URI.

Default:

```apache
RepudiatorPOWUri /rep-pow-challenge
```

Example:

```apache
RepudiatorPOWUri /pow-challenge
```

#### `RepudiatorPOWTemplateFile`

Loads the HTML template used by the POW challenge.

Example:

```apache
RepudiatorPOWTemplateFile /path/to/pow.html
```

The template uses the following placeholder:

```text
{TOKEN}
```

The placeholder receives a Base64 encoded JSON challenge token.

#### `RepudiatorPOWCookiePassphrase`

Sets an optional passphrase used as HMAC-SHA256 key to sign the POW challenge
token and the POW cookie. Tokens and cookies with a missing or invalid signature
are rejected, so clients can neither forge a cookie nor create their own (easier)
challenge. The difficulty is always verified against `RepudiatorPOWDifficulty`.

If no passphrase is configured, a random key is generated when Apache starts.
That key is shared by all child processes and kept across graceful restarts, but
a full restart invalidates all issued cookies. Configure a passphrase if cookies
must survive restarts or be accepted by several servers.

Example:

```apache
RepudiatorPOWCookiePassphrase change-this-secret
```

The passphrase is server-side configuration and is not sent to the client. The
cookie payload itself (client IP and expiry) is signed, not encrypted.

Issued challenge tokens are bound to the client IP and expire after 5 minutes.

#### `RepudiatorPOWDifficulty`

Sets the difficulty of the POW challenge. The configured value must be between
`1` and `32` inclusive.

Default:

```apache
RepudiatorPOWDifficulty 16
```

Example:

```apache
RepudiatorPOWDifficulty 8
```

#### `RepudiatorPOWCookieMaxAge`

Sets the lifetime of the successful POW cookie in seconds.

Default:

```apache
RepudiatorPOWCookieMaxAge 3600
```

Example:

```apache
RepudiatorPOWCookieMaxAge 1800
```

#### `RepudiatorPOWAboveReputation`

Sets the upper reputation boundary of the POW range.

Default:

```apache
RepudiatorPOWAboveReputation -150.0
```

#### `RepudiatorPOWBelowReputation`

Sets the lower reputation boundary of the POW range.

Default:

```apache
RepudiatorPOWBelowReputation -1000.0
```

A request enters the POW flow when:

```text
reputation < RepudiatorPOWAboveReputation
AND
reputation >= RepudiatorPOWBelowReputation
```

With the inverse ordering of the thresholds (`RepudiatorBlockReputation` higher
than `RepudiatorWarnReputation`) the reputation rises, and the range is mirrored:
the higher boundary is the inclusive end, the lower one the open end:

```text
reputation > min(RepudiatorPOWAboveReputation, RepudiatorPOWBelowReputation)
AND
reputation <= max(RepudiatorPOWAboveReputation, RepudiatorPOWBelowReputation)
```

The default boundaries are negative, so with the inverse ordering both have to
be set, for example `RepudiatorPOWAboveReputation 1000` and
`RepudiatorPOWBelowReputation 150`.

WebDAV clients and scripts are not redirected, see
[Clients that can't solve the challenge](#clients-that-cant-solve-the-challenge).

## Connection level protection

These checks run when a connection is accepted, before a request is read. They
complement the request based reputation against connection floods and slow
requests. All of them are **disabled by default**; enabling them does not
change the request based reputation rules.

They need httpd 2.4.49 or later. With older versions the directives are
accepted, a warning is logged and the checks stay disabled.

The checks use the peer address of the TCP connection, not the client IP of a
request: if a load balancer, a reverse proxy or a CDN forwards the requests
(`mod_remoteip`), its addresses must be listed in `RepudiatorConnExempt`,
otherwise the forwarding layer itself is limited and blocked. The settings are
taken from the server that accepts the connection (the global configuration or
the first virtual host of the address and port); settings in name based virtual
hosts are not used here. HTTP/2 streams and mod_proxy backend connections are
not checked.

### Clients behind NAT and proxies

Many users can share one IP address: carrier-grade NAT of mobile networks,
company networks, schools, public Wi-Fi or forward proxies. Every measure that
acts on an IP affects all of them. The connection level checks are designed
for this:

- they act on the single connection whenever possible: a connection above the
  limit or a slow request is closed, the other connections of the IP continue;
- a penalty (`RepudiatorConnLimitReputation`, `RepudiatorSlowReputation`) is
  optional and moves the reputation of the IP only gradually; it ends with the
  scan window;
- the early reject only applies the BLOCK state the request based rules have
  already reached for the IP, and not in the POW range: users who solve the
  challenge still get through;
- slow requests are only penalized when the client has started sending the
  request: idle keep-alive connections, browser preconnects and stalled TLS
  handshakes are not penalized;
- known shared addresses can be excluded with `RepudiatorConnExempt`.

Choose `RepudiatorMaxConnsPerIP` generously: a browser opens up to six HTTP/1.1
connections per host, so a NAT address with a few hundred users can need
several hundred connections. Watch the `too many connections` log entries
before lowering the limit.

#### `RepudiatorEarlyReject`

Closes the connection of a client IP whose reputation is in the BLOCK state
(within the scan interval) before a request is read. Reputations in the POW
range (`RepudiatorPOWAboveReputation` to `RepudiatorPOWBelowReputation`) are
not rejected early, as a client can still pass them by solving the challenge;
with the default values a connection is therefore rejected early below -1000. Saves the cost of parsing
and logging requests of blocked clients. Values: `true`, `false`.

Default:

```apache
RepudiatorEarlyReject false
```

A blocked IP is rejected until no request or penalty has been recorded for it
for `RepudiatorScanTime` seconds.

#### `RepudiatorMaxConnsPerIP`

Maximum number of open connections per client IP, counted across all child
processes. A connection above the limit is closed right away. `0` disables the
limit.

Default:

```apache
RepudiatorMaxConnsPerIP 0
```

A counter is reset at the latest 10 minutes after the first of its connections
was opened, so it can heal from child processes that were killed without
cleanup. For IPs whose connections stay open longer (WebSockets, long
downloads), fewer connections than actually open may be counted.

#### `RepudiatorConnLimitReputation`

Reputation added to the client IP for each connection closed by
`RepudiatorMaxConnsPerIP`. The value is added as configured: it has to point in
the direction of the thresholds, i.e. negative if `RepudiatorBlockReputation` is
lower than `RepudiatorWarnReputation` and positive with the inverse ordering.
`0` only closes the connection.

Default:

```apache
RepudiatorConnLimitReputation 0
```

#### `RepudiatorSlowReputation`

Reputation added to the client IP when reading the header or the body of a
request times out (Slowloris, slow POST). `0` disables the detection.

Default:

```apache
RepudiatorSlowReputation 0
```

The timeouts are enforced by `mod_reqtimeout` (`RequestReadTimeout`) or, without
it, by the core `Timeout`; the module detects them and penalizes the client.
`mod_reqtimeout` is recommended, as only it limits a request that keeps sending
single bytes:

```apache
LoadModule reqtimeout_module modules/mod_reqtimeout.so
RequestReadTimeout handshake=5 header=20-40,MinRate=500 body=20,MinRate=500
```

A connection is penalized at most once. WebSocket upgrades and `CONNECT`
tunnels are not checked after their request header.

#### `RepudiatorConnExempt`

IP addresses or networks (CIDR) excluded from all connection level checks, for
example load balancers, reverse proxies or known shared addresses. Several
values can be given, also in several directives.

```apache
RepudiatorConnExempt 10.0.0.0/8 192.0.2.10 2001:db8::/32
```

Example:

```apache
RepudiatorEarlyReject true
RepudiatorMaxConnsPerIP 200
RepudiatorConnLimitReputation -10
RepudiatorSlowReputation -50
RepudiatorConnExempt 10.0.0.0/8
```

## Peer exchange

Several proxy servers in front of the same applications (e.g. behind a DNS
round robin or a load balancer) can share the reputation of their clients. A
client that is blocked on one node is then blocked on the others as well, and a
client that spreads its requests over all nodes is recognized earlier.

The exchange is **disabled by default**. It is enabled by `RepudiatorPeer`.

### How it works

The request processing never waits for the network. A separate process,
`repudiatord`, is started by the httpd parent process when peers (or a
[statistics server](#statistics-export)) are configured:

- The children queue the addresses of clients worth sharing in a lock-free ring
  in shared memory. If the ring is full or the daemon is not running, the entry
  is dropped and counted.
- Every `RepudiatorPeerInterval`, the daemon reads the current reputation of the
  queued clients and sends it to all peers in UDP packets signed with
  HMAC-SHA256. It never replies to a packet.
- The daemon checks the packets of the peers (sender in the list of peers,
  format, signature, clock difference of at most 30 seconds, no replay) and
  stores the reported values in shared memory. They expire after twice the
  `RepudiatorScanTime` of the sender.
- How the reported values are used depends on `RepudiatorPeerMode` (see
  below).

Each node only sends its own values, never the values it received, so nothing
is counted twice.

**Mode `verdict`** (default): the nodes share their reputation of conspicuous
clients.

- A client is shared when it sent at least `RepudiatorPeerMinCount` requests
  and its own reputation is in the `WARN`, `BLOCK` or POW range, or it got an
  abuse penalty. A client that was shared and recovered is sent once more, so
  the peers see the better value. The reports expire after twice the
  `RepudiatorScanTime` of the sender.
- For each request, the module uses the worse of its own reputation and the
  worst reputation reported by a peer, multiplied by `RepudiatorPeerWeight`.
  "Worse" follows the direction of the thresholds. If the client solved the POW
  challenge on this node, only the penalties of the peers for abuse (error
  ratio, connection limit, slow requests) are taken over.

**Mode `counters`**: the nodes share the counters of all clients, and each node
judges a client as if it had seen all of its requests.

- A client is shared when it sent at least `RepudiatorPeerMinCount` requests
  within the scan window, whatever its reputation, or it got an abuse penalty.
  A client that spreads its requests over the nodes and stays below the
  thresholds on each of them is recognized this way.
- Shared are the number of requests, the average content reputation (IP, ASN,
  user agent, URI, country), the status and abuse reputation and the backend
  time. The reports expire with the scan window of the sender.
- Also shared are the request counts of the networks and ASNs (from the
  [MaxMind databases](#maxmind-databases)) of all clients, once they reach
  `RepudiatorPeerMinCount` on the sender, even if each client stays below it.
  An address that is not in the database is its own network; it is not sent
  separately.
- For each request, the module adds the counters of the peers, multiplied by
  `RepudiatorPeerWeight`, to its own and computes the reputation from the sum:
  the average content reputation over all requests, `RepudiatorPerIPReputation`
  for all requests, `RepudiatorPerNetReputation` and `RepudiatorPerASNReputation`
  for all requests of the network and ASN, the status and abuse reputation and
  the backend time of all nodes. If the client solved the POW challenge on this
  node, the content and status reputation of the peers is left out.
- With [tokens](#tokens-for-external-services), each node also sends per token
  the requests it admitted since its last send and its requests in progress.
  The other nodes take those requests from their bucket and count the requests
  in progress for `conc`, so the [limits](#limits) of a token apply to the
  cluster.
- More clients are sent than in mode `verdict`. Watch `outboxDropped` and raise
  `RepudiatorPeerMaxPackets` if the worst clients don't fit into a send.

The daemon is restarted by the parent process if it exits, and stopped on a
restart or stop of httpd. If it is not running, each child logs a warning once
and the node works with its own data only. The same applies when a peer is not
reachable.

All nodes should use the same thresholds, POW range and
`RepudiatorPOWCookiePassphrase` (otherwise a POW solved on one node is not
accepted by the others; a warning is logged).

### Requirements

- UDP between the nodes on the port of `RepudiatorPeerListen`. Allow it only
  from the other nodes in the firewall.
- Clocks synchronized within 30 seconds (NTP). Packets of a peer whose clock
  differs more are ignored and counted as `packetsRejected`; the daemon logs a
  warning with the difference, at most once per hour and peer.
- The same `RepudiatorPeerSecret` on all nodes.
- On SELinux systems, a port type that httpd may bind (see below).

### SELinux

The daemon runs in the domain of httpd (`httpd_t`), which may bind only the TCP
ports of `http_port_t`. For the port of the statistics export, see
[Statistics export](#statistics-export). Without a policy change, binding the UDP port fails and
the daemon logs the error and exits. The module `packaging/selinux/repudiator.te` adds the
port type `repudiator_port_t` and allows httpd to bind UDP sockets to it. It is
packaged as `mod_repudiator-selinux`; label the port after the installation:

```sh
dnf install mod_repudiator-selinux
semanage port -a -t repudiator_port_t -p udp 7946
```

Use the port of `RepudiatorPeerListen`; a port listed by `semanage port -l`
must be changed with `-m` instead of `-a`. Avoid ports below 1024. Removing the
package also removes the port labels of its port types (`repudiator_port_t`,
`repudiator_stats_port_t`, `repudiator_statd_api_port_t`,
`repudiator_tokend_port_t`) and stops `repudiator-statd` and
`repudiator-tokend`, which can't keep running without it. The same module
confines `repudiator-statd` (see
[SELinux of repudiator-statd](#selinux-of-repudiator-statd)) and
`repudiator-tokend` (see
[SELinux of repudiator-tokend](#selinux-of-repudiator-tokend)).

Without the package, build and load the module by hand (in `packaging/selinux/`):

```sh
dnf install selinux-policy-devel
make -f /usr/share/selinux/devel/Makefile repudiator.pp
semodule -i repudiator.pp
```

To remove it, delete the port label first (`semanage port -d -p udp 7946`),
then run `semodule -r repudiator`.

One denial `{ execmem }` for `httpd_t` per start of httpd comes from the regular
expressions of the module and is harmless (see [`RepudiatorUAReputation`](#repudiatoruareputation)).

A revoke file (`RepudiatorTokenRevokeFile`) outside `/etc/httpd` needs a label
httpd may read, e.g. `httpd_sys_content_t` (`semanage fcontext` and
`restorecon`).

A node may list itself as a peer, so all nodes can use the same configuration;
its own packets are ignored.

An incomplete configuration (`RepudiatorPeer` without `RepudiatorPeerListen`
or without a `RepudiatorPeerSecret` of at least 32 characters) aborts the
startup of httpd. All peer directives are global only.

#### `RepudiatorPeerListen`

Local address and port (`host:port`, IPv6 as `[addr]:port`) on which the daemon
receives the packets of the peers. The socket is bound by the parent process,
so a privileged port works as well.

```apache
RepudiatorPeerListen 10.0.0.1:7946
```

#### `RepudiatorPeer`

Address and port of a peer. Can be repeated and take several addresses; at most
8 peers.

```apache
RepudiatorPeer 10.0.0.1:7946 10.0.0.2:7946 10.0.0.3:7946
```

#### `RepudiatorPeerSecret`

Shared secret with at least 32 characters to sign the packets. Keep the
configuration file that contains it readable for root only, e.g. by putting the
directive into an included file.

```apache
RepudiatorPeerSecret "change-me-to-a-long-random-secret-of-32+-chars"
```

#### `RepudiatorPeerMode`

`verdict` or `counters` (see [How it works](#how-it-works)). All nodes must use
the same mode: packets of the other mode are ignored, counted as
`packetsRejected` and `packetsWrongMode`, and logged once per peer. Default:
`verdict`.

```apache
RepudiatorPeerMode counters
```

#### `RepudiatorPeerInterval`

Milliseconds between two sends of the daemon (`50` to `60000`). Default: `500`.

#### `RepudiatorPeerWeight`

Factor for the reputation (mode `verdict`) or the counters (mode `counters`)
reported by the peers (`0` to `10`). With `0.5` in mode `verdict`, a peer must
report twice the block threshold before a client is blocked here because of
it; in mode `counters`, two requests on a peer count like one here. `0` disables taking over the values of the peers while this
node still sends its own. Default: `1.0`.

#### `RepudiatorPeerMinCount`

Minimum requests of a client within the scan window before its reputation is
shared. Default: `5`.

#### `RepudiatorPeerMaxPackets`

Maximum packets per send and peer (`1` to `1024`, 28 clients per packet). If
more clients are queued, the worst are sent. Default: `64`.

## Emergency mode

Under a volumetric attack (many clients, each with few requests) the request
rate of the whole site rises before single clients reach the BLOCK state. The
emergency mode reacts to the total rate: while it is active,

- `RepudiatorEmergencyPOWAbove` replaces `RepudiatorPOWAboveReputation`, so
  clients have to solve the POW challenge at a better reputation than usual;
- with `RepudiatorEarlyReject true`, connections of clients in the WARN state
  are rejected early as well, not only those in the BLOCK state. As always,
  clients in the POW range are not rejected early: they can still pass by
  solving the challenge.

Nothing else changes: the reputation rules, the thresholds and the token
limits stay the same. The mode is **disabled by default**. It is enabled by
`RepudiatorEmergencyRate`.

### How it works

- The rate counts the requests the module checks (including the POW challenge
  and rejected requests) and the connections rejected early. Counting the
  rejected connections keeps the rate high while the attack lasts, even though
  the early reject takes load off the node.
- A daemon process (the one of the [peer exchange](#peer-exchange), started for
  the emergency mode alone if needed) measures the rate of its node once per
  second. With peers configured, it sends the rate to them in a signed status
  packet, whatever `RepudiatorPeerMode` is set to, and adds the rates of the
  peers to its own. A peer whose status packet is older than 3 seconds no
  longer counts.
- The mode starts when the average total rate of the last 5 seconds reaches
  `RepudiatorEmergencyRate`, and ends when the total rate stayed below 80 % of
  it for 60 seconds.
- Each node decides itself. With the same `RepudiatorEmergencyRate` on all
  nodes they see the same total rate and switch at about the same time. Set it
  on all nodes: a node without it sends no rate to the others.
- If the daemon is not running, the emergency mode is not active.

Choose the threshold from the normal peak rate of all nodes together, for
example two to three times the highest rate of a busy day. The `emergency`
object of the [statistics handler](#statistics-handler) shows the current rate.
With the [statistics export](#statistics-export), the events carry the flag
`emergency` while it is active, and the [dashboard](#dashboard) of
`repudiator-statd` highlights these periods.

#### `RepudiatorEmergencyRate`

Requests per second of all nodes together from which on the emergency mode
starts. `0` disables it. Global only.

Default:

```apache
RepudiatorEmergencyRate 0
```

#### `RepudiatorEmergencyPOWAbove`

Replaces `RepudiatorPOWAboveReputation` while the emergency mode is active (see
[POW configuration](#repudiatorpowbelowreputation)). If it is not set, the POW
range stays the same. Inherited by virtual hosts unless set there.

Example:

```apache
RepudiatorEmergencyRate 5000
RepudiatorEmergencyPOWAbove -50
RepudiatorEarlyReject true
```

## Tokens for external services

External services (partners) that send many requests, e.g. to a tile or an API
service, quickly reach the warning or block threshold. A partner can send a
token in a request header; a valid token dampens the reputation of its
requests.

Tokens are stateless and signed with HMAC-SHA256: every node with the same
secret accepts them, without a database. They can be issued by the self-service
[repudiator-tokend](#token-self-service-repudiator-tokend) or with the script
`tools/repudiator-token` (installed by the packages as
`/usr/sbin/repudiator-token`; it needs `openssl`).

The feature is **disabled by default**. It is enabled by
`RepudiatorTokenSecret`.

### Format

```text
v1.<kid>.<base64url(json)>.<hex HMAC-SHA256(secret, "token|v1.<kid>.<base64url(json)>")>
```

- `kid` names the secret (`RepudiatorTokenSecret <kid> <secret>`), so secrets
  can be rotated: configure the new key and keep the old one until its tokens
  expired.
- `base64url` is the URL safe alphabet (`-`, `_`) without padding.
- The JSON payload:

| Field  | Required | Description                                                                     |
|--------|----------|---------------------------------------------------------------------------------|
| `id`   | yes      | Token id for logs and revocation; letters, digits, `.`, `-`, `_`, at most 64     |
| `exp`  | yes      | Expiry as Unix timestamp                                                        |
| `nets` | no       | Client networks (CIDR); without it the token is valid from any address           |
| `damp` | no       | Factor for the reputation, `0` to `1`; default `0.1`                             |
| `rate` | no       | Requests per second on average; default unlimited                               |
| `burst`| no       | Requests at once (bucket size); default `rate`                                  |
| `conc` | no       | Concurrent requests; default unlimited                                          |

Unknown fields are ignored. Example:

```json
{"id": "partnerA", "exp": 1767225600, "nets": ["203.0.113.0/24"], "damp": 0.1}
```

Creating a token with the script (the secret comes from the environment or a
file, `-S`):

```sh
REPUDIATOR_TOKEN_SECRET='...' tools/repudiator-token -k k2026a -i partnerA -d 90 -n 203.0.113.0/24
```

The partner sends it with every request:

```text
X-Repudiator-Token: v1.k2026a.eyJpZCI6...
```

### Effect

| Part                                                              | With a valid token                         |
|-------------------------------------------------------------------|--------------------------------------------|
| IP, User-Agent, URI, ASN and country reputation                   | × `damp`                                   |
| Per IP, network and ASN, backend time                             | × `damp`                                   |
| Status reputation                                                 | × `RepudiatorTokenStatusDamp` (default 1)   |
| Penalties for abuse (error ratio, connection limit, slow request) | never dampened                             |
| Connection level checks                                           | unchanged; the token is unknown when a connection is accepted |
| POW challenge                                                     | none: `429` with `Retry-After` (scan time) |

### Limits

`rate` and `burst` form a token bucket: it holds up to `burst` requests and
refills with `rate` per second, so a partner may send `burst` requests at once
and `rate` per second on average. `conc` limits the requests in progress. A
request beyond a limit gets `429` with `Retry-After`; this is an agreed limit,
not abuse, so the reputation is not changed. The counters are kept per proxy
server in shared memory (up to 4096 tokens, an entry unused for an hour is
dropped): with several proxies behind a round robin, a partner may reach the
limit on each of them, unless the proxies exchange their counters with
[`RepudiatorPeerMode counters`](#peer-exchange). Then the limits apply to all
proxies together; roughly, because the nodes learn of each other's requests
with the next send (`RepudiatorPeerInterval`), and a lost packet lets more
requests through, never fewer. The automatic suspension stays per proxy.

The warning and block thresholds still apply. The header is removed from the
request, so it never reaches the backend. The id of a valid token is set as the
environment variable `REPUDIATOR_TOKEN_ID`, e.g. for the access log
(`%{REPUDIATOR_TOKEN_ID}e`); a self-service application can count the requests
of a token there and revoke it when a quota is used up.

| Token                                                               | Handling                                                     |
|---------------------------------------------------------------------|--------------------------------------------------------------|
| Malformed, unknown key, wrong signature, client not in `nets`       | Penalty `RepudiatorTokenInvalidReputation`, logged at `notice` |
| Expired, revoked or suspended                                       | Treated as a request without token, logged at `info`         |

### Automatic suspension

A token whose responses show signs of abuse can be suspended automatically:
when the share of responses with a status of `RepudiatorTokenSuspendStatus`
(default `401`, `403`, `429`) within the scan window exceeds the ratio, the
token is suspended for the configured minutes and logged at level `notice`.
`429` includes the module's own replies for exceeded limits, so a partner that
ignores `Retry-After` is suspended as well. A suspended token counts as no
token; it is not penalized. The suspension is kept per proxy server and ends on
a restart of httpd; to block a token permanently, use the revoke file. During a
backend outage, `5xx` responses don't count.

The suspension is **disabled by default**.

#### `RepudiatorTokenSecret`

Key id and secret (at least 32 characters). Repeatable, at most 16 keys. Global
only.

```apache
RepudiatorTokenSecret k2026a "a-long-random-secret-of-at-least-32-characters"
```

#### `RepudiatorTokenHeader`

Request header that carries the token. Default: `X-Repudiator-Token`. Global
only.

#### `RepudiatorTokenRevokeFile`

File with the ids of revoked tokens, one per line; empty lines and lines
starting with `#` are ignored. Each process checks the modification time at
most every 10 seconds and rereads the file when it changed, without a restart.
If the file can't be read, the previous list stays in force and an error is
logged. The file must exist at startup (it may be empty). With several proxy
servers, the file has to be distributed to all of them. Global only.

```apache
RepudiatorTokenRevokeFile /etc/httpd/repudiator-revoked.txt
```

#### `RepudiatorTokenRevokeURL`

URL (`http://host[:port]/path`) of the revocation list of `repudiator-tokend`
(its `RevokeListen`, path `/revoked`). The daemon process repudiatord fetches it
when httpd starts and then every 60 seconds, in a thread of its own (5 seconds
timeout per step), so the requests and the peer exchange never wait for it.

The list is plain HTTP, but signed by `repudiator-tokend` with its `SignKey`:
it is only accepted if that key id and secret are configured with
`RepudiatorTokenSecret`, and if it is not older than the list already stored
(no rollback) nor more than 5 minutes ahead of the local clock. A valid list is
written atomically to `RepudiatorTokenRevokeCache` when its ids change; the
processes read that file like the revoke file. Both lists apply together.

If the list can't be fetched or is refused, the last one stays in force (also
after a restart of httpd, through the cache file) and an error is logged once
until a fetch works again. Allow only the proxy servers to reach the port of the
list in the firewall. Global only.

```apache
RepudiatorTokenRevokeURL http://tokens.example.org:9611/revoked
```

#### `RepudiatorTokenRevokeCache`

File repudiatord keeps the list of `RepudiatorTokenRevokeURL` in. Its directory
must exist and be writable for the httpd user; httpd doesn't start otherwise.
The packages create the default directory. Default:
`/var/lib/mod_repudiator/revoked-url.txt`. Global only.

#### `RepudiatorTokenSuspend`

Minutes a token is suspended, optionally followed by the ratio (more than `0` up
to `1`, default `0.5`) and the minimum number of responses within the scan
window before the ratio is evaluated (default `100`). `0` minutes disables the
suspension. Global only.

```apache
RepudiatorTokenSuspend 15 0.5 100
```

#### `RepudiatorTokenSuspendStatus`

Status codes that count for the suspension. Replaces the default `401 403 429`;
can take several codes and be repeated. Global only.

```apache
RepudiatorTokenSuspendStatus 401 403 429
```

#### `RepudiatorTokenInvalidReputation`

Penalty for a request with an invalid token, added to the reputation of the
client like the other abuse penalties. Default: `0` (none).

#### `RepudiatorTokenStatusDamp`

Factor for the status reputation of requests with a valid token, `0` to `1`.
Default: `1.0` (not dampened).

## Virtual hosts and configuration inheritance

A `<VirtualHost>` inherits the global server configuration and can extend or
override it. The effective configuration of a virtual host is built as follows:

| Directive | Behaviour in a virtual host |
|-----------|-----------------------------|
| `RepudiatorEnabled` | An explicitly set value overrides the global one. Not set anywhere: disabled. |
| `RepudiatorIPReputation`, `RepudiatorUAReputation`, `RepudiatorURIReputation` | Additive: global and virtual-host rules all apply and their reputation values are summed up. |
| `RepudiatorASNReputation`, `RepudiatorCountryReputation`, `RepudiatorStatusReputation` | Virtual-host rules take precedence. A global rule with the same key (ASN, country code, status code) is replaced; all other global rules remain in effect. |
| `RepudiatorWarnReputation`, `RepudiatorBlockReputation`, `RepudiatorPerIPReputation`, `RepudiatorPerNetReputation`, `RepudiatorPerASNReputation`, `RepudiatorScanTime` | Inherited unless set in the virtual host. |
| `RepudiatorWarnHttpReply`, `RepudiatorBlockHttpReply` | Inherited unless set in the virtual host. |
| `RepudiatorPOWUri`, `RepudiatorPOWDifficulty`, `RepudiatorPOWCookieMaxAge`, `RepudiatorPOWAboveReputation`, `RepudiatorPOWBelowReputation`, `RepudiatorEmergencyPOWAbove` | Inherited unless set in the virtual host. |
| `RepudiatorStateTemplateFile`, `RepudiatorPOWTemplateFile` | Inherited unless a template was loaded successfully in the virtual host. |
| `RepudiatorPOWCookiePassphrase` | The virtual-host value if set, otherwise the global value. |
| `RepudiatorASNDatabase`, `RepudiatorCountryDatabase` | Global only. Always taken from the global configuration; settings in a virtual host are ignored. |
| `RepudiatorMaxEntries`, `RepudiatorBackendOutageRatio`, `RepudiatorPeer*`, `RepudiatorEmergencyRate`, `RepudiatorTokenSecret`, `RepudiatorTokenHeader`, `RepudiatorTokenRevokeFile`, `RepudiatorTokenRevokeURL`, `RepudiatorTokenRevokeCache`, `RepudiatorTokenSuspend`, `RepudiatorTokenSuspendStatus` | Global only. Rejected inside a virtual host (configuration error). |
| `RepudiatorEarlyReject`, `RepudiatorMaxConnsPerIP`, `RepudiatorConnLimitReputation`, `RepudiatorSlowReputation` | Inherited unless set in the virtual host. Only effective in the server that accepts the connection (global or first virtual host of an address), see [Connection level protection](#connection-level-protection). |
| `RepudiatorConnExempt` | Additive: global and virtual-host entries all apply. |
| `RepudiatorErrorRatio`, `RepudiatorErrorReputation`, `RepudiatorPerBackendSecondReputation` | Inherited unless set in the virtual host. The counters are kept per IP across all virtual hosts. |

A value counts as set as soon as the directive appears in the virtual host, even
if the value is identical to the built-in default. This makes it possible to
reset a globally changed value to its default:

```apache
RepudiatorWarnReputation -100

<VirtualHost *:443>
    # explicitly back to the default (-200), overrides the global -100
    RepudiatorWarnReputation -200
</VirtualHost>
```

For numeric settings and `RepudiatorPOWUri`, an invalid value is replaced by the
default and also counts as set.

Example with additive and overriding rules:

```apache
RepudiatorEnabled true
RepudiatorASNDatabase /var/lib/GeoIP/GeoLite2-ASN.mmdb

RepudiatorUAReputation ".*badbot.*" -400.0
RepudiatorCountryReputation CN -100.0
RepudiatorCountryReputation DE 50.0

<VirtualHost *:443>
    ServerName shop.example.com

    # additive: badbot (-400) and sqlmap (-500) both apply
    RepudiatorUAReputation ".*sqlmap.*" -500.0

    # replaces the global rule for CN, DE (50.0) stays in effect
    RepudiatorCountryReputation CN 0.0
</VirtualHost>
```

The request counters used for the per-IP, per-network and per-ASN penalties are
keyed by client IP and are not separated per virtual host.

## Example configuration

The following example combines several reputation sources:

```apache
LoadModule repudiator_module modules/mod_repudiator.so

RepudiatorEnabled true

RepudiatorASNDatabase /var/lib/GeoIP/GeoLite2-ASN.mmdb
RepudiatorCountryDatabase /var/lib/GeoIP/GeoLite2-Country.mmdb

RepudiatorWarnReputation -200
RepudiatorBlockReputation -400

RepudiatorPerIPReputation -0.033
RepudiatorPerNetReputation -0.0033
RepudiatorPerASNReputation -0.00033
RepudiatorScanTime 60

RepudiatorWarnHttpReply 429
RepudiatorBlockHttpReply 403

RepudiatorIPReputation 192.168.0.0/16 1000.0
RepudiatorIPReputation 203.0.113.0/24 -100.0

RepudiatorUAReputation ".*MSIE [1-9].0.*" -400.0
RepudiatorURIReputation ".*\\.(env|git|bash(rc|_(history|profile))).*" -1000.0

RepudiatorASNReputation 15169 100.0
RepudiatorCountryReputation DE 100.0
RepudiatorStatusReputation 404 -1.0

RepudiatorPOWUri /rep-pow-challenge
RepudiatorPOWCookiePassphrase change-this-secret
RepudiatorPOWDifficulty 16
RepudiatorPOWCookieMaxAge 3600
RepudiatorPOWAboveReputation -150
RepudiatorPOWBelowReputation -1000

RepudiatorStateTemplateFile /path/to/templates/state.html
RepudiatorPOWTemplateFile /path/to/templates/pow.html
```

## Request processing

The relevant processing path is:

```text
TCP connection
    |
    +--> connection level checks (optional): early reject, connection limit,
    |    slow request detection
    |
    v
HTTP request
    |
    v
Client IP detection
    |
    +--> MaxMind ASN lookup
    |
    +--> MaxMind country lookup
    |
    +--> IP reputation rules
    +--> User-Agent reputation rules
    +--> URI reputation rules
    +--> ASN reputation rules
    +--> Country reputation rules
    |
    +--> IP/network/ASN request counters
    |
    v
Calculate total reputation (including connection level penalties)
    |
    +--> OK
    |
    +--> POW range --> POW challenge
    |
    +--> WARN --> configured warning response
    |
    +--> BLOCK --> configured blocking response
    |
    v
Response filters
    |
    +--> X-Reputation header
    |
    v
Request completion (log transaction)
    |
    +--> HTTP status reputation
```

The rules of the effective (virtual-host) configuration are evaluated before the
shared request counters are locked, so slow regular expressions do not block
concurrent requests while the counters are updated.

The module registers its access checks with Apache and also installs output and
error filters, which add the `X-Reputation` header. When a request is complete,
its final HTTP response status is fed back into the reputation calculation.

## `X-Reputation` header

For requests already tracked by the module, the response can contain:

```text
X-Reputation: WARN (-250.00)
```

Possible states are:

```text
OK
WARN
BLOCK
```

The header therefore provides a convenient way to expose the current
classification and score to downstream components.

## Statistics

`mod_repudiator` maintains persistent aggregate counters for requests, warnings,
blocks and Proof-of-Work activity, including failed POW client-information checks.
The statistics are stored in the Apache runtime directory in the binary file:

```text
repudiator_stats
```

The statistics file is accessed with an exclusive/shared file lock, allowing the
counters to be updated and read while Apache is running. The module periodically
flushes in-process counters to this file.

### Statistics handler

The module provides the handler names `repudiator-stats` and
`application/x-rep-stats`. A GET request returns JSON. For example:

```apache
<Location "/repudiator-stats">
    SetHandler repudiator-stats
</Location>
```

The response has the following structure:

```json
{
  "version": "dev",
  "requests": 12345,
  "blocked": 42,
  "warned": 123,
  "powRequests": 456,
  "powCIFailed": 7,
  "powCompleted": 321,
  "updated": 1726500000
}
```

With the peer exchange enabled, the response contains a `peers` object as well:

```json
"peers": {
  "mode": "counters",
  "daemonAlive": true,
  "packetsSent": 1200,
  "packetsReceived": 1180,
  "packetsRejected": 0,
  "packetsWrongMode": 0,
  "sendErrors": 0,
  "entriesSent": 5400,
  "entriesReceived": 5100,
  "outboxDropped": 0
}
```

With the emergency mode enabled, it contains an `emergency` object:

```json
"emergency": {
  "active": false,
  "threshold": 5000,
  "localRate": 412,
  "totalRate": 1650,
  "since": 1726500000,
  "activations": 1
}
```

`localRate` is the request rate of this node, `totalRate` that of this node and
its peers (requests per second, measured once per second). `since` is the start
of the current or last emergency mode (Unix time, `0` if there was none),
`activations` counts how often it started since httpd was started.

With the statistics export enabled, it contains an `export` object:

```json
"export": {
  "daemonAlive": true,
  "connected": true,
  "eventsSent": 182000,
  "eventsDropped": 0,
  "eventsDiscarded": 0,
  "connects": 1,
  "connectErrors": 0,
  "sendErrors": 0
}
```

`eventsSent` counts the events handed to the network stack; events in flight
are lost when the server closes the connection. `eventsDropped` counts the
events that did not fit into the ring, `eventsDiscarded` those dropped from the
send buffer (it was full, or a line was cut by a lost connection).

`packetsSent` and `entriesSent` count each peer separately. `packetsRejected`
counts packets that failed a check (unknown sender, format, signature, clock,
replay, other `RepudiatorPeerMode`; the latter also in `packetsWrongMode`);
`outboxDropped` counts clients that could not be queued because the
ring was full. The values are reset when httpd restarts.

The fields are:

| Field          | Description                                                     |
|----------------|-----------------------------------------------------------------|
| `version`      | Module version reported by `REP_VERSION`                        |
| `requests`     | Number of processed requests recorded by the persistent counter |
| `blocked`      | Number of requests classified as `BLOCK`                        |
| `warned`       | Number of requests classified as `WARN`                         |
| `powRequests`  | Number of POW challenge requests generated                      |
| `powCIFailed`  | Number of POW submissions rejected by client-information checks |
| `powCompleted` | Number of successfully completed POW challenges                 |
| `updated`      | Unix timestamp of the last statistics update                    |

If the statistics file cannot be opened during module initialization, statistics
processing is disabled and the module logs a warning. The statistics handler then
returns `404`.

> **Security:** Do not expose the statistics handler publicly unless the returned
> aggregate traffic information is intentionally public. Restrict the location with
> your normal Apache access-control mechanisms when necessary.

### Monitoring

`tools/check_repudiator_stats` is a Nagios/Icinga plugin that reads the statistics
handler (needs `curl` and `jq`):

```sh
check_repudiator_stats -h proxy.example.org -s
```

| Option | Meaning                                                                   |
|--------|---------------------------------------------------------------------------|
| `-h`   | Host name (default `localhost`)                                           |
| `-s`   | Use HTTPS                                                                 |
| `-p`   | Port                                                                      |
| `-t`   | Path of the handler (default `repudiator-stats`)                          |
| `-4`   | IPv4 only                                                                 |
| `-v`   | Print the statistics                                                      |
| `-r`   | Share of rejected peer packets above which the check warns (default `5`) |
| `-n`   | Sent peer packets after which no received packet warns (default `100`)   |

It reports the shares of blocked, warned and POW requests. With the peer
exchange it also checks the daemon:

- `CRITICAL` if the daemon is not running.
- `WARNING` if no packet was received from the peers after `-n` sent packets
  (firewall, SELinux, peers down), or if more than `-r` percent of the received
  packets were rejected (different `RepudiatorPeerSecret`, clocks out of sync;
  the latter is also logged in the error log).

The peer counters are added to the performance data as counters (`c`), so the
monitoring can graph their rates.

With the statistics export it reports:

- `CRITICAL` if the daemon is not running.
- `WARNING` if the daemon is not connected to the statistics server.

The event counters of the export are added to the performance data as well.

## Statistics export

The module can send one event per request and per rejected or penalized
connection to a statistics server, which aggregates them into time series and
top lists (sources, targets, URIs, user agents). The export is **disabled by
default**. It is enabled by `RepudiatorStatsServer`.

### How it works

The request processing never waits for the network:

- After the response was sent (`log_transaction`), the child puts the event of
  the request into a lock-free ring in shared memory. The connection level
  checks add an event when they close or penalize a connection. If the ring is
  full, the event is dropped and counted.
- The daemon `repudiatord` (see [Peer exchange](#how-it-works)) drains the ring
  every 100 ms, formats the events as JSON lines (ndjson) and sends them over
  TCP, as signed batches if `RepudiatorStatsSecret` is set. It reconnects with
  a backoff of 1 to 60 seconds; the backoff is reset only after a connection
  lasted 30 seconds, so a server that closes the connection at once (e.g. it
  rejects the node) is retried at most once a minute.
- While the server is slow or not reachable, the events wait in a send buffer
  of 4 MiB. Once it is three quarters full, `OK` and `POW` events are discarded
  first; once it is full, the ring fills up and new events are dropped. `WARN`,
  `BLOCK`, `429` and connection events are kept as long as possible.

Events are exported for the requests the module evaluated and for the requests
of the POW challenge; requests of virtual hosts without `RepudiatorEnabled`
are not exported. The query string is sent only with `RepudiatorStatsQuery On`.

There are two formats:

- **Signed batches** (with `RepudiatorStatsSecret`), for the statistics server
  [`repudiator-statd`](#statistics-server-repudiator-statd). Each batch carries
  the node name, a sequence number and an HMAC-SHA256 with the node's key, so
  the server accepts only events of known nodes and no replayed batches.
- **Plain JSON lines** (without `RepudiatorStatsSecret`), unauthenticated. To
  look at the events, any TCP listener will do, e.g. `nc -lk 9600`, or a
  collector like Vector or Fluent Bit with a TCP source and a JSON decoder.

Neither format is encrypted: use the export in a private network, over
WireGuard or through a local `stunnel`.

### Events

One JSON object per line:

```json
{"time": "2026-12-10T11:25:33.766658Z", "node": "proxy1", "kind": "request", "state": "BLOCK", "ip": "192.0.2.10", "asn": 64500, "country": "DE", "vhost": "www.example.org", "local": "198.51.100.1:443", "host": "www.example.org", "token": null, "backend": "http://10.0.0.5:8080", "method": "GET", "uri": "/wp-login.php", "ua": "Mozilla/5.0", "status": 403, "duration": 0.000412, "bytesSent": 1532, "requestLength": 0, "reputation": -1234.50, "abuse": 0.00}
{"time": "2026-12-10T11:25:34.120004Z", "node": "proxy1", "kind": "connection", "state": "SLOW", "ip": "192.0.2.11", "asn": 64501, "country": "NL", "vhost": "www.example.org", "local": "198.51.100.1:443", "abuse": -50.00}
```

| Field           | Description                                                                                              |
|-----------------|----------------------------------------------------------------------------------------------------------|
| `time`          | Start of the request or time of the connection event (UTC)                                               |
| `node`          | Host name of the node                                                                                    |
| `kind`          | `request` or `connection`                                                                                |
| `state`         | Requests: `OK`, `WARN`, `BLOCK`, `POW`, `429`. Connections: `REJECT`, `CONNLIMIT`, `SLOW`                |
| `ip`            | Client address, anonymized with `RepudiatorStatsAnonymize`                                               |
| `asn`           | Autonomous system (`0` if unknown)                                                                       |
| `country`       | Country code, `null` if unknown                                                                          |
| `vhost`         | `ServerName` of the virtual host (connections: of the base server of the address)                        |
| `local`         | Local address and port                                                                                   |
| `host`          | `Host` header                                                                                            |
| `token`         | ID of a valid token                                                                                      |
| `backend`       | Balancer member or `scheme://host:port` of a proxied request; `null` if the module rejected the request   |
| `method`, `uri` | Method and path, with the query string only with `RepudiatorStatsQuery On` (truncated to 255 bytes)     |
| `ua`            | User-Agent (truncated to 255 bytes)                                                                      |
| `status`        | Final status after internal redirects                                                                    |
| `duration`      | Seconds until the response was sent                                                                      |
| `bytesSent`     | Bytes of the response body                                                                               |
| `requestLength` | `Content-Length` of the request                                                                          |
| `reputation`    | Reputation used for the decision, `null` for requests of the POW challenge and token limits              |
| `abuse`         | Abuse reputation of the client; connections: the penalty of the event                                    |
| `flags`         | Only if set: `token`, `powPassed` (passed the challenge), `powSolved`, `powFailed` (client check failed), `emergency` (emergency mode active) |
| `sample`        | Only for sampled requests: the share that is exported (`RepudiatorStatsSample`, `RepudiatorStatsSamplePOW`) |

Strings are truncated without cutting a UTF-8 sequence; invalid UTF-8 is
replaced by U+FFFD, so every line is valid JSON.

### Data protection

The events contain personal data (IP addresses, user agents, URIs). Keep the
statistics server and its retention in line with your data protection rules.
Two directives reduce what leaves the node:

- The query string, which often holds search terms, session IDs or e-mail
  addresses, is cut off unless `RepudiatorStatsQuery On` is set.
- `RepudiatorStatsAnonymize truncate` cuts the address to its network (IPv4
  `/24`, IPv6 `/48`). `RepudiatorStatsAnonymize hmac` replaces it by a keyed
  hash (32 hex digits); the same address gives the same value on all nodes with
  the same `RepudiatorStatsAnonymizeSecret`, so top lists still work, but the
  address can't be read from it without the key. Both are pseudonymization, not
  anonymization in the legal sense: ASN, country, user agent and the time remain.

The daemon anonymizes when it formats the events; the address never leaves the
node in clear text. IPv4-mapped IPv6 addresses are treated as IPv4, and an
address that can't be parsed is exported as `null`.

### SELinux

`httpd_t` may connect only to a few port types unless the boolean
`httpd_can_network_connect` is on. The module of `mod_repudiator-selinux`
adds the port type `repudiator_stats_port_t` instead; label the port of the
statistics server:

```sh
semanage port -a -t repudiator_stats_port_t -p tcp 9600
```

Without it, the daemon logs `couldn't connect to stats server ... Permission
denied` and keeps retrying.

All directives are global only.

#### `RepudiatorStatsServer`

Address and port of the statistics server (`host:port`, IPv6 as
`[addr]:port`). The name is resolved when the configuration is read.

```apache
RepudiatorStatsServer 10.0.0.10:9600
```

#### `RepudiatorStatsSample`

Share of the `OK` requests that are exported (`0` to `1`). Requests with an
abuse reputation are always exported. Default: `1`. The exported events carry
the share in the field `sample`, so the receiver can scale them up.

#### `RepudiatorStatsSamplePOW`

Share of the `POW` requests that are exported (`0` to `1`): redirects to the
challenge and requests of the challenge itself. They can be the majority of all
requests during an attack. Default: `1`.

#### `RepudiatorStatsBuffer`

Events the shared memory holds until the daemon takes them (`1024` to
`1048576`, about 1 KB each). Default: `16384` (16 MB).

#### `RepudiatorStatsQuery`

`On` exports the URI with its query string. Default: `Off`.

#### `RepudiatorStatsAnonymize`

How the client address is exported: `Off` (as is), `truncate` (IPv4 `/24`,
IPv6 `/48`) or `hmac` (HMAC-SHA256 with `RepudiatorStatsAnonymizeSecret`, the
first 16 bytes as hex). See [Data protection](#data-protection). Default: `Off`.

```apache
RepudiatorStatsAnonymize        hmac
RepudiatorStatsAnonymizeSecret  ${REPUDIATOR_STATS_ANON_SECRET}
```

#### `RepudiatorStatsAnonymizeSecret`

Key for `RepudiatorStatsAnonymize hmac`, at least 32 characters; httpd doesn't
start without it. Use the same key on all nodes and a different one than for
the peers and tokens. Changing it changes all hashes, which also breaks the
continuity of the statistics.

#### `RepudiatorStatsSecret`

Key of this node at `repudiator-statd`, at least 32 characters. With it, the
events are sent as signed batches instead of plain JSON lines. The server
configuration lists the same key with the host name of the node; use a
different key for each node and not the one of `RepudiatorStatsAnonymizeSecret`
(the server could otherwise compute the hashed addresses).

```apache
RepudiatorStatsSecret ${REPUDIATOR_STATS_SECRET}
```

## Statistics server (repudiator-statd)

`repudiator-statd` receives the events of all nodes and stores them in SQLite.
It is a standalone service and can run on any host the nodes can reach.

### Installation

The package `repudiator-statd` (RPM for Rocky Linux 8, 9 and 10, needs EPEL and,
for libmicrohttpd, CRB or PowerTools; DEB for Debian 13 and Ubuntu 24.04, see
[Packages](#packages)) installs the server, a systemd unit and the dashboard.
It neither enables nor starts the server, the nodes have to be configured
first:

```sh
dnf install repudiator-statd           # or: apt install ./repudiator-statd_<version>-1.debian13_amd64.deb
vi /etc/repudiator-statd.conf          # one Node line per node
repudiator-statd -t                    # check the configuration
systemctl enable --now repudiator-statd
journalctl -u repudiator-statd
```

| Path                                              | Content                                                    |
|---------------------------------------------------|------------------------------------------------------------|
| `/usr/sbin/repudiator-statd`                      | Server                                                     |
| `/etc/repudiator-statd.conf`                      | Configuration (`root:repudiator-statd`, `0640`: it holds the node secrets) |
| `/var/lib/repudiator-statd/`                      | Database (owned by the user `repudiator-statd`)            |
| `/usr/share/repudiator-statd/dashboard/`          | Dashboard (static files, see [Dashboard](#dashboard))      |
| `/usr/share/doc/repudiator-statd/repudiator-statd-httpd.conf` | Example for the Apache in front of the dashboard |

The unit runs the server as the user `repudiator-statd` with a read-only file
system except `/var/lib/repudiator-statd`, without capabilities and with a
system call filter. It checks the configuration before the start (`-t`) and
restarts the server after a failure. A `Database` outside
`/var/lib/repudiator-statd` needs `ReadWritePaths=` in a drop-in
(`systemctl edit repudiator-statd`). Open the `Listen` port for the nodes in
the firewall, e.g. `firewall-cmd --permanent --add-port=9600/tcp`. An upgrade
restarts a running server.

#### SELinux of repudiator-statd

The module of `mod_repudiator-selinux` (see [SELinux](#selinux)) confines the
server in the domain `repudiator_statd_t`: it may read its configuration,
write its database and bind the ports labeled `repudiator_stats_port_t`
(`Listen`, the same type the nodes connect to) and
`repudiator_statd_api_port_t` (`ApiListen`). httpd may connect to the API port,
for the `ProxyPass` of the dashboard, whose files are labeled
`httpd_sys_content_t`. Install the package and label the ports:

```sh
dnf install mod_repudiator-selinux
semanage port -a -t repudiator_stats_port_t -p tcp 9600
semanage port -a -t repudiator_statd_api_port_t -p tcp 9601
restorecon -R /usr/sbin/repudiator-statd /etc/repudiator-statd.conf /var/lib/repudiator-statd \
    /usr/share/repudiator-statd
systemctl restart repudiator-statd
```

The `restorecon` is only needed if `repudiator-statd` was installed before the
policy module. Check with `ps -eZ | grep repudiator-statd`
(`repudiator_statd_t`); denials show up in `ausearch -m AVC -ts recent`.

### Building

Needs the development files of APR, SQLite 3.25 or later and libmicrohttpd
(`apr-devel`, `sqlite-devel`, `libmicrohttpd-devel`; on Rocky Linux in the CRB
repository; Rocky Linux 8 has SQLite 3.26):

```sh
make -C statd
statd/repudiator-statd -c conf/repudiator-statd.conf -t   # check the configuration
statd/repudiator-statd -c conf/repudiator-statd.conf      # runs in the foreground, logs to stderr
```

Options: `-c` configuration file (default `/etc/repudiator-statd.conf`), `-t`
check the configuration, `-d` debug log, `-v` version, `--suggest` print the
[rule suggestions](#rule-suggestions) (with `--days n` for another range,
`--show-handled` to list the rules the module handles already as well) and
exit. It stops on `SIGTERM` or `SIGINT` after committing the pending events.

### Configuration

One directive per line, `#` starts a comment (see
[`conf/repudiator-statd.conf`](conf/repudiator-statd.conf)):

| Directive             | Default                              | Description                                                         |
|-----------------------|--------------------------------------|---------------------------------------------------------------------|
| `Listen host:port`    | `0.0.0.0:9600`                       | Address the nodes connect to                                        |
| `ApiListen host:port` | `127.0.0.1:9601`                     | Address of the HTTP API (see [API](#api))                           |
| `Database path`       | `/var/lib/repudiator-statd/stats.db` | SQLite database, created if missing (WAL mode)                      |
| `Node name secret`    | –                                    | A node that may send: its host name and `RepudiatorStatsSecret`     |
| `RawRetention days`   | `7`                                  | Days the raw events are kept                                        |
| `RawSample share`     | `0.01`                               | Share of the `OK` and `POW` events without abuse kept as raw events |
| `MinuteRetention days`| `7`                                  | Days the aggregates per minute are kept                             |
| `HourRetention days`  | `90`                                 | Days the aggregates per hour are kept                               |
| `MaxConnections n`    | `64`                                 | Connections at the same time                                        |
| `SuggestDays days`    | `7`                                  | Default range of the [rule suggestions](#rule-suggestions), at most `HourRetention` |
| `SuggestMinCount n`   | `50`                                 | Requests a key needs in the range                                   |
| `SuggestMinHours n`   | `3`                                  | Hours a key needs in the range                                      |
| `SuggestMinAddresses n` | `5`                                | Distinct client addresses a key needs                               |
| `SuggestMinShare share` | `0.95`                             | Share of the requests that failed (4xx) or that the module acted on |
| `SuggestMinGroup n`   | `3`                                  | Paths that make a common pattern (directory, extension, hidden segment) |
| `SuggestWeights high medium low` | `-1000 -400 -150`         | Reputation of the suggested rules by confidence                     |
| `SuggestIgnore path\|ua\|asn regex` | `path ^/rep-pow-challenge($\|\?)` | Keys that are never suggested (POSIX ERE, case-insensitive, no spaces: use `[[:space:]]`); repeatable, the default stays |

At least one `Node` is required. The node name is the host name of the node
(`hostname`), as it appears in the `node` field of the events.

### Receiving

For every batch, the server checks the header, looks up the key by the node
name, verifies the HMAC and accepts the batch only if its epoch (start of the
node's daemon) and sequence number are greater than those of the last batch of
that node. Otherwise it logs the reason (`unknown node`, `invalid HMAC`,
`replayed or old batch`, `invalid batch header`) and closes the connection;
the node reconnects with its backoff. A connection that sends no valid batch
within 10 seconds is closed.

Right after connecting and after 30 seconds without events, the node sends an
empty batch as heartbeat: it authenticates the connection at once and updates
`last_seen`. A connection of a node that sent nothing for 120 seconds is
closed (half-open connections).

There is no acknowledgement: a batch counts as sent at the node once the
kernel took it. The events of rejected batches (e.g. a wrong key) are lost;
watch the statd log, the `rejected` column of `nodes` and a growing `connects`
counter in the module's statistics.

The node name of the batch is stored with the events, not the `node` field of
the JSON lines. The stream state of each node (epoch, sequence, last batch,
address, counters) is kept in the table `nodes` and survives a restart.

### Raw events

The table `events` holds one row per kept event; `time` is in microseconds
since 1970 (UTC), `flags` a comma separated list. Kept are all events the
module acted on (`WARN`, `BLOCK`, `429`, connection events, events with an
abuse reputation or `powFailed`) and a sample (`RawSample`) of the others.
Raw events older than `RawRetention` days are deleted once an hour.

```sh
sqlite3 /var/lib/repudiator-statd/stats.db \
  "SELECT datetime(time / 1000000, 'unixepoch'), node, state, ip, uri FROM events ORDER BY time DESC LIMIT 20"
```

### Aggregates

All events, not only the kept raw events, are counted by the minute of their
`time`. Events of sampled requests (field `sample`) count `1 / sample`, so the
counts are estimates of all requests. `time` is the start of the minute or hour
in seconds since 1970 (UTC).

| Table           | Content                                                                                       |
|-----------------|-----------------------------------------------------------------------------------------------|
| `counts_minute` | Per minute, node, `vhost`, `backend`, `token`, `kind`, `state` and `status`: `count` (scaled), `events` (received), `bytes` and `duration` (sums, scaled); missing values are empty strings |
| `top_minute`    | Per minute and dimension (`ip`, `asn`, `country`, `path`, `ua`): the 50 most frequent keys with `count`, `acted` (part the module acted on: everything but `OK` requests) and `error`; for `asn`, `path` and `ua` also `ok` (passed on and answered with 2xx or 304), `fail` (passed on and answered with 4xx) and `ips` (estimate of the distinct client addresses, 32 bytes), plus up to 10 more keys with the most `fail` and 10 with the most `acted` |
| `emergency_minute` | Per minute and node: `events` received with the flag `emergency` (the node was in the [emergency mode](#emergency-mode)) |
| `counts_hour`, `top_hour`, `emergency_hour` | The minutes summed up per hour; top lists with 100 entries per dimension, for `asn`, `path` and `ua` plus up to 50 with the most `fail` and 50 with the most `acted` |

The top lists are counted with the Space-Saving algorithm: at most 1000 keys
per dimension and minute are held in memory, however many addresses an attack
uses. A key with more than a thousandth of the events of the minute is never
dropped, and its real count lies between `count - error` and `count`.
The hourly lists add up the minute lists and so underestimate keys that are
frequent over the hour but rarely in a minute's top 50. For the exact view of
what the module acted on, query the raw events. `path` is the URI without query
string, with segments that are ids (digits only, or at least 16 hex digits and
dashes such as UUIDs) replaced by `{id}`: `/user/123/edit` becomes
`/user/{id}/edit`.

The counters are written with every commit and the top lists of a minute 5
seconds after it ended. An hour is summed up 2 minutes after it ended, and
again if events for it arrive later (e.g. a node's backlog). Events older than
`MinuteRetention` aren't counted. Minutes older than `MinuteRetention` and
hours older than `HourRetention` days are deleted once an hour.

```sh
# requests per state in the last hour
sqlite3 /var/lib/repudiator-statd/stats.db \
  "SELECT state, round(sum(count)) FROM counts_minute WHERE time >= strftime('%s', 'now') - 3600 GROUP BY state"
# top client addresses of the last hour
sqlite3 /var/lib/repudiator-statd/stats.db \
  "SELECT key, round(sum(count)), round(sum(acted)) FROM top_minute WHERE dim = 'ip'
   AND time >= strftime('%s', 'now') - 3600 GROUP BY key ORDER BY 2 DESC LIMIT 20"
```

### API

The API answers `GET` requests on `ApiListen` with JSON (`/metrics` with the
Prometheus text format). It has no login of its own: keep it on localhost and
let a web server in front of it handle TLS and authentication, e.g.:

```apache
<Location /stats/api/>
    ProxyPass http://127.0.0.1:9601/api/
    AuthType Basic
    AuthName "Statistics"
    AuthUserFile /etc/httpd/stats.htpasswd
    Require valid-user
</Location>
```

It runs in a thread of its own with a read-only connection to the database:
queries don't hold up the receiving. Times are seconds since 1970 (UTC). `from`
and `to` default to the last hour; ranges longer than 6 hours are answered from
the hours unless `step` is given. The counters are current within a second;
the top lists of a minute appear 5 seconds after it ended.

| Endpoint | Parameters | Answer |
|----------|------------|--------|
| `/api/nodes` | – | The configured nodes: `address`, `lastSeen`, `epoch`, `seq`, `batches`, `events`, `rejected`, `connected` (a batch within the last 90 seconds), `emergency` (events in the emergency mode in the current or the last complete minute) |
| `/api/timeseries` | `from`, `to`, `step` (`minute`, `hour`), `by` (`state` (default), `node`, `vhost`, `backend`, `token`, `kind`, `status`, `none`), filters `node`, `vhost`, `backend`, `token`, `kind`, `state`, `status` | `series`: per key the `points` `[time, count, events, bytes, duration]` (count, bytes and duration scaled up for sampled requests) |
| `/api/top` | `dim` (`ip`, `asn`, `country`, `path`, `ua`), `from`, `to`, `step`, `limit` (default 20, at most 1000) | `entries` with `key`, `count`, `acted`, `error` (for `asn`, `path` and `ua` also `ok`, `fail`), largest first |
| `/api/emergency` | `from`, `to`, `step` | `nodes`: per node in the emergency mode the `points` `[time, events]` of the minutes or hours with events in the emergency mode |
| `/api/events` | `from`, `to`, `limit` (default 100, at most 1000), filters `ip`, `node`, `kind`, `state`, `vhost`, `status` | Raw events, newest first, with the fields of the [events](#events) (`flags` comma separated) |
| `/api/suggestions` | `days` (default `SuggestDays`, at most `HourRetention`) | [Rule suggestions](#rule-suggestions): `suggestions` with `type` (`uri`, `ua`, `asn`), `kind`, `pattern`, `directive` (the configuration line), `confidence`, `weight`, `covered`, `count`, `acted`, `fail`, `ok`, `share`, `addresses`, `hours`, `keys`, `examples`; `checked` (`keys`, `raw`: what the counter check compared with), `dropped`, `ignored` (keys matched by `SuggestIgnore`) |
| `/metrics` | – | Per node `repudiator_statd_node_connected`, `_last_seen_seconds`, `_batches_total`, `_events_total`, `_rejected_total`; `repudiator_statd_events_last_minute{kind, state}`; per node `repudiator_emergency_events` (events of the last complete minute in the emergency mode, 0 if none) |

Invalid parameters give `400` with `{"error": "..."}`.

```sh
curl -s 'http://127.0.0.1:9601/api/top?dim=ip&limit=10' | jq
curl -s "http://127.0.0.1:9601/api/timeseries?from=$(($(date +%s) - 86400))&by=node" | jq
curl -s 'http://127.0.0.1:9601/api/events?state=BLOCK&limit=20' | jq
```

### Rule suggestions

statd suggests rules for paths, User-Agents and ASNs that fail again and again,
from many addresses and over many hours, but never succeed: typically scanners
looking for `/wp-login.php`, `/.env` or `/phpmyadmin/`. The suggestions are
computed on request (`repudiator-statd --suggest`, `/api/suggestions`, the
dashboard) from the top lists of the range; nothing is applied. Check every
rule before adding it to the configuration of mod_repudiator.

1. Keys matched by a `SuggestIgnore` pattern of their kind are never
   candidates; by default that is the challenge URI of the module
   (`^/rep-pow-challenge($|\?)`). Add the URI with `SuggestIgnore path` if
   `RepudiatorPOWUri` is set to another one. Any other key (normalized path,
   User-Agent, ASN) is a candidate with at least
   `SuggestMinCount` requests, `SuggestMinHours` hours and
   `SuggestMinAddresses` distinct addresses in the range, at least
   `SuggestMinShare` of its requests failed (4xx) or acted on by the module,
   and no request answered with 2xx or 304 (ASNs: at most 1 %).
2. Candidate paths with a common hidden segment (`/.env`, `/.git/`), a common
   first directory or a common extension make one rule if at least
   `SuggestMinGroup` of them do; directories with a common beginning are
   merged (`^/wp-(admin|includes)/`). User-Agents of a common product make one
   rule (`^python-requests([/ ;(]|$)`). The other candidates become exact
   rules (`^/wp-login\.php($|\?)`), ASNs always.
3. Counter check: every pattern is matched, case-insensitively like the
   module, against the keys of the top lists answered with 2xx or 304 and
   against the raw events answered with 2xx or 304 (the full URI with query
   string). A pattern that matches any of them is not suggested; a group falls
   back to its single keys. So a `.php` file that is served successfully stops
   the rule `\.php($|\?)`.
4. Confidence: high with at least 99 % failed or acted on and 4 times the
   minimum addresses and hours, medium with twice the addresses and hours,
   low otherwise; ASNs at most medium. The weight comes from
   `SuggestWeights`. Rules whose requests the module already acted on to at
   least 90 % are marked as covered: the JSON lists them with `covered`, the
   text output only counts them, and lists them commented out with
   `--show-handled`.

```sh
repudiator-statd --suggest              # the last SuggestDays days
repudiator-statd --suggest --days 30
repudiator-statd --suggest --show-handled   # also the rules the module handles already
curl -s 'http://127.0.0.1:9601/api/suggestions?days=7' | jq -r '.suggestions[].directive'
```

The text output can be pasted into the configuration as it is (patterns in
double quotes, backslashes doubled for Apache):

```apache
# Paths
RepudiatorURIReputation "^/wp-(admin|includes)/" -1000.0
#   high confidence: 1200 requests, 100.0 % failed or acted on, about 45 addresses, 40 hours, 6 paths
RepudiatorURIReputation "/\\.(aws|env|git)(/|$|\\?)" -1000.0
#   high confidence: 1000 requests, 100.0 % failed or acted on, about 45 addresses, 40 hours, 5 paths
```

Limits: the suggestions see only what the top lists hold (keys that are rare
in every minute and hour are missing) and the raw events are a sample of the
successful requests (`RawSample`), so a path that succeeds rarely may be
missing from the counter check; the address estimate has an error of about
18 % above 80 addresses and counts anonymized addresses
(`RepudiatorStatsAnonymize truncate`) as one per network. The paths are the
normalized ones (`{id}` becomes `[^/]+`). The suggestions are global, for all
virtual hosts: add a rule to a virtual host instead if it should only apply
there.

### Dashboard

The dashboard is a static page (HTML, JavaScript, CSS) that reads the API.
It shows the nodes, the events by state over time with totals, a breakdown by
node, virtual host, backend, status or kind, the top lists, the raw events of
one address, the use of the tokens and, on request, the
[rule suggestions](#rule-suggestions) with a copy button per rule (the rules the module handles already
are only counted, a button shows them). Time steps in which a node was in the
[emergency mode](#emergency-mode) are highlighted in the charts, and a notice
at the top names the nodes that are in it now. The page is in German or English after the
browser's language, light or dark after the system setting. It refreshes every
30 seconds.

Build it with the template tool chain (Node.js) into `dist/dashboard`:

```sh
npm install
npm run dashboard
```

The package `repudiator-statd` ships the built files in
`/usr/share/repudiator-statd/dashboard` and the Apache configuration below as
`/usr/share/doc/repudiator-statd/repudiator-statd-httpd.conf`.

The sources are in `dashboard/src` and can be adapted. The page loads the API
from `api/` relative to its own address (`<meta name="repudiator-api">` in
`index.html` changes it), so serve both under one path, e.g. with the files in
`/usr/share/repudiator-statd/dashboard`:

```apache
Alias /stats/ /usr/share/repudiator-statd/dashboard/
ProxyPass /stats/api/ http://127.0.0.1:9601/api/

<Location /stats/>
    AuthType Basic
    AuthName "Statistics"
    AuthUserFile /etc/httpd/stats.htpasswd
    Require valid-user
</Location>
<Directory /usr/share/repudiator-statd/dashboard>
    Require all granted
    <IfModule mod_headers.c>
        <Files "index.html">
            Header set Cache-Control "no-cache"
        </Files>
        <FilesMatch "\.[0-9a-f]{8}\.(js|css|svg)$">
            Header set Cache-Control "max-age=31536000, immutable"
        </FilesMatch>
    </IfModule>
</Directory>
```

The script and style sheet carry a hash of their content in their names
(`dashboard.<hash>.js`), and `index.html` is sent with `Cache-Control:
no-cache`, so a browser shows a new version of the dashboard right after an
update. The headers need `mod_headers`.

`Require all granted` in `<Directory>` only lets Apache serve the files; the
`<Location>` with `Require valid-user` still applies to every request under
`/stats/`, including the API. Serve it over TLS only: Basic Auth sends the
password with every request. On SELinux systems, httpd needs the API port
labeled `repudiator_statd_api_port_t` (see
[SELinux of repudiator-statd](#selinux-of-repudiator-statd)); otherwise the proxy fails with `503` and an AVC denial.

Everything the page shows from the API is inserted as text, never as HTML:
user agents, paths and host names come from clients.

## Token self-service (repudiator-tokend)

`repudiator-tokend` issues the [tokens](#tokens-for-external-services) without
manual work on the command line:

1. A partner applies through a form (name, e-mail address, organization,
   purpose, optionally networks and the requests needed) and confirms the
   e-mail address with the link of a mail (valid `ConfirmHours`).
2. The admin gets a mail (`AdminMail`), checks the request in the admin view,
   sets the token id, expiry, networks, limits and an optional quota, and
   approves or rejects it.
3. The partner gets a retrieval link (valid `RetrieveDays`) and sees the token
   once. Only a hash of the link is stored, not the token: a lost token is
   issued anew.

It also serves the signed revocation list the proxies fetch
(`RepudiatorTokenRevokeURL`), reminds the holders before the expiry with a link
to a prefilled renewal request and, with
[repudiator-statd](#statistics-server-repudiator-statd), suspends tokens over
their quota. It is a standalone service with an SQLite database; the pages are
served by a web server in front of it, which also does TLS and the login of
the admins.

### Installation

The package `repudiator-tokend` (RPM for Rocky Linux 8, 9 and 10, needs EPEL and,
for libmicrohttpd, CRB or PowerTools; DEB for Debian 13 and Ubuntu 24.04, see
[Packages](#packages)) installs the service, a systemd unit, the mail templates
and the pages. It needs a local MTA (`sendmail`). It neither enables nor starts
the service, the keys have to be configured first:

```sh
dnf install repudiator-tokend           # or: apt install ./repudiator-tokend_<version>-1.debian13_amd64.deb
vi /etc/repudiator-tokend.conf          # TokenSecret, PublicUrl, MailFrom, AdminMail
repudiator-tokend -t                    # check the configuration
systemctl enable --now repudiator-tokend
journalctl -u repudiator-tokend
```

| Path                                                    | Content                                                         |
|---------------------------------------------------------|-----------------------------------------------------------------|
| `/usr/sbin/repudiator-tokend`                           | Service                                                         |
| `/etc/repudiator-tokend.conf`                           | Configuration (`root:repudiator-tokend`, `0640`: it holds the token secrets) |
| `/etc/repudiator-tokend/mail/`                          | Mail templates (`de/`, `en/` for the users, `admin/`)           |
| `/var/lib/repudiator-tokend/`                           | Database (owned by the user `repudiator-tokend`)                |
| `/usr/share/repudiator-tokend/web/`                     | Pages: form, confirmation, retrieval, admin view (`admin/`)     |
| `/usr/share/doc/repudiator-tokend/repudiator-tokend-httpd.conf` | Example for the Apache in front of the pages            |

The unit runs the service as the user `repudiator-tokend`, with `/usr` and
`/etc` read-only and its own `/tmp`. It is less strict than the unit of
`repudiator-statd`: `sendmail` needs its setuid or setgid bit (`postdrop` of
Postfix, `exim4`), which `NoNewPrivileges=` and the options implying it would
switch off. On SELinux systems the policy module confines the service (see
below). It checks the configuration before the start (`-t`) and restarts the
service after a failure; an upgrade restarts a running service.

Use the same key id and secret as `RepudiatorTokenSecret` on the proxies for
`TokenSecret`. To use the revocation list, set `RevokeListen`, open its port
for the proxies only and configure them:

```apache
RepudiatorTokenRevokeURL http://tokens.example.org:9611/revoked
```

The packages of the module create the directory of
`RepudiatorTokenRevokeCache`, `/var/lib/mod_repudiator`, owned by the httpd
user.

### Apache in front

The example `repudiator-tokend-httpd.conf` serves the pages under `/tokens/`
and passes `/tokens/api/` to `ApiListen`. The form, the confirmation and the
retrieval are public. `/tokens/admin/` and `/tokens/api/admin/` need a login
(Basic authentication in the example; LDAP, OpenID Connect or Shibboleth work
as long as they set `REMOTE_USER`); for the admin API, Apache passes the user
in `X-Remote-User` (`AdminUserHeader`) and removes that header from all other
requests. The admin view shows the user and writes it to the audit log.
Scripts and style sheets carry a hash of their content in their names, and
the pages are sent with `Cache-Control: no-cache`, so a browser shows new
pages right after an update.

```sh
cp /usr/share/doc/repudiator-tokend/repudiator-tokend-httpd.conf /etc/httpd/conf.d/
htpasswd -c /etc/httpd/tokens.htpasswd <admin>
systemctl reload httpd
```

On Debian and Ubuntu the example is for `/etc/apache2/conf-available/`
(`a2enmod proxy_http headers && a2enconf repudiator-tokend-httpd`). Set
`PublicUrl` to the URL of `/tokens/` as the users reach it, e.g.
`https://tokens.example.org/tokens/`; the links in the mails are built from it.

`repudiator-tokend` takes the admin header and `X-Forwarded-For` only from a
`TrustedProxy` (default: localhost). The API has no login of its own: keep
`ApiListen` on localhost, and keep in mind that every local user of the host
can reach the admin API with a forged header.

#### SELinux of repudiator-tokend

The module of `mod_repudiator-selinux` (see [SELinux](#selinux)) confines the
service in the domain `repudiator_tokend_t`: it may read its configuration
and mail templates, write its database, bind the ports labeled
`repudiator_tokend_port_t` (`ApiListen` and `RevokeListen`), connect to the API
port of statd (`repudiator_statd_api_port_t`, for the quotas, also on another
host) and send mails through `sendmail`. httpd may connect to
`repudiator_tokend_port_t`, for the `ProxyPass` and for the daemon of the
module fetching the revocation list; the pages are labeled
`httpd_sys_content_t` and `/var/lib/mod_repudiator` `httpd_var_lib_t`. Install
the package and label the ports:

```sh
dnf install mod_repudiator-selinux
semanage port -a -t repudiator_tokend_port_t -p tcp 9610
semanage port -a -t repudiator_tokend_port_t -p tcp 9611
restorecon -R /usr/sbin/repudiator-tokend /etc/repudiator-tokend.conf /etc/repudiator-tokend \
    /var/lib/repudiator-tokend /usr/share/repudiator-tokend /var/lib/mod_repudiator
systemctl restart repudiator-tokend
```

With quotas and statd on another host, label its API port on this host as
well (`semanage port -a -t repudiator_statd_api_port_t -p tcp 9601`). The
`restorecon` is only needed if the packages were installed before the policy
module. Check with `ps -eZ | grep repudiator-tokend` (`repudiator_tokend_t`);
denials show up in `ausearch -m AVC -ts recent`.

### Building

Needs the same development files as [repudiator-statd](#building) and
Node.js for the pages:

```sh
make -C tokend
npm run tokend                                            # pages to dist/tokend
tokend/repudiator-tokend -c conf/repudiator-tokend.conf -t   # check the configuration
tokend/repudiator-tokend -c conf/repudiator-tokend.conf      # runs in the foreground, logs to stderr
```

Options: `-c` configuration file (default `/etc/repudiator-tokend.conf`), `-t`
check the configuration, `-d` debug log, `-v` version, and `-g id=ID
(exp=TIME | days=N) [nets=CIDR,...] [damp=F] [rate=R] [burst=B] [conc=C]
[kid=KID]` to print a token signed with the configured key without storing it
(like `repudiator-token`). It stops on `SIGTERM` or `SIGINT`.

### Configuration

One directive per line, `#` starts a comment (see
[`conf/repudiator-tokend.conf`](conf/repudiator-tokend.conf)):

| Directive                  | Default                                | Description                                                              |
|----------------------------|----------------------------------------|--------------------------------------------------------------------------|
| `ApiListen host:port`      | `127.0.0.1:9610`                       | Address of the HTTP API for the pages; no login, keep it on localhost    |
| `RevokeListen host:port`   | off                                    | Address of the revocation list for the proxies (`GET /revoked`)          |
| `Database path`            | `/var/lib/repudiator-tokend/tokend.db` | SQLite database, created if missing (WAL mode)                           |
| `TokenSecret kid secret`   | –                                      | Key of the tokens, as `RepudiatorTokenSecret` (at least 32 characters); repeatable |
| `SignKey kid`              | first `TokenSecret`                    | Key that signs new tokens and the revocation list                        |
| `PublicUrl url`            | –                                      | URL of the pages as the users reach them; for the links in the mails     |
| `MailFrom address`         | –                                      | Sender of the mails                                                      |
| `AdminMail address`        | –                                      | Gets the confirmed requests, renewal requests and suspensions            |
| `Sendmail path`            | `/usr/sbin/sendmail`                   | Called as `sendmail -t -i`                                               |
| `MailTemplates dir`        | `/etc/repudiator-tokend/mail`          | Mail templates                                                           |
| `TrustedProxy addr ...`    | `127.0.0.1 ::1`                        | Peers whose `X-Forwarded-For` and admin header are taken                 |
| `AdminUserHeader name`     | `X-Remote-User`                        | Header with the login of the admin; without it the admin API answers 403 |
| `MaxOpenPerEmail n`        | `3`                                    | Open requests per e-mail address                                         |
| `MaxOpenPerIp n`           | `10`                                   | Open requests per client address                                         |
| `ConfirmHours n`           | `24`                                   | Validity of the confirmation link                                        |
| `RetrieveDays n`           | `7`                                    | Validity of the retrieval link                                           |
| `TokenDays n`              | `365`                                  | Validity of a new token proposed in the admin view                       |
| `TokenHeader name`         | `X-Repudiator-Token`                   | `RepudiatorTokenHeader` of the proxies, for the example on the retrieval page |
| `StatsApi http://host:port`| off                                    | API of repudiator-statd (its `ApiListen`); enables the quotas            |
| `ReminderDays n`           | `14`                                   | Days before the expiry the holder is reminded; `0` turns it off          |

`TokenSecret`, `PublicUrl` and `MailFrom` are required.

### Admin view

`/tokens/admin/` lists the requests (open first), the tokens and the audit log.
For a request, the admin sets the token id (letters, digits, `.`, `-`, `_`),
expiry, networks, `damp`, `rate`, `burst`, `conc` and the quota, or rejects it
with a reason for the user. For a token, the admin can

- send a new retrieval link, as long as it wasn't retrieved,
- renew it: a new token with a new expiry (default id `<id>.2`, `<id>.3`, ...);
  the old one is revoked when the new one is retrieved, so the partner can
  switch without a gap,
- set or remove the quota, which also ends a suspension,
- revoke it, with or without a mail to the holder.

Every action is written to the audit log with the admin's login.
`GET /tokens/api/status` answers the version and the number of requests and
tokens, for monitoring.

### Revocation list

`GET /revoked` on `RevokeListen` answers the ids of the revoked tokens (until
one day after their expiry) and of the suspended ones, signed with the
`SignKey`:

```text
# repudiator-tokend revoked tokens
#time 1797244355
#kid k1
partner-a
#mac <hex HMAC-SHA256(secret, "revoke|" + everything before this line)>
```

The proxies fetch it every 60 seconds (see
[`RepudiatorTokenRevokeURL`](#repudiatortokenrevokeurl)); a revocation is in
force on all of them after at most about 70 seconds.

### Quotas

With `StatsApi`, the admin can give a token a quota of requests per day or
calendar month (UTC). Every 5 minutes, the service reads the requests per token
from statd (`/api/timeseries?by=token`). A token over its quota is suspended
until the next day or month starts: it is in the revocation list until then,
the holder and `AdminMail` get a mail with the end of the suspension. Raising
or removing the quota ends a suspension at once. If statd can't be reached,
nothing is suspended and an error is logged once until it works again.

### Reminders and renewal

`ReminderDays` before the expiry of a retrieved token, the holder gets a mail
with a link to a renewal request (valid until 30 days after the expiry). The
form is prefilled with the values of the token; the request goes to the admin
without another confirmation and names the token it renews. Approving it
issues the successor as described above.

### Mail templates

One file per mail and language in `MailTemplates`: `de/` and `en/` for the users
(the language of the form), `admin/` for `AdminMail`. The first line is
`Subject: ...`, then an empty line and the text; `{{name}}`, `{{link}}` etc. are
replaced (see the templates for the variables of each mail). The files are
configuration files: an upgrade keeps local changes.

| Template            | Sent when                                                  |
|---------------------|------------------------------------------------------------|
| `confirm`           | A request was submitted: link to confirm the e-mail address |
| `approved`          | The request was approved: retrieval link                   |
| `rejected`          | The request was rejected, with the reason                  |
| `revoked`           | The token was revoked (if the admin chose to notify)       |
| `quota`             | The token is suspended over its quota                      |
| `reminder`          | The token expires soon: renewal link                       |
| `admin/pending`     | A request was confirmed or a renewal was requested         |
| `admin/quota`       | A token is suspended over its quota                        |

## Logging

The module logs reputation decisions through the Apache error log.

A normal log entry contains information such as:

- client IP
- network mask
- ASN
- country
- hostname
- requested URI
- User-Agent
- reputation state
- total reputation score

A build with `REP_DEBUG` additionally logs the individual reputation
components and request counters.

The connection level checks log `connection rejected (BLOCK)` (in the
emergency mode `connection rejected (emergency mode)`) and
`too many connections` at level `info`, and `slow request header` or
`slow request body` at level `notice`.

When a client exceeds the error ratio, `error ratio <errors>/<requests>
exceeded` is logged at level `notice`, once per scan window. The start and end of
a backend outage are logged at level `notice` as `backend outage detected` and
`backend outage over`, with the failed and total proxied responses.

The peer exchange logs `repudiatord started` at level `notice`, `repudiatord
(pid ...) exited, restarting it` and `repudiatord not running, reputation is not
shared with the peers` at level `warning`.

The emergency mode logs `repudiatord: emergency mode started` with the average
rate and `repudiatord: emergency mode ended` with its duration at level
`warning`.

Tokens: `invalid token (<reason>)` is logged at level `notice`; an expired or
revoked token (`token <id> expired, ignored`), a valid token in the POW range
(`token <id> in the POW range`), an exceeded limit (`token <id> rate limit
exceeded`, `concurrency limit`), a suspended token and the reload of the
revoke file at level `info`. The suspension of a token (`token <id> suspended
for <minutes> minutes`) is logged at level `notice`.

## fail2ban integration

The repository can be integrated with fail2ban to ban clients that are
reported by the Apache module.

Install the supplied filter:

```bash
cp contrib/fail2ban/filter.d/apache-mod_repudiator.conf /etc/fail2ban/filter.d/
```

Then add a jail to `/etc/fail2ban/jail.local`:

```ini
[apache-mod_repudiator]
enabled = true
backend = polling
port = http,https
filter = apache-mod_repudiator
logpath = /var/log/httpd/error_log
maxretry = 1
findtime = 120
bantime = 600
```

Restart fail2ban:

```bash
systemctl restart fail2ban
```

Adjust `logpath` for systems where Apache uses a different error-log location.

## Source layout

```text
.
├── src/                        # C sources of the module
│   ├── mod_repudiator.c        # module; includes the other files (single translation unit)
│   ├── repudiatord.c           # daemon: peer exchange, sends the statistics export
│   ├── stats_export.c          # events for the statistics export
│   ├── token.c                 # tokens for external services
│   ├── shm_table.c             # hash tables in shared memory
│   ├── shm_ring.c              # ring buffer in shared memory
│   ├── stats_batch.c           # signed batches of the export (module and statd)
│   ├── hmac.c                  # HMAC-SHA256 (module and statd)
│   ├── json.c
│   ├── sha256.c
│   └── pow_template.c, state_template.c   # generated, not in the repository
├── statd/                      # statistics server repudiator-statd (make -C statd)
├── dashboard/                  # dashboard of repudiator-statd (TypeScript, SCSS; npm run dashboard)
├── tokend/                     # token self-service repudiator-tokend (make -C tokend)
│   └── web/                    # its pages (TypeScript, SCSS; npm run tokend)
├── website/                    # https://mod-repudiator.de with the configuration wizard (npm run website)
├── templates/                  # POW and state pages (TypeScript, SCSS), hexembed.js
├── conf/
│   ├── mod_repudiator.conf     # example configuration
│   ├── repudiator-statd.conf   # example configuration of the statistics server
│   ├── repudiator-statd-httpd.conf   # Apache in front of the dashboard
│   ├── repudiator-tokend.conf  # example configuration of the token self-service
│   ├── repudiator-tokend-httpd.conf  # Apache in front of its pages
│   └── tokend-mail/            # its mail templates
├── packaging/
│   ├── rpm/                    # mod_repudiator.spec, mod_repudiator-selinux.spec, repudiator-statd.spec, repudiator-tokend.spec
│   ├── debian/                 # Debian packaging (libapache2-mod-repudiator, repudiator-statd, repudiator-tokend), see .github/workflows/deb_build.sh
│   ├── systemd/
│   │   ├── repudiator-statd.service
│   │   └── repudiator-tokend.service
│   └── selinux/
│       ├── repudiator.te       # SELinux policy module: daemon ports, repudiator-statd and repudiator-tokend domains
│       └── repudiator.fc       # file contexts of repudiator-statd and repudiator-tokend
├── tools/
│   ├── repudiator-token        # creates tokens
│   └── check_repudiator_stats  # Nagios/Icinga plugin
├── contrib/
│   └── fail2ban/filter.d/
│       └── apache-mod_repudiator.conf
├── CMakeLists.txt              # for IDEs (CLion); the module is built with apxs
└── package.json                # template build
```

## Memory and lifetime considerations

The module maintains request, network, ASN and connection counters in
fixed-size hash tables in one shared memory segment (see `RepudiatorMaxEntries`), so all child
processes see the same counters. Entries expire when they have not been seen for
twice the configured scan interval; when a table is full, the least recently
seen entry is replaced. The segment and its mutexes are created by the parent
process for every configuration generation, so the counters start empty after a
restart or graceful restart.

Configuration cleanup releases the dynamically allocated reputation vectors,
regular expressions and configured strings.
MaxMind databases are registered with APR pool cleanup handlers.

The merged configuration of a virtual host is allocated from the Apache
configuration pool. It consists of shallow copies of the rules of the global
and the virtual-host configuration: compiled regular expressions and strings
remain owned by the configuration they were created in, so no separate cleanup
is registered for the merged configuration.

With PCRE2 the compiled patterns are shared, immutable objects. The match data
and the match context are created per matching call, therefore regular
expressions can be evaluated concurrently by multiple threads.

Because the module runs inside the Apache process, memory handling errors can
affect the complete Apache worker process. Production deployments should
therefore be tested with the intended Apache MPM and representative traffic.

## Security considerations

`mod_repudiator` is a traffic-control mechanism and should be treated as one
layer of a broader security architecture.

Recommended practices include:

- keep MaxMind databases up to date
- carefully test reputation thresholds before enabling blocking
- whitelist trusted networks using positive reputation where appropriate
- test regular expressions against representative User-Agent and URI values
- remember that regular expressions are matched case-insensitively and avoid
  patterns prone to catastrophic backtracking
- check the error log for `Regex matching failed` warnings (PCRE2 match limit);
  affected rules are treated as a match
- monitor Apache logs for false positives
- validate Apache configuration before reload/restart
- use fail2ban only after confirming that the generated log events are correct
- test the POW templates and redirect handling before deployment

The module derives its client IP from Apache's request connection information.
If Apache is deployed behind a reverse proxy, load balancer or another
forwarding layer, the Apache client-IP configuration must be correct before
using reputation decisions based on the client address. The connection level
checks see the forwarding layer's address instead: list it in
`RepudiatorConnExempt`.

With the peer exchange, a node trusts the reputation reported by its peers:
protect `RepudiatorPeerSecret`, allow the UDP port only between the nodes and
use `RepudiatorPeerWeight` to limit the influence of the peers if needed.

Anyone who knows a `RepudiatorTokenSecret` can issue tokens: keep the secrets
out of world readable files, bind tokens to the partner's networks where
possible and keep their lifetime short. A token is sent in clear text unless the
connection uses TLS.

The API of `repudiator-tokend` trusts the admin login its web server passes
(`AdminUserHeader`) from localhost: keep `ApiListen` on localhost, protect the
admin paths in the web server and don't run untrusted local users on that host.

## Development

A useful development build is:

```bash
apxs -c -DPCRE2 -DREP_DEBUG -lmaxminddb -lpcre2-8 src/mod_repudiator.c
```

After installation, verify:

```bash
apachectl configtest
```

Then inspect the Apache error log while generating test traffic.

When changing the module, also test the statistics handler and verify that
`requests`, `warned`, `blocked`, `powRequests`, `powCIFailed` and `powCompleted` are updated as
expected. The persistent statistics update is throttled to approximately once per
second.

The website in `website/` (German and English) is built into `dist/website` with
`npm run website`. When directives or defaults change, adapt the wizard
(`website/src/wizard/generate.ts`) as well and check its output with
`npm run website:test` and, against the released packages in a container,
`website/tests/check-config.sh`. `website/tools/screenshots.mjs` renews the
screenshots. `website/tools/repository.sh` builds the package repositories; the
workflow signs them with the secret `REPO_GPG_KEY`. The legal notice is read from `website/legal.de.html` and
`website/legal.en.html`, which are not in the repository; without them the page
is left out.

When changing reputation rules, test at least:

- IPv4 addresses
- IPv6 addresses
- CIDR networks
- matching and non-matching User-Agent rules
- matching and non-matching URI rules
- configured ASN and country rules
- repeated requests inside and outside `RepudiatorScanTime`
- warning threshold
- blocking threshold
- POW challenge and successful POW cookie
- HTTP status reputation
- response header generation

## Upgrade notes

- **Regular expressions are case-insensitive with PCRE2.** Earlier PCRE2 builds
  matched case-sensitively, while POSIX builds were already case-insensitive.
  Existing `RepudiatorUAReputation` and `RepudiatorURIReputation` rules may now
  match more requests. Use `(?-i)` at the start of a pattern to keep it
  case-sensitive.
- **Invalid regular expressions are now reported** in PCRE2 builds. Previously
  they were skipped without a log message.
- **Virtual hosts inherit the global configuration.** Rules and settings from
  the global configuration are merged into each virtual host as described in
  [Virtual hosts and configuration
  inheritance](#virtual-hosts-and-configuration-inheritance). `RepudiatorEnabled`
  must be set (globally or per virtual host) for the module to be active.
- **MaxMind databases are global only.** Database directives inside a
  `<VirtualHost>` have no effect.
- **Counters cover one scan window.** The request, network and ASN counters
  start over after `RepudiatorScanTime` seconds. Up to 1.26.1 they were only
  reset after a pause of that length, so the counters of busy networks and ASNs
  (e.g. a research network) grew without bound and blocked their clients.
  Frequency penalties that were lowered to work around this can be raised again.
- **Counters are shared by all child processes.** Request, network and ASN
  counters used to be kept per child process, so with several children a client
  was counted only partially. They now live in shared memory, which can make
  frequency penalties apply sooner. The module allocates about 13 MB of shared
  memory by default (`RepudiatorMaxEntries`) and uses global mutexes
  (`Mutex ... repudiator-shm`).
- **State template JSON has new fields `abuse` and `perBackend`**: the
  penalties of the connection level checks and of the error ratio, and the
  backend time penalty. They are `0` unless these checks are enabled. The
  field `peer` holds the reputation reported by the peers when it decided over
  the own one. The bundled template shows all three as reasons.
- **The status reputation is evaluated once the request is complete.** It uses
  the final status after internal redirects and error documents, and is counted
  exactly once per request.

## License

This program is licensed under the **GNU General Public License, version 3 or
any later version (GPLv3+)**.

See the source header and the accompanying `LICENSE` file for
the complete license text.

## Disclaimer

This software is provided in the hope that it will be useful, but **without
any warranty**. See the GNU General Public License for the applicable terms
and conditions.
