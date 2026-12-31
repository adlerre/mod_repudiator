// Turns the state of the wizard into configuration files and the commands for every host. Pure functions without DOM,
// so tests/generate.mjs can run them in Node.js.

import type {Os, ProxyNode, State} from "./model";

export interface OutFile {
    path: string;    // where it belongs on the host
    content: string;
    secret: boolean; // holds secrets: mode 0600 or 0640
}

export interface Host {
    id: string;      // directory name in the download
    label: string;
    proxy: boolean;
    files: OutFile[];
    commands: string;
}

const PORT_STATS = 9600;
const PORT_REVOKE = 9611;

export function isDebian(os: Os): boolean {
    return os === "debian13" || os === "ubuntu24.04";
}

// The connection level checks need httpd 2.4.49, Rocky Linux 8 has 2.4.37
export function connChecks(os: Os): boolean {
    return os !== "el8";
}

export function splitList(s: string): string[] {
    return s.split(/[\s,;]+/).filter(v => v !== "");
}

export function activeNodes(s: State): ProxyNode[] {
    return s.cluster ? s.nodes : s.nodes.slice(0, 1);
}

function hostPort(host: string, port: number): string {
    return `${host.includes(":") ? `[${host}]` : host}:${port}`;
}

// Where the services run: "node" (first proxy), "stats" or "tokens" (hosts of their own)
export function statdAt(s: State): string | null {
    return !s.statd ? null : s.statdPlace === "node" ? "node" : "stats";
}

export function tokendAt(s: State): string | null {
    if (s.tokens !== "tokend") {
        return null;
    }
    if (s.tokendPlace === "statd" && s.statd) {
        return statdAt(s);
    }
    return s.tokendPlace === "node" ? "node" : "tokens";
}

// The quotas read the API of statd, which has no login and stays on localhost: both on the same host only
export function quotasPossible(s: State): boolean {
    return tokendAt(s) !== null && tokendAt(s) === statdAt(s);
}

function serviceAddress(s: State, at: string): string {
    if (at === "node") {
        return s.cluster ? s.nodes[0].ip : "127.0.0.1";
    }
    return at === "stats" ? s.statdHost : s.tokendHost;
}

function line(name: string, value: string | number): string {
    return `    ${name.padEnd(38)} ${value}`;
}

function rule(kind: string, pattern: string, value: number): string {
    return `    Repudiator${kind}Reputation "${pattern}" ${value}`;
}

function moduleConf(s: State): string {
    const deb = isDebian(s.os);
    const dir = deb ? "/etc/apache2" : "/etc/httpd";
    const out: string[] = [];
    const add = (...l: string[]) => out.push(...l);
    const section = (title: string) => add("", `    # ${title}`);

    add("# mod_repudiator, generated on https://mod-repudiator.de/");
    if (s.cluster) {
        add("# The same file for all nodes: what differs, and all secrets, are in repudiator-node.conf");
    }
    add("");
    if (!deb) {
        add("LoadModule repudiator_module modules/mod_repudiator.so", "");
    }
    add("# Secrets and values of this node (readable for root only)", `Include ${dir}/repudiator-node.conf`, "");
    if (s.lb) {
        add("# The client address is in X-Forwarded-For, set by the load balancer (mod_remoteip)",
            "RemoteIPHeader X-Forwarded-For",
            `RemoteIPInternalProxy ${splitList(s.lbAddrs).join(" ")}`, "");
    }
    add("<IfModule mod_repudiator.c>",
        "    <Location /repudiator-stats>",
        "        SetHandler repudiator-stats",
        "        Require local",
        "    </Location>",
        "",
        line("RepudiatorEnabled", "true"));

    if (s.observe) {
        section("Observe only: the score is counted and sent in the X-Reputation header, but the thresholds are out");
        add("    # of reach, so nobody is challenged or blocked. To arm the module, replace these four lines with:");
        add("    #   RepudiatorWarnReputation -200", "    #   RepudiatorBlockReputation -400");
        add(s.pow ? "    #   RepudiatorPOWAboveReputation -150" : "    #   RepudiatorPOWAboveReputation -1000");
        add("    #   RepudiatorPOWBelowReputation -1000");
        add(line("RepudiatorWarnReputation", -1000000), line("RepudiatorBlockReputation", -2000000),
            line("RepudiatorPOWAboveReputation", -3000000), line("RepudiatorPOWBelowReputation", -3000000));
    } else {
        section("Thresholds");
        add(line("RepudiatorWarnReputation", -200), line("RepudiatorBlockReputation", -400));
        if (s.pow) {
            add("    # Between these two values the client has to solve the Proof-of-Work challenge",
                line("RepudiatorPOWAboveReputation", -150), line("RepudiatorPOWBelowReputation", -1000));
        } else {
            add("    # Both values equal: no Proof-of-Work challenge",
                line("RepudiatorPOWAboveReputation", -1000), line("RepudiatorPOWBelowReputation", -1000));
        }
    }
    add(line("RepudiatorWarnHttpReply", 429), line("RepudiatorBlockHttpReply", 403));

    section(`Penalty per request: an address reaches -150 with about ${s.limit} requests per minute`);
    add(line("RepudiatorScanTime", 60),
        line("RepudiatorPerIPReputation", Number((-150 / s.limit).toPrecision(3))));
    if (s.geo) {
        add(line("RepudiatorPerNetReputation", Number((-15 / s.limit).toPrecision(3))),
            line("RepudiatorPerASNReputation", Number((-1.5 / s.limit).toPrecision(3))));
    } else {
        add("    # Without the MaxMind databases every address is a network of its own",
            line("RepudiatorPerNetReputation", 0), line("RepudiatorPerASNReputation", 0));
    }

    if (s.pow) {
        section("Proof-of-Work challenge");
        add(line("RepudiatorPOWDifficulty", s.powDifficulty), line("RepudiatorPOWCookieMaxAge", s.powHours * 3600),
            line("RepudiatorPOWCookiePassphrase", "${REPUDIATOR_POW_SECRET}"));
    }

    if (s.geo) {
        section("MaxMind databases");
        add(line("RepudiatorASNDatabase", `"${s.geoAsn}"`), line("RepudiatorCountryDatabase", `"${s.geoCountry}"`));
    }

    section("Trusted addresses");
    for (const net of ["127.0.0.0/8", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", ...splitList(s.trusted)]) {
        add(line("RepudiatorIPReputation", `${net} 1000`));
    }

    if (s.ruleScanner || s.ruleInjection || s.ruleWordpress || s.rulePhp) {
        section("Requested paths (case-insensitive)");
    }
    if (s.ruleScanner) {
        add(rule("URI", "/\\.(env|git|svn|aws|ssh|htpasswd|bash(rc|_(history|profile)))", -1000),
            rule("URI", "/etc/passwd", -1000));
    }
    if (s.ruleInjection) {
        add(rule("URI", "\\?.*(alert|eval|location(\\.replace)?)(\\(|%28)", -1000),
            rule("URI", "\\?.*union(\\+|%20)+(all(\\+|%20)+)?select", -1000));
    }
    if (s.ruleWordpress) {
        add("    # No WordPress here",
            rule("URI", "^/(wp-(admin|includes|content)/|(wp-login|xmlrpc)\\.php)", -1000));
    }
    if (s.rulePhp) {
        add("    # No PHP here", rule("URI", "\\.php($|\\?)", -400));
    }

    if (s.ruleOldBrowsers || s.ruleAiCrawlers) {
        section("User-Agents (case-insensitive)");
    }
    if (s.ruleOldBrowsers) {
        add("    # Browsers nobody uses any more, but bots pretend to be",
            rule("UA", "MSIE [1-9]\\.", -400),
            rule("UA", "(Chrome|Firefox)/[1-9][0-9]?\\.", -400),
            rule("UA", "Android [1-5]\\.", -400),
            rule("UA", "CPU (iPhone )?OS [1-9]_", -400),
            rule("UA", "Windows (9[58]|CE|NT [1-5]\\.)", -400));
    }
    if (s.ruleAiCrawlers) {
        add("    # AI and SEO crawlers",
            rule("UA", "(ClaudeBot|anthropic-ai|GPTBot|ChatGPT|OAI-SearchBot|PerplexityBot|CCBot|cohere-ai|Bytespider"
                + "|meta-externalagent|Amazonbot|Diffbot|SemrushBot|AhrefsBot|DataForSeoBot)", -200));
    }

    if (s.geo && s.ruleSearch) {
        section("Networks of Google and Microsoft");
        add(line("RepudiatorASNReputation", "15169 100"), line("RepudiatorASNReputation", "8075 100"));
    }
    if (s.geo && splitList(s.countries).length > 0) {
        section("Countries");
        for (const c of splitList(s.countries)) {
            add(line("RepudiatorCountryReputation", `${c.toUpperCase()} ${s.countryValue}`));
        }
    }

    section("Failed requests");
    add(line("RepudiatorStatusReputation", "401 -1"), line("RepudiatorStatusReputation", "404 -1"));
    if (s.errorRatio) {
        add("    # More than half of at least 20 requests failed: scanners, brute force",
            line("RepudiatorErrorRatio", "0.5 20"), line("RepudiatorErrorReputation", -5));
    }
    if (s.reverseProxy) {
        add("    # Backend outage: 5xx responses are not the fault of the clients",
            line("RepudiatorBackendOutageRatio", "0.5 20"));
    }

    if (connChecks(s.os) && (s.earlyReject || s.slow || (s.maxConns > 0 && !s.observe))) {
        section("Connections");
        if (s.earlyReject) {
            add(line("RepudiatorEarlyReject", "true"));
        }
        if (s.slow) {
            add("    # The timeouts themselves are set by mod_reqtimeout (RequestReadTimeout)",
                line("RepudiatorSlowReputation", -50));
        }
        if (s.maxConns > 0 && !s.observe) {
            add(line("RepudiatorMaxConnsPerIP", s.maxConns), line("RepudiatorConnLimitReputation", -10));
        }
        if (s.lb) {
            add(line("RepudiatorConnExempt", splitList(s.lbAddrs).join(" ")));
        }
    }
    if (s.emergency && s.pow && !s.observe) {
        section("Emergency mode: requests per second of all nodes together");
        add(line("RepudiatorEmergencyRate", s.emergencyRate), line("RepudiatorEmergencyPOWAbove", -50));
    }

    if (s.cluster) {
        section("Exchange with the other nodes (a node ignores its own packets)");
        add(line("RepudiatorPeerListen", "${REPUDIATOR_NODE_LISTEN}"),
            line("RepudiatorPeer", s.nodes.map(n => hostPort(n.ip, s.peerPort)).join(" ")),
            line("RepudiatorPeerSecret", "${REPUDIATOR_PEER_SECRET}"),
            line("RepudiatorPeerMode", s.peerMode));
    }

    const statd = statdAt(s);
    if (statd !== null) {
        section("Events for the statistics server");
        add(line("RepudiatorStatsServer", hostPort(serviceAddress(s, statd), PORT_STATS)),
            line("RepudiatorStatsSecret", "${REPUDIATOR_STATS_SECRET}"),
            line("RepudiatorStatsAnonymize", s.anonymize));
        if (s.anonymize === "hmac") {
            add(line("RepudiatorStatsAnonymizeSecret", "${REPUDIATOR_ANON_SECRET}"));
        }
    }

    if (s.tokens !== "none") {
        section("Tokens for external services");
        add(line("RepudiatorTokenSecret", "k1 ${REPUDIATOR_TOKEN_SECRET}"),
            line("RepudiatorTokenInvalidReputation", -20), line("RepudiatorTokenSuspend", "15 0.5 100"));
        const tokend = tokendAt(s);
        add(tokend === null
            ? line("RepudiatorTokenRevokeFile", `${dir}/repudiator-revoked.txt`)
            : line("RepudiatorTokenRevokeURL", `http://${hostPort(serviceAddress(s, tokend), PORT_REVOKE)}/revoked`));
    }
    add("</IfModule>");
    return out.join("\n") + "\n";
}

function nodeConf(s: State, node: ProxyNode): string {
    const out = ["# Secrets and values of this node for mod_repudiator (root only, mode 0600)"];
    const define = (name: string, value: string) => out.push(`Define ${name} ${value}`);
    if (s.cluster) {
        define("REPUDIATOR_NODE_LISTEN", hostPort(node.ip, s.peerPort));
        define("REPUDIATOR_PEER_SECRET", s.secretPeer);
    }
    if (s.pow) {
        define("REPUDIATOR_POW_SECRET", s.secretPow);
    }
    if (s.statd) {
        define("REPUDIATOR_STATS_SECRET", node.statsSecret);
        if (s.anonymize === "hmac") {
            define("REPUDIATOR_ANON_SECRET", s.secretAnon);
        }
    }
    if (s.tokens !== "none") {
        define("REPUDIATOR_TOKEN_SECRET", s.secretToken);
    }
    return out.join("\n") + "\n";
}

function statdConf(s: State): string {
    const local = statdAt(s) === "node" && !s.cluster;
    return ["# repudiator-statd, generated on https://mod-repudiator.de/", "",
        "# The nodes connect here",
        `Listen ${local ? "127.0.0.1" : "0.0.0.0"}:${PORT_STATS}`,
        "# API of the dashboard: no login, keep it on localhost",
        "ApiListen 127.0.0.1:9601",
        "Database /var/lib/repudiator-statd/stats.db", "",
        "# Days the raw events and the hourly statistics are kept",
        `RawRetention ${s.rawDays}`,
        `HourRetention ${s.hourDays}`,
        // The default range of the suggestions must not be longer than HourRetention
        ...(s.hourDays < 7 ? [`SuggestDays ${s.hourDays}`] : []), "",
        "# Host name of the node (output of hostname) and its RepudiatorStatsSecret",
        ...activeNodes(s).map(n => `Node ${n.name} ${n.statsSecret}`)].join("\n") + "\n";
}

function tokendConf(s: State): string {
    const local = tokendAt(s) === "node" && !s.cluster;
    return ["# repudiator-tokend, generated on https://mod-repudiator.de/", "",
        "# API of the pages: no login, keep it on localhost",
        "ApiListen 127.0.0.1:9610",
        "# Signed revocation list, fetched by the proxies every minute",
        `RevokeListen ${local ? "127.0.0.1" : "0.0.0.0"}:${PORT_REVOKE}`,
        "Database /var/lib/repudiator-tokend/tokend.db", "",
        "# The same key as RepudiatorTokenSecret on the proxies",
        `TokenSecret k1 ${s.secretToken}`, "",
        `PublicUrl ${s.publicUrl}`,
        `MailFrom ${s.mailFrom}`,
        ...(s.adminMail ? [`AdminMail ${s.adminMail}`] : []),
        `TokenDays ${s.tokenDays}`,
        ...(s.quotas && quotasPossible(s) ? ["", "# Requests per token, for the quotas", "StatsApi http://127.0.0.1:9601"] : []),
    ].join("\n") + "\n";
}

interface Role {
    proxy: ProxyNode | null;
    statd: boolean;
    tokend: boolean;
}

function commands(s: State, version: string, id: string, files: OutFile[], role: Role): string {
    const deb = isDebian(s.os);
    const dir = deb ? "/etc/apache2" : "/etc/httpd";
    const service = deb ? "apache2" : "httpd";
    const out: string[] = [];
    const step = (title: string, ...lines: string[]) => {
        if (lines.length > 0) {
            out.push(...(out.length ? [""] : []), `# ${title}`, ...lines);
        }
    };
    const url = `https://github.com/adlerre/mod_repudiator/releases/download/v${version}`;
    const rpm = (name: string, arch: string) => `${url}/${name}-${version}-1.${s.os}.${arch}.rpm`;
    const debFile = (name: string) => `${name}_${version}-1.${s.os}_amd64.deb`;
    const web = role.statd || role.tokend;
    const statd = statdAt(s);
    const tokend = tokendAt(s);

    // Packages
    if (deb) {
        const names = [...(role.proxy ? ["libapache2-mod-repudiator"] : []), ...(role.statd ? ["repudiator-statd"] : []),
            ...(role.tokend ? ["repudiator-tokend"] : [])];
        const mods = [...(web ? ["proxy_http", "headers", "ssl"] : []), ...(role.proxy && s.lb ? ["remoteip"] : [])];
        step("Packages", "apt update",
            `apt -y install curl${web ? " apache2 apache2-utils" : ""}`,
            "cd \"$(mktemp -d)\" && chmod 755 .",
            ...names.map(n => `curl -fLO ${url}/${debFile(n)}`),
            `apt -y install ${names.map(n => `./${debFile(n)}`).join(" ")}`,
            ...(mods.length ? [`a2enmod ${mods.join(" ")}`] : []));
    } else {
        step("Packages", "dnf -y install epel-release",
            ...(web ? ["crb enable"] : []),
            `dnf -y install policycoreutils-python-utils${web ? " httpd mod_ssl httpd-tools" : ""}`,
            "# SELinux policy first, so the files get their labels at once",
            `dnf -y install ${rpm("mod_repudiator-selinux", "noarch")}`,
            ...(role.proxy ? [`dnf -y install ${rpm("mod_repudiator", "x86_64")}`] : []),
            ...(role.statd ? [`dnf -y install ${rpm("repudiator-statd", "x86_64")}`] : []),
            ...(role.tokend ? [`dnf -y install ${rpm("repudiator-tokend", "x86_64")}`] : []));
    }

    if (role.proxy && s.geo) {
        step("MaxMind databases (needs a free MaxMind account, enter it in GeoIP.conf)",
            deb ? "apt -y install geoipupdate   # Debian: component contrib" : "dnf -y install geoipupdate",
            "vi /etc/GeoIP.conf              # AccountID, LicenseKey, EditionIDs GeoLite2-ASN GeoLite2-Country",
            "geoipupdate",
            `ls -l ${s.geoAsn} ${s.geoCountry}`);
    }
    if ((role.proxy && s.cluster) || (role.statd && s.cluster) || (statd !== null && statd !== "node")) {
        step("Clocks in sync: the nodes reject packets that are off by more than 30 seconds",
            deb ? "apt -y install chrony" : "dnf -y install chrony", `systemctl enable --now ${deb ? "chrony" : "chronyd"}`);
    }

    if (!deb) {
        const ports = new Set<string>();
        if (role.proxy && s.cluster) {
            ports.add(`repudiator_port_t -p udp ${s.peerPort}`);
        }
        if ((role.proxy && statd !== null) || role.statd) {
            ports.add(`repudiator_stats_port_t -p tcp ${PORT_STATS}`);
        }
        if (role.statd) {
            ports.add("repudiator_statd_api_port_t -p tcp 9601");
        }
        if (role.tokend) {
            ports.add("repudiator_tokend_port_t -p tcp 9610");
        }
        if (role.tokend || (role.proxy && tokend !== null)) {
            ports.add(`repudiator_tokend_port_t -p tcp ${PORT_REVOKE}`);
        }
        step("SELinux: label the ports", ...[...ports].map(p => `semanage port -a -t ${p}`));
    }

    // Firewall: only the proxies may reach the ports of the services
    const allow: [string, string, number][] = [];
    const nodes = activeNodes(s);
    const others = (self: boolean) => nodes.filter((_, i) => !(self && i === 0));
    if (role.proxy && s.cluster) {
        nodes.filter(n => n !== role.proxy).forEach(n => allow.push([n.ip, "udp", s.peerPort]));
    }
    if (role.statd && !(statd === "node" && !s.cluster)) {
        others(statd === "node").forEach(n => allow.push([n.ip, "tcp", PORT_STATS]));
    }
    if (role.tokend && !(tokend === "node" && !s.cluster)) {
        others(tokend === "node").forEach(n => allow.push([n.ip, "tcp", PORT_REVOKE]));
    }
    const fw = allow.map(([ip, proto, port]) => deb
        ? `ufw allow proto ${proto} from ${ip} to any port ${port}`
        : `firewall-cmd --permanent --add-rich-rule='rule family=${ip.includes(":") ? "ipv6" : "ipv4"} source address=${ip} port port=${port} protocol=${proto} accept'`);
    if (web) {
        fw.push(deb ? "ufw allow https" : "firewall-cmd --permanent --add-service=https");
    }
    if (fw.length && !deb) {
        fw.push("firewall-cmd --reload");
    }
    step(deb ? "Firewall (for ufw; adapt it if you use another one)" : "Firewall", ...fw);

    // Files of this host
    const copy: string[] = [];
    for (const f of files) {
        const group = f.path === "/etc/repudiator-statd.conf" ? "repudiator-statd"
            : f.path === "/etc/repudiator-tokend.conf" ? "repudiator-tokend" : "root";
        const mode = !f.secret ? "0644" : group === "root" ? "0600" : "0640";
        copy.push(`install -o root -g ${group} -m ${mode} .${f.path} ${f.path}`);
    }
    if (role.proxy && s.tokens === "script") {
        copy.push(`touch ${dir}/repudiator-revoked.txt`);
    }
    step("Configuration: the directory of this host in the unpacked archive", `cd ~/mod_repudiator/${id}`, ...copy);

    if (role.statd) {
        step("Statistics server", "repudiator-statd -t", "systemctl enable --now repudiator-statd");
    }
    if (role.tokend) {
        step("Token server (sends its mails through the local sendmail)", "repudiator-tokend -t",
            "systemctl enable --now repudiator-tokend");
    }
    const names = [...(role.statd ? ["statd"] : []), ...(role.tokend ? ["tokend"] : [])];
    if (names.length) {
        step("Pages behind Apache. They need a login and TLS: set up a certificate for this host first",
            ...names.flatMap(n => [
                `cp /usr/share/doc/repudiator-${n}/repudiator-${n}-httpd.conf ${dir}/${deb ? "conf-available" : "conf.d"}/`,
                ...(deb ? [`a2enconf repudiator-${n}-httpd`] : []),
                `htpasswd -B -c ${dir}/${n === "statd" ? "stats" : "tokens"}.htpasswd admin`]));
    }
    if (web && !deb) {
        step("Placeholder certificate of mod_ssl, on a new host the check below fails without it",
            "systemctl start httpd-init");
    }
    step("Check and start Apache", deb ? "apache2ctl configtest" : "apachectl configtest",
        `systemctl enable ${service} && systemctl restart ${service}`);

    if (role.proxy) {
        step("Does it work?", "curl -s http://localhost/repudiator-stats",
            ...(s.tokens === "script"
                ? ["", "# A token for a partner, valid for 90 days",
                    `REPUDIATOR_TOKEN_SECRET="$(awk '/REPUDIATOR_TOKEN_SECRET/ {print $3}' ${dir}/repudiator-node.conf)" \\`,
                    "    repudiator-token -k k1 -i partner-a -d 90"] : []));
    }
    if (role.statd) {
        step("Are the proxies connected? (after they have been restarted)", "curl -s http://127.0.0.1:9601/api/nodes");
    }
    return out.join("\n") + "\n";
}

export function generate(s: State, version: string): Host[] {
    const deb = isDebian(s.os);
    const dir = deb ? "/etc/apache2" : "/etc/httpd";
    const statd = statdAt(s);
    const tokend = tokendAt(s);
    const hosts: Host[] = [];

    const add = (id: string, label: string, role: Role, files: OutFile[]) => {
        if (role.statd) {
            files.push({path: "/etc/repudiator-statd.conf", content: statdConf(s), secret: true});
        }
        if (role.tokend) {
            files.push({path: "/etc/repudiator-tokend.conf", content: tokendConf(s), secret: true});
        }
        hosts.push({id, label, proxy: role.proxy !== null, files, commands: commands(s, version, id, files, role)});
    };

    activeNodes(s).forEach((n, i) => add(n.name, n.name, {
        proxy: n,
        statd: i === 0 && statd === "node",
        tokend: i === 0 && tokend === "node",
    }, [
        {
            path: deb ? "/etc/apache2/mods-available/repudiator.conf" : "/etc/httpd/conf.d/mod_repudiator.conf",
            content: moduleConf(s), secret: false,
        },
        {path: `${dir}/repudiator-node.conf`, content: nodeConf(s, n), secret: true},
    ]));
    if (statd === "stats") {
        add("stats", s.statdHost, {proxy: null, statd: true, tokend: tokend === "stats"}, []);
    }
    if (tokend === "tokens") {
        add("tokens", s.tokendHost, {proxy: null, statd: false, tokend: true}, []);
    }
    return hosts;
}
