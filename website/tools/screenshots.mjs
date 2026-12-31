// Takes the screenshots of the website: the real pages of repudiator-statd and repudiator-tokend with demo data from
// a small stand-in for their APIs, in both languages, light and dark. Needs Chrome and cwebp.
//
//   npm run dashboard && npm run tokend
//   node website/tools/screenshots.mjs [directory with dashboard/ and tokend/, default dist]
import {execFileSync, spawn} from "node:child_process";
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from "node:fs";
import {createServer} from "node:http";
import {tmpdir} from "node:os";
import {extname, join, normalize, resolve} from "node:path";

const dist = resolve(process.argv[2] ?? "dist");
const target = resolve(import.meta.dirname, "../img");
const CHROME = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

// --------------------------------------------------------------------------------------------------------------------
// Demo data: documentation addresses (RFC 5737), AS numbers (RFC 5398) and domains (RFC 2606) only
// --------------------------------------------------------------------------------------------------------------------

const now = Math.floor(Date.now() / 1000);
const wave = (i, center, width) => Math.exp(-(((i - center) / width) ** 2));
const noise = i => 0.5 + 0.5 * Math.sin(i * 12.9898) * Math.cos(i * 4.1414);
const at = q => ({from: Number(q.get("from") ?? now - 3600), to: Number(q.get("to") ?? now)});

function series(q, keys) {
    const {from, to} = at(q);
    const start = from - from % 60;
    const n = Math.ceil((to - start) / 60) - 1;
    return {
        from: start, to, step: 60, by: q.get("by"),
        series: keys.map(([key, f]) => ({
            key, points: Array.from({length: n}, (_, i) => {
                const c = Math.max(0, Math.round(f(i / n * 60, i)));
                return [start + i * 60, c, c, c * 14200, c * 0.08];
            }),
        })),
    };
}

const attack = i => wave(i, 34, 5) + 0.35 * wave(i, 46, 3);
const byState = [
    ["OK", (m, i) => 2350 + 260 * Math.sin(m / 9) + 190 * noise(i)],
    ["POW", (m, i) => 60 + 1650 * attack(m) + 45 * noise(i)],
    ["WARN", (m, i) => 9 + 90 * attack(m) + 8 * noise(i)],
    ["BLOCK", (m, i) => 42 + 1150 * attack(m) + 30 * noise(i)],
    ["429", (m, i) => 4 + 7 * noise(i)],
    ["REJECT", m => 420 * attack(m)],
    ["SLOW", (m, i) => 3 * noise(i)],
];
const all = (m, i) => byState.reduce((a, [, f]) => a + f(m, i), 0);
const top = {
    ip: [["198.51.100.23", 18240, 18102], ["198.51.100.77", 12915, 12870], ["203.0.113.140", 9310, 9288], ["192.0.2.14", 5120, 0], ["203.0.113.9", 4480, 3964], ["2001:db8:4::17", 3205, 0], ["192.0.2.201", 2890, 12], ["198.51.100.150", 2411, 2398]],
    asn: [["64500", 41200, 38150], ["64501", 30870, 610], ["64496", 22450, 190], ["64510", 14380, 13920], ["64499", 9120, 85], ["64505", 6240, 2110]],
    country: [["DE", 92400, 2100], ["US", 31800, 19400], ["NL", 21350, 18800], ["AT", 11200, 160], ["SG", 9400, 8950], ["FR", 7850, 420], ["CH", 6100, 75]],
    path: [["/", 28400, 1200], ["/api/search", 21700, 9800], ["/wp-login.php", 14100, 14100], ["/.env", 9850, 9850], ["/article/{id}", 8900, 310], ["/xmlrpc.php", 6420, 6420], ["/assets/app.js", 6100, 12]],
    ua: [["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", 48200, 900], ["Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/72.0.3626.121 Safari/537.36", 26900, 26700], ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 Version/18.6 Mobile/15E148 Safari/604.1", 19400, 120], ["python-requests/2.32.3", 15800, 14900], ["Mozilla/5.0 (compatible; ExampleBot/1.0)", 7200, 6100]],
};
const rule = (type, kind, directive, confidence, weight, count, addresses, hours, keys, examples, covered = false) => ({
    type, kind, pattern: "", directive: `Repudiator${{uri: "URI", ua: "UA", asn: "ASN"}[type]}Reputation ${directive} ${weight}.0`, confidence, weight,
    covered, count, acted: 0, fail: count, ok: 0, share: confidence === "high" ? 1 : 0.976, addresses, hours, keys, examples,
});

function statd(path, q) {
    const {from, to} = at(q);
    switch (path) {
        case "nodes":
            return {now, nodes: ["proxy1", "proxy2", "proxy3"].map((name, i) => ({name, address: `10.0.0.${i + 1}`, lastSeen: now - i, epoch: now - 864000, seq: 812300 + i * 1733, batches: 812300 + i * 1733, events: 48213377 + i * 951331, rejected: 0, connected: true, emergency: false}))};
        case "emergency":
            return {from, to, step: 60, nodes: []};
        case "timeseries":
            switch (q.get("by")) {
                case "state": return series(q, byState);
                case "node": return series(q, [["proxy1", (m, i) => all(m, i) * 0.36], ["proxy2", (m, i) => all(m, i + 3) * 0.33], ["proxy3", (m, i) => all(m, i + 7) * 0.31]]);
                case "token": return series(q, q.get("state") === "429" ? [["library-search", (_, i) => i % 17 === 0 ? 3 : 0]]
                    : [["", all], ["library-search", (_, i) => 210 + 40 * noise(i)], ["city-map", (_, i) => 120 + 30 * noise(i + 5)]]);
                default: return series(q, []);
            }
        case "top":
            return {from, to, step: 60, dim: q.get("dim"), entries: top[q.get("dim")].map(([key, count, acted]) => ({key, count, acted, error: 0, ok: count - acted, fail: 0}))};
        case "events":
            return {from, to, events: []};
        case "suggestions":
            return {
                from: now - 604800, to: now, days: 7, checked: {keys: 4182, raw: 61240}, dropped: 6, ignored: 1, suggestions: [
                    rule("uri", "directory", "\"^/wp-(admin|includes)/\"", "high", -1000, 12480, 412, 161, 14, ["/wp-admin/setup-config.php", "/wp-includes/wlwmanifest.xml"]),
                    rule("uri", "hidden", "\"/\\\\.(aws|env|git)(/|$|\\\\?)\"", "high", -1000, 9310, 388, 158, 9, ["/.env", "/.git/config", "/.aws/credentials"]),
                    rule("uri", "exact", "\"^/xmlrpc\\\\.php($|\\\\?)\"", "high", -1000, 6420, 251, 140, 1, ["/xmlrpc.php"]),
                    rule("uri", "directory", "\"^/phpmyadmin/\"", "medium", -400, 1130, 14, 31, 5, ["/phpmyadmin/index.php"]),
                    rule("ua", "product", "\"^python-requests([/ ;(]|$)\"", "medium", -400, 3870, 17, 52, 3, ["python-requests/2.32.3", "python-requests/2.31.0"]),
                    rule("asn", "exact", "64510", "low", -150, 2240, 8, 9, 1, []),
                    rule("uri", "exact", "\"^/etc/passwd\"", "high", -1000, 540, 60, 70, 1, ["/etc/passwd"], true),
                ],
            };
    }
    return null;
}

const requests = lang => [
    {id: 12, created: now - 5400, status: "pending", name: "Erika Musterfrau", email: "erika@library.example", organization: "Library Search", purpose: lang === "de" ? "Wir gleichen nachts unseren Katalog mit Ihrer Schnittstelle ab, etwa 20.000 Datensätze." : "We synchronize our catalogue with your API every night, about 20,000 records.", nets: "203.0.113.0/24", rate: 20, lang, clientIp: "203.0.113.17", decidedBy: null, decided: null, reason: null, otherRequests: 0, renews: null, renewsTokenId: null, renewsPayload: null, renewsQuota: null, renewsQuotaPeriod: null},
    {id: 11, created: now - 93600, status: "pending", name: "Max Mustermann", email: "max@citymap.example", organization: "City Map", purpose: lang === "de" ? "Unsere Karte lädt Kacheln von Ihrem Dienst." : "Our map loads tiles from your service.", nets: null, rate: 50, lang, clientIp: "198.51.100.8", decidedBy: null, decided: null, reason: null, otherRequests: 1, renews: null, renewsTokenId: null, renewsPayload: null, renewsQuota: null, renewsQuotaPeriod: null},
];

function tokend(path, q, lang) {
    switch (path) {
        case "admin/config":
            return {user: "admin", tokenDays: 365, retrieveDays: 7, tokenHeader: "X-Repudiator-Token", signKey: "k1", now, quota: true, reminderDays: 14};
        case "admin/requests":
            return {requests: requests(lang)};
    }
    return null;
}

// --------------------------------------------------------------------------------------------------------------------
// Server and browser
// --------------------------------------------------------------------------------------------------------------------

const TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml"};
let lang = "de";
const server = createServer((req, res) => {
    const url = new URL(req.url, "http://localhost");
    const api = /^\/(dashboard|tokend)\/api\/(.+)$/.exec(url.pathname);
    if (api) {
        const body = api[1] === "dashboard" ? statd(api[2], url.searchParams) : tokend(api[2], url.searchParams, lang);
        res.writeHead(body ? 200 : 404, {"Content-Type": "application/json"}).end(JSON.stringify(body ?? {error: "not found"}));
        return;
    }
    const file = join(dist, normalize(url.pathname.endsWith("/") ? `${url.pathname}index.html` : url.pathname));
    try {
        const data = readFileSync(file);
        res.writeHead(200, {"Content-Type": TYPES[extname(file)] ?? "application/octet-stream"}).end(data);
    } catch {
        res.writeHead(404).end();
    }
});
await new Promise(ok => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${server.address().port}`;

const profile = mkdtempSync(join(tmpdir(), "screenshots-"));
const chrome = spawn(CHROME, ["--headless", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--no-first-run", "--hide-scrollbars", "about:blank"], {stdio: ["ignore", "ignore", "pipe"]});
const debug = await new Promise((ok, fail) => {
    let out = "";
    chrome.stderr.on("data", d => {
        out += d;
        const m = /ws:\/\/([^/]+)\//.exec(out);
        if (m) {
            ok(m[1]);
        }
    });
    chrome.on("exit", () => fail(new Error(out)));
});
const page = (await (await fetch(`http://${debug}/json/list`)).json()).find(p => p.type === "page");
const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise(ok => ws.addEventListener("open", ok));
let id = 0;
const waiting = new Map();
ws.addEventListener("message", e => {
    const m = JSON.parse(e.data);
    waiting.get(m.id)?.(m);
    waiting.delete(m.id);
});
const send = (method, params = {}) => new Promise((ok, fail) => {
    waiting.set(++id, m => m.error ? fail(new Error(`${method}: ${m.error.message}`)) : ok(m.result));
    ws.send(JSON.stringify({id, method, params}));
});
const run = async expression => {
    const r = await send("Runtime.evaluate", {expression, awaitPromise: true, returnByValue: true});
    if (r.exceptionDetails) {
        throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    }
    return r.result.value;
};
const until = async expression => {
    for (let i = 0; i < 100; ++i) {
        if (await run(expression)) {
            return;
        }
        await new Promise(ok => setTimeout(ok, 50));
    }
    throw new Error(`timeout: ${expression}`);
};

// [name, path, width, height, condition when the page is ready, selector of the part to show]
const shots = [
    ["dashboard", "/dashboard/", 1280, 900, "document.querySelectorAll('#nodes tbody tr').length && document.querySelector('#chart-state svg')", null],
    ["suggestions", "/dashboard/", 1280, 760, "document.querySelector('#chart-state svg')", "#suggestions"],
    ["token-admin", "/tokend/admin/", 1100, 900, "document.querySelector('article.card')", null],
    ["token-form", "/tokend/", 760, 960, "document.querySelector('#request-form span').textContent", null],
];
try {
    for (lang of ["de", "en"]) {
        for (const theme of ["light", "dark"]) {
            await send("Emulation.setEmulatedMedia", {features: [{name: "prefers-color-scheme", value: theme}]});
            await send("Emulation.setUserAgentOverride", {userAgent: "screenshots", acceptLanguage: lang});
            for (const [name, path, width, height, ready, part] of shots) {
                await send("Emulation.setDeviceMetricsOverride", {width, height, deviceScaleFactor: 1.5, mobile: false});
                await send("Page.navigate", {url: `${base}${path}?lang=${lang}&t=${id}`});
                await until(`document.readyState === "complete" && !!(${ready})`);
                if (name === "suggestions") {
                    await run("document.querySelector('#suggest-form button').click()");
                    await until("!!document.querySelector('#suggest-result table')");
                }
                if (name === "token-admin") {
                    await run("document.querySelector('article.card .actions button').click(); document.activeElement.blur(); scrollTo(0, 0)");
                }
                await run("new Promise(ok => setTimeout(ok, 250))");
                const clip = part ? await run(`(() => { const r = document.querySelector(${JSON.stringify(part)}).getBoundingClientRect(); return {x: 0, y: r.top + scrollY - 16, width: innerWidth, height: Math.min(r.height + 32, 900), scale: 1}; })()`) : undefined;
                const shot = await send("Page.captureScreenshot", {format: "png", captureBeyondViewport: !!part, ...(clip ? {clip} : {})});
                const png = join(profile, "shot.png");
                writeFileSync(png, Buffer.from(shot.data, "base64"));
                execFileSync("cwebp", ["-quiet", "-q", "82", png, "-o", join(target, `${name}.${lang}.${theme}.webp`)]);
            }
        }
    }
} finally {
    chrome.removeAllListeners("exit");
    const gone = new Promise(ok => chrome.once("exit", ok));
    chrome.kill();
    await gone;
    server.close();
    rmSync(profile, {recursive: true, force: true, maxRetries: 5});
}
