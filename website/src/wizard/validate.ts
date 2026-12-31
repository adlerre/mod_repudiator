// Checks the values of the wizard. The keys are those of the fields; nodes.<i>.name and nodes.<i>.ip for the proxies.

import type {State} from "./model";

export type Errors = Record<string, string>; // field -> key of the message (content/*.js, wizard.errors)

export function isIPv4(s: string): boolean {
    const p = s.split(".");
    return p.length === 4 && p.every(o => /^(0|[1-9]\d{0,2})$/.test(o) && Number(o) <= 255);
}

export function isIPv6(s: string): boolean {
    if (!/^[0-9a-f:]+$/i.test(s) || !s.includes(":") || s.includes(":::")) {
        return false;
    }
    const halves = s.split("::");
    if (halves.length > 2) {
        return false;
    }
    const groups = halves.flatMap(h => h === "" ? [] : h.split(":"));
    return groups.every(g => /^[0-9a-f]{1,4}$/i.test(g)) && (halves.length === 2 ? groups.length < 8 : groups.length === 8);
}

export function isNet(s: string): boolean {
    const [ip, bits, ...rest] = s.split("/");
    const max = isIPv4(ip) ? 32 : isIPv6(ip) ? 128 : -1;
    return max > 0 && rest.length === 0 && (bits === undefined || (/^\d{1,3}$/.test(bits) && Number(bits) <= max));
}

const HOST = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/i;

function isHost(s: string): boolean {
    return isIPv4(s) || isIPv6(s) || (HOST.test(s) && !/^[\d.]+$/.test(s));
}

function isEmail(s: string): boolean {
    return s.length <= 254 && /^[a-z0-9.!$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(s);
}

function isUrl(s: string): boolean {
    return /^https:\/\/[^\s#"<>]+$/.test(s) && URL.canParse(s);
}

function list(s: string): string[] {
    return s.split(/[\s,;]+/).filter(v => v !== "");
}

export function validate(s: State): Errors {
    const e: Errors = {};
    const int = (key: keyof State, min: number, max: number) => {
        const v = s[key];
        if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) {
            e[key] = "number";
        }
    };
    const path = (key: "geoAsn" | "geoCountry") => {
        if (!/^\/[^\s"#$]+$/.test(s[key])) {
            e[key] = "path";
        }
    };

    const nodes = s.cluster ? s.nodes : s.nodes.slice(0, 1);
    nodes.forEach((n, i) => {
        if (!HOST.test(n.name)) {
            e[`nodes.${i}.name`] = "host";
        } else if (nodes.findIndex(o => o.name.toLowerCase() === n.name.toLowerCase()) !== i
            || ["stats", "tokens"].includes(n.name.toLowerCase())) {
            e[`nodes.${i}.name`] = "duplicate";
        }
        if (s.cluster || (s.statd && s.statdPlace === "own") || s.tokens === "tokend") {
            if (!isIPv4(n.ip) && !isIPv6(n.ip)) {
                e[`nodes.${i}.ip`] = "ip";
            } else if (nodes.findIndex(o => o.ip === n.ip) !== i) {
                e[`nodes.${i}.ip`] = "duplicate";
            }
        }
    });
    if (s.cluster) {
        if (s.nodes.length < 2 || s.nodes.length > 8) {
            e.nodes = "nodeCount";
        }
        int("peerPort", 1024, 65535);
    }
    if (s.geo) {
        path("geoAsn");
        path("geoCountry");
        if (!list(s.countries).every(c => /^[a-z]{2}$/i.test(c))) {
            e.countries = "countries";
        }
        int("countryValue", -10000, 10000);
    }
    if (s.lb && (list(s.lbAddrs).length === 0 || !list(s.lbAddrs).every(isNet))) {
        e.lbAddrs = "nets";
    }
    if (!list(s.trusted).every(isNet)) {
        e.trusted = "nets";
    }
    int("limit", 10, 1000000);
    if (s.pow) {
        int("powDifficulty", 1, 32);
        int("powHours", 1, 720);
    }
    int("maxConns", 0, 100000);
    if (s.emergency) {
        int("emergencyRate", 1, 10000000);
    }
    if (s.statd) {
        if (s.statdPlace === "own" && !isHost(s.statdHost)) {
            e.statdHost = "host";
        }
        int("rawDays", 1, 3650);
        int("hourDays", 1, 3650);
    }
    if (s.tokens === "tokend") {
        if ((s.tokendPlace === "own" || (s.tokendPlace === "statd" && !s.statd)) && !isHost(s.tokendHost)) {
            e.tokendHost = "host";
        }
        if (!isUrl(s.publicUrl)) {
            e.publicUrl = "url";
        }
        if (!isEmail(s.mailFrom)) {
            e.mailFrom = "email";
        }
        if (s.adminMail !== "" && !isEmail(s.adminMail)) {
            e.adminMail = "email";
        }
        int("tokenDays", 1, 3650);
    }
    return e;
}
