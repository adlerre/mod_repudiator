// State of the configuration wizard. The keys are the data-key attributes of the form fields (pages/wizard.js).

export type Os = "el10" | "el9" | "el8" | "debian13" | "ubuntu24.04";
export type Place = "own" | "node" | "statd"; // own host, first proxy, host of the statistics server

export interface ProxyNode {
    name: string; // output of hostname
    ip: string;
    statsSecret: string;
}

export interface State {
    os: Os;
    cluster: boolean;
    nodes: ProxyNode[]; // the first one only for a single server
    observe: boolean;
    reverseProxy: boolean;

    geo: boolean;
    geoAsn: string;
    geoCountry: string;
    lb: boolean;
    lbAddrs: string;
    trusted: string;
    limit: number; // requests per scan window and address until the challenge

    pow: boolean;
    powDifficulty: number;
    powHours: number;
    ruleScanner: boolean;
    ruleInjection: boolean;
    ruleOldBrowsers: boolean;
    ruleAiCrawlers: boolean;
    ruleWordpress: boolean;
    rulePhp: boolean;
    ruleSearch: boolean;
    countries: string;
    countryValue: number;

    errorRatio: boolean;
    earlyReject: boolean;
    slow: boolean;
    maxConns: number; // 0 = off
    emergency: boolean;
    emergencyRate: number;

    peerMode: "counters" | "verdict";
    peerPort: number;

    statd: boolean;
    statdPlace: "own" | "node";
    statdHost: string;
    anonymize: "Off" | "truncate" | "hmac";
    rawDays: number;
    hourDays: number;

    tokens: "none" | "script" | "tokend";
    tokendPlace: Place;
    tokendHost: string;
    publicUrl: string;
    mailFrom: string;
    adminMail: string;
    tokenDays: number;
    quotas: boolean;

    secretPow: string;
    secretPeer: string;
    secretToken: string;
    secretAnon: string;
}

export function randomSecret(): string {
    return Array.from(crypto.getRandomValues(new Uint8Array(32)), b => b.toString(16).padStart(2, "0")).join("");
}

export function newNode(name: string, ip: string): ProxyNode {
    return {name, ip, statsSecret: randomSecret()};
}

export function defaults(): State {
    return {
        os: "el9",
        cluster: false,
        nodes: [newNode("proxy1", "10.0.0.1"), newNode("proxy2", "10.0.0.2")],
        observe: true,
        reverseProxy: true,
        geo: true,
        geoAsn: "/usr/share/GeoIP/GeoLite2-ASN.mmdb",
        geoCountry: "/usr/share/GeoIP/GeoLite2-Country.mmdb",
        lb: false,
        lbAddrs: "",
        trusted: "",
        limit: 4500,
        pow: true,
        powDifficulty: 16,
        powHours: 1,
        ruleScanner: true,
        ruleInjection: true,
        ruleOldBrowsers: false,
        ruleAiCrawlers: false,
        ruleWordpress: false,
        rulePhp: false,
        ruleSearch: false,
        countries: "",
        countryValue: -100,
        errorRatio: true,
        earlyReject: true,
        slow: true,
        maxConns: 0,
        emergency: false,
        emergencyRate: 5000,
        peerMode: "counters",
        peerPort: 7946,
        statd: false,
        statdPlace: "own",
        statdHost: "stats.example.org",
        anonymize: "Off",
        rawDays: 7,
        hourDays: 90,
        tokens: "none",
        tokendPlace: "own",
        tokendHost: "tokens.example.org",
        publicUrl: "https://tokens.example.org/tokens/",
        mailFrom: "tokens@example.org",
        adminMail: "admin@example.org",
        tokenDays: 365,
        quotas: true,
        secretPow: randomSecret(),
        secretPeer: randomSecret(),
        secretToken: randomSecret(),
        secretAnon: randomSecret(),
    };
}
