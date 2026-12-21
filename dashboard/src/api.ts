/*
 * This program is free software; you can use it, redistribute it
 * and / or modify it under the terms of the GNU General Public License
 * (GPL) as published by the Free Software Foundation; either version 3
 * of the License or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */

// Client of the repudiator-statd API (see README, "API"). The base URL is "api/" relative to the page, or the
// content of <meta name="repudiator-api">.

export interface StatdNode {
    name: string;
    address: string | null;
    lastSeen: number | null;
    epoch: number | null;
    seq: number | null;
    batches: number;
    events: number;
    rejected: number;
    connected: boolean;
    emergency: boolean; // events with the flag emergency in the current or the last complete minute
}

export interface Nodes {
    now: number;
    nodes: StatdNode[];
}

// [time, count, events, bytes, duration]
export type Point = [number, number, number, number, number];

export interface Series {
    key: string | number;
    points: Point[];
}

export interface Timeseries {
    from: number;
    to: number;
    step: number;
    by: string;
    series: Series[];
}

// Minutes or hours in which a node sent events in the emergency mode: [time, events]
export interface Emergency {
    from: number;
    to: number;
    step: number;
    nodes: { node: string; points: [number, number][] }[];
}

export interface TopEntry {
    key: string;
    count: number;
    acted: number;
    error: number;
    ok?: number;   // asn, path, ua: passed on and answered with 2xx/304
    fail?: number; // asn, path, ua: passed on and answered with 4xx
}

export interface Top {
    from: number;
    to: number;
    step: number;
    dim: string;
    entries: TopEntry[];
}

export interface RawEvent {
    time: number;
    node: string;
    kind: string;
    state: string;
    ip: string | null;
    asn: number | null;
    country: string | null;
    vhost: string | null;
    local: string | null;
    host: string | null;
    token: string | null;
    backend: string | null;
    method: string | null;
    uri: string | null;
    ua: string | null;
    status: number | null;
    duration: number | null;
    bytesSent: number | null;
    requestLength: number | null;
    reputation: number | null;
    abuse: number | null;
    flags: string | null;
}

export interface Events {
    from: number;
    to: number;
    events: RawEvent[];
}

// A rule suggestion (see README, "Rule suggestions")
export interface Suggestion {
    type: "uri" | "ua" | "asn";
    kind: "hidden" | "directory" | "extension" | "product" | "exact";
    pattern: string;
    directive: string;
    confidence: "high" | "medium" | "low";
    weight: number;
    covered: boolean; // the module acted on at least 90 % of the requests already
    count: number;
    acted: number;
    fail: number;
    ok: number;
    share: number; // failed or acted on
    addresses: number;
    hours: number;
    keys: number;
    examples: string[];
}

export interface Suggestions {
    from: number;
    to: number;
    days: number;
    checked: { keys: number; raw: number };
    dropped: number;
    ignored?: number; // keys matched by SuggestIgnore (statd 1.32 and later)
    suggestions: Suggestion[];
}

export type Params = Record<string, string | number | undefined>;

function baseUrl(): URL {
    const meta = document.querySelector<HTMLMetaElement>("meta[name='repudiator-api']");
    const base = meta?.content || "api/";
    return new URL(base.endsWith("/") ? base : base + "/", document.baseURI);
}

export async function get<T>(endpoint: string, params: Params = {}): Promise<T> {
    const url = new URL(endpoint, baseUrl());
    for (const [k, v] of Object.entries(params)) {
        if (v !== undefined && v !== "") {
            url.searchParams.set(k, String(v));
        }
    }
    const res = await fetch(url, {headers: {Accept: "application/json"}, credentials: "same-origin"});
    let body: unknown = null;
    try {
        body = await res.json();
    } catch {
        // handled below
    }
    if (!res.ok || body === null) {
        const msg = body !== null && typeof body === "object" && "error" in body ? String((body as {
            error: unknown
        }).error) : res.statusText;
        throw new Error(`${url.pathname}: ${res.status} ${msg}`);
    }
    return body as T;
}
