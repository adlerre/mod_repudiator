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

// Dashboard of repudiator-statd. Everything from the API is put into the page as text (textContent), never as HTML:
// user agents, paths and host names come from clients.

import "./dashboard.scss";
import {Emergency, Events, get, Nodes, Series, Suggestion, Suggestions, Timeseries, Top} from "./api";
import {ChartData, ChartMarks, ChartSeries, renderChart} from "./chart";
import {fmtAgo, fmtBytes, fmtCompact, fmtDecimal, fmtInt, fmtPercent, fmtTime} from "./format";
import {has, t, translateDom} from "./i18n";

const REFRESH = 30_000;
const MAX_SERIES = 8;
const TOP_LIMIT = 10;
const EVENTS_LIMIT = 500;

const CONFIDENCE_COLORS: Record<string, string> = {
    high: "var(--ui-danger)",
    medium: "var(--ui-warning)",
    low: "var(--ui-info)",
};

const STATE_ORDER = ["OK", "POW", "WARN", "429", "BLOCK", "REJECT", "CONNLIMIT", "SLOW"];
const STATE_COLORS: Record<string, string> = {
    OK: "var(--ui-success)",
    POW: "var(--ui-info)",
    WARN: "var(--ui-warning)",
    "429": "var(--ui-primary)",
    BLOCK: "var(--ui-danger)",
    REJECT: "var(--ui-purple)",
    CONNLIMIT: "var(--ui-pink)",
    SLOW: "var(--ui-teal)",
};
const PALETTE = ["var(--ui-info)", "var(--ui-success)", "var(--ui-primary)", "var(--ui-danger)", "var(--ui-purple)",
    "var(--ui-teal)", "var(--ui-pink)", "var(--ui-warning)"];
const OTHER_COLOR = "var(--ui-muted)";

const state = {
    range: 3600,
    groupBy: "node",
    ip: "",
    timer: 0,
    loading: false,
    showHandled: false, // list the suggestions the module handles already
};

function $(sel: string): HTMLElement {
    return document.querySelector<HTMLElement>(sel)!;
}

function el(tag: string, cls?: string, text?: string): HTMLElement {
    const e = document.createElement(tag);
    if (cls) {
        e.className = cls;
    }
    if (text !== undefined) {
        e.textContent = text;
    }
    return e;
}

function cell(row: HTMLElement, text: string, cls?: string, title?: string): HTMLElement {
    const td = el("td", cls, text);
    if (title) {
        td.title = title;
    }
    row.appendChild(td);
    return td;
}

function stateLabel(s: string): string {
    return has(`states.${s}`) ? t(`states.${s}`) : s;
}

function rangeParams(): { from: number; to: number } {
    const now = Math.floor(Date.now() / 1000);
    return {from: now - state.range, to: now + 60};
}

// Values of a series for every step of the range (the API leaves out empty minutes and hours)
function fill(ts: Timeseries, s: Series): number[] {
    const n = Math.max(0, Math.ceil((ts.to - ts.from) / ts.step));
    const values = new Array<number>(n).fill(0);
    for (const p of s.points) {
        const i = Math.floor((p[0] - ts.from) / ts.step);
        if (i >= 0 && i < n) {
            values[i] += p[1];
        }
    }
    return values;
}

function times(ts: Timeseries): number[] {
    const n = Math.max(0, Math.ceil((ts.to - ts.from) / ts.step));
    return Array.from({length: n}, (_, i) => ts.from + i * ts.step);
}

// The nodes in the emergency mode per step of the time series
function emergencyMarks(ts: Timeseries, em: Emergency): ChartMarks {
    const nodes = times(ts).map(() => <string[]>[]);
    for (const n of em.nodes) {
        for (const p of n.points) {
            const i = Math.floor((p[0] - ts.from) / ts.step);
            if (em.step === ts.step && i >= 0 && i < nodes.length && p[1] > 0) {
                nodes[i].push(n.node);
            }
        }
    }
    return {label: t("emergency.label"), nodes};
}

function total(values: number[]): number {
    return values.reduce((a, b) => a + b, 0);
}

// --------------------------------------------------------------------------------------------------------------------
// Sections
// --------------------------------------------------------------------------------------------------------------------

function renderNodes(data: Nodes): void {
    const body = $("#nodes tbody");
    body.replaceChildren();
    for (const n of data.nodes) {
        const row = el("tr");
        cell(row, n.name);
        const status = cell(row, "");
        status.appendChild(el("span", n.connected ? "badge bg-success" : "badge bg-danger",
            t(n.connected ? "nodes.online" : "nodes.offline")));
        if (n.emergency) {
            status.appendChild(el("span", "badge bg-danger", t("emergency.badge")));
        }
        cell(row, n.lastSeen ? fmtAgo(n.lastSeen, data.now) : t("nodes.never"), "",
            n.lastSeen ? fmtTime(n.lastSeen, true) : undefined);
        cell(row, n.address ?? "–");
        cell(row, fmtInt(n.events), "num");
        cell(row, fmtInt(n.batches), "num");
        cell(row, fmtInt(n.rejected), n.rejected > 0 ? "num text-danger" : "num");
        body.appendChild(row);
    }

    const active = data.nodes.filter(n => n.emergency).map(n => n.name);
    const banner = $("#emergency");
    banner.textContent = t("emergency.active", {nodes: active.join(", ")});
    banner.hidden = active.length === 0;
}

function renderStates(ts: Timeseries, marks: ChartMarks): void {
    const series = ts.series
        .map(s => ({key: String(s.key), values: fill(ts, s)}))
        .sort((a, b) => {
            const ia = STATE_ORDER.indexOf(a.key);
            const ib = STATE_ORDER.indexOf(b.key);
            return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.key.localeCompare(b.key);
        });

    const tiles = $("#tiles");
    tiles.replaceChildren();
    const all = series.reduce((sum, s) => sum + total(s.values), 0);
    for (const s of series) {
        const sum = total(s.values);
        const tile = el("div", "tile");
        tile.style.borderTopColor = STATE_COLORS[s.key] ?? OTHER_COLOR;
        tile.append(el("div", "tile-label", stateLabel(s.key)), el("div", "tile-value", fmtCompact(sum)),
            el("div", "tile-sub", all > 0 ? fmtPercent(sum / all) : ""));
        tiles.appendChild(tile);
    }

    const data: ChartData = {
        times: times(ts),
        step: ts.step,
        series: series.map(s => ({
            label: stateLabel(s.key),
            color: STATE_COLORS[s.key] ?? OTHER_COLOR,
            values: s.values
        })),
        marks,
    };
    renderChart($("#chart-state"), data, t("empty"));
}

function groupLabel(by: string, key: string): string {
    if (key === "") {
        return t("breakdown.none");
    }
    if (by === "kind" && has(`kinds.${key}`)) {
        return t(`kinds.${key}`);
    }
    if (by === "state") {
        return stateLabel(key);
    }
    return key;
}

function renderGroup(ts: Timeseries, marks: ChartMarks): void {
    const series = ts.series.map(s => ({key: String(s.key), values: fill(ts, s)}))
        .sort((a, b) => total(b.values) - total(a.values));
    const shown: ChartSeries[] = series.slice(0, MAX_SERIES).map((s, i) => ({
        label: groupLabel(ts.by, s.key),
        color: PALETTE[i % PALETTE.length],
        values: s.values,
    }));
    const rest = series.slice(MAX_SERIES);
    if (rest.length > 0) {
        shown.push({
            label: `${t("breakdown.other")} (${rest.length})`,
            color: OTHER_COLOR,
            values: rest[0].values.map((_, i) => rest.reduce((sum, s) => sum + s.values[i], 0)),
        });
    }
    renderChart($("#chart-group"), {times: times(ts), step: ts.step, series: shown, marks}, t("empty"));
}

function renderTop(dim: string, top: Top): void {
    const list = $(`.card[data-dim='${dim}'] .top-list`);
    list.replaceChildren();
    if (top.entries.length === 0) {
        list.appendChild(el("p", "text-muted", t("empty")));
        return;
    }
    const max = Math.max(...top.entries.map(e => e.count));
    const table = el("table", "table top");
    const head = el("tr");
    head.append(el("th", "", t("top.key")), el("th", "num", t("top.count")), el("th", "num", t("top.acted")));
    table.appendChild(el("thead")).appendChild(head);
    const body = table.appendChild(el("tbody"));
    for (const e of top.entries) {
        const row = el("tr");
        const key = cell(row, "", "key");
        const label = dim === "ip" ? el("a", "", e.key) : el("span", "", e.key);
        label.title = e.key;
        const code = e.key.toLowerCase();
        if (dim === "country" && /^[a-z]{2}$/.test(code)) {
            // flag in front of the ISO code; codes without a flag file just show no flag
            label.prepend(el("span", `fi fi-${code}`));
        }
        if (dim === "ip") {
            label.setAttribute("href", "#drilldown");
            label.addEventListener("click", ev => {
                ev.preventDefault();
                showIp(e.key);
            });
        }
        const bar = el("div", "bar");
        const fill = el("div", "bar-fill");
        fill.style.width = `${e.count / max * 100}%`;
        const acted = el("div", "bar-acted");
        acted.style.width = `${e.count > 0 ? Math.min(1, e.acted / e.count) * 100 : 0}%`;
        fill.appendChild(acted);
        bar.appendChild(fill);
        key.append(label, bar);
        cell(row, fmtCompact(e.count), "num", e.error > 0 ? `± ${fmtInt(e.error)}` : undefined);
        cell(row, e.count > 0 ? fmtPercent(e.acted / e.count) : "–", "num");
        body.appendChild(row);
    }
    list.appendChild(table);
}

function renderTokens(requests: Timeseries, limited: Timeseries): void {
    const box = $("#tokens");
    box.replaceChildren();
    const limitedBy = new Map(limited.series.map(s => [String(s.key), total(s.points.map(p => p[1]))]));
    const rows = requests.series
        .filter(s => String(s.key) !== "")
        .map(s => ({token: String(s.key), count: total(s.points.map(p => p[1]))}))
        .sort((a, b) => b.count - a.count);
    if (rows.length === 0) {
        box.appendChild(el("p", "text-muted", t("tokens.empty")));
        return;
    }
    const table = el("table", "table");
    const head = el("tr");
    head.append(el("th", "", t("tokens.token")), el("th", "num", t("tokens.requests")),
        el("th", "num", t("tokens.limited")));
    table.appendChild(el("thead")).appendChild(head);
    const body = table.appendChild(el("tbody"));
    for (const r of rows) {
        const row = el("tr");
        cell(row, r.token);
        cell(row, fmtInt(r.count), "num");
        const lim = limitedBy.get(r.token) ?? 0;
        cell(row, fmtInt(lim), lim > 0 ? "num text-danger" : "num");
        body.appendChild(row);
    }
    box.appendChild(table);
}

async function loadIp(): Promise<void> {
    const box = $("#ip-result");
    box.replaceChildren();
    if (state.ip === "") {
        return;
    }
    const data = await get<Events>("events", {...rangeParams(), ip: state.ip, limit: EVENTS_LIMIT});
    if (data.events.length === 0) {
        box.appendChild(el("p", "text-muted", t("ip.none", {ip: state.ip})));
        return;
    }

    const counts = new Map<string, number>();
    data.events.forEach(e => counts.set(e.state, (counts.get(e.state) ?? 0) + 1));
    const summary = el("p");
    summary.appendChild(el("span", "", t("ip.count", {n: fmtInt(data.events.length)}) + ": "));
    for (const [s, n] of [...counts].sort((a, b) => b[1] - a[1])) {
        const badge = el("span", "badge", `${stateLabel(s)} ${fmtInt(n)}`);
        badge.style.backgroundColor = STATE_COLORS[s] ?? OTHER_COLOR;
        summary.appendChild(badge);
    }
    box.appendChild(summary);

    const table = el("table", "table events");
    const head = el("tr");
    for (const c of ["time", "node", "state", "status", "request", "ua", "reputation", "abuse", "flags"]) {
        head.appendChild(el("th", ["status", "reputation", "abuse"].includes(c) ? "num" : "", t(`ip.cols.${c}`)));
    }
    table.appendChild(el("thead")).appendChild(head);
    const body = table.appendChild(el("tbody"));
    for (const e of data.events) {
        const row = el("tr");
        cell(row, fmtTime(e.time, true));
        cell(row, e.node);
        const st = cell(row, "");
        const badge = el("span", "badge", stateLabel(e.state));
        badge.style.backgroundColor = STATE_COLORS[e.state] ?? OTHER_COLOR;
        st.appendChild(badge);
        cell(row, e.status !== null && e.status > 0 ? String(e.status) : "–", "num");
        const request = e.kind === "request"
            ? `${e.method ?? ""} ${e.host ?? e.vhost ?? ""}${e.uri ?? ""}`
            : `${t("kinds.connection")} ${e.local ?? e.vhost ?? ""}`;
        const details = [e.vhost && `vhost ${e.vhost}`, e.backend && `backend ${e.backend}`,
            e.token && `token ${e.token}`, e.duration !== null && e.kind === "request" && `${fmtDecimal(e.duration)} s`,
            e.bytesSent !== null && e.kind === "request" && fmtBytes(e.bytesSent)].filter(Boolean).join(", ");
        cell(row, request, "ellipsis", details || undefined);
        cell(row, e.ua ?? "–", "ellipsis", e.ua ?? undefined);
        cell(row, fmtDecimal(e.reputation), "num");
        cell(row, fmtDecimal(e.abuse), "num");
        cell(row, e.flags ?? "");
        body.appendChild(row);
    }
    const wrap = el("div", "table-wrap");
    wrap.appendChild(table);
    box.appendChild(wrap);
}

function showIp(ip: string): void {
    state.ip = ip.trim();
    (<HTMLInputElement>$("#ip-input")).value = state.ip;
    history.replaceState(null, "", state.ip ? `#ip=${encodeURIComponent(state.ip)}` : "#");
    $("#drilldown").scrollIntoView({behavior: "smooth"});
    loadIp().catch(showError);
}

// Copies the rule; without the clipboard API (no secure context) the text is selected for Ctrl+C
async function copyRule(code: HTMLElement, button: HTMLElement): Promise<void> {
    try {
        await navigator.clipboard.writeText(code.textContent ?? "");
        button.textContent = t("suggest.copied");
        window.setTimeout(() => button.textContent = t("suggest.copy"), 1500);
    } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        const sel = window.getSelection();
        sel?.removeAllRanges();
        sel?.addRange(range);
    }
}

function suggestionRow(s: Suggestion): HTMLElement {
    const row = el("tr", s.covered ? "covered" : "");
    const rule = cell(row, "", "rule");
    const code = el("code", "", s.directive);
    const copy = el("button", "copy", t("suggest.copy"));
    copy.setAttribute("type", "button");
    copy.addEventListener("click", () => copyRule(code, copy));
    rule.append(code, copy);
    if (s.covered) {
        const badge = el("span", "badge bg-muted", t("suggest.covered"));
        badge.title = t("suggest.coveredTitle");
        rule.appendChild(badge);
    }
    const conf = cell(row, "");
    const badge = el("span", "badge", t(`suggest.confidence.${s.confidence}`));
    badge.style.backgroundColor = CONFIDENCE_COLORS[s.confidence] ?? OTHER_COLOR;
    conf.appendChild(badge);
    cell(row, fmtCompact(s.count), "num");
    cell(row, fmtPercent(s.share), "num");
    cell(row, `≈ ${fmtInt(s.addresses)}`, "num");
    cell(row, fmtInt(s.hours), "num");
    const examples = s.type === "asn" ? [] : s.examples;
    const more = s.keys > examples.length && s.type !== "asn" ? ` ${t("suggest.more", {n: s.keys - examples.length})}` : "";
    cell(row, examples.join(", ") + more, "ellipsis", examples.join("\n") || undefined);
    return row;
}

// The suggestions the module handles already are only counted unless state.showHandled
function renderSuggestions(data: Suggestions): void {
    const box = $("#suggest-result");
    box.replaceChildren();
    const handled = data.suggestions.filter(s => s.covered);
    const fresh = data.suggestions.length - handled.length;
    let summary = t("suggest.summary", {
        n: fmtInt(fresh), keys: fmtInt(data.checked.keys), raw: fmtInt(data.checked.raw),
        dropped: fmtInt(data.dropped),
    });
    if (data.ignored) {
        summary += " " + t("suggest.ignored", {n: fmtInt(data.ignored)});
    }
    box.appendChild(el("p", "hint", summary));
    if (handled.length > 0) {
        const count = (type: string) => fmtInt(handled.filter(s => s.type === type).length);
        const line = el("p", "hint handled", t(state.showHandled ? "suggest.handledShown" : "suggest.handledHidden", {
            n: fmtInt(handled.length), uri: count("uri"), ua: count("ua"), asn: count("asn"),
        }));
        const toggle = el("button", "toggle-handled", t(state.showHandled ? "suggest.hide" : "suggest.show"));
        toggle.setAttribute("type", "button");
        toggle.addEventListener("click", () => {
            state.showHandled = !state.showHandled;
            renderSuggestions(data);
        });
        line.appendChild(toggle);
        box.appendChild(line);
    }
    const shown = state.showHandled ? data.suggestions : data.suggestions.filter(s => !s.covered);
    if (shown.length === 0) {
        box.appendChild(el("p", "text-muted", t(data.suggestions.length > 0 ? "suggest.noneNew" : "suggest.none")));
        return;
    }
    for (const type of ["uri", "ua", "asn"]) {
        const list = shown.filter(s => s.type === type);
        if (list.length === 0) {
            continue;
        }
        box.appendChild(el("h3", "", t(`suggest.types.${type}`)));
        const table = el("table", "table suggestions");
        const head = el("tr");
        for (const c of ["rule", "confidence", "count", "share", "addresses", "hours", "examples"]) {
            head.appendChild(el("th", ["count", "share", "addresses", "hours"].includes(c) ? "num" : "",
                t(`suggest.cols.${c}`)));
        }
        table.appendChild(el("thead")).appendChild(head);
        const body = table.appendChild(el("tbody"));
        list.forEach(s => body.appendChild(suggestionRow(s)));
        const wrap = el("div", "table-wrap");
        wrap.appendChild(table);
        box.appendChild(wrap);
    }
}

// On request only (not with the refresh): it reads the top lists of several days
async function loadSuggestions(): Promise<void> {
    const button = <HTMLButtonElement>$("#suggest-form button");
    const days = (<HTMLSelectElement>$("#suggest-days")).value;
    button.disabled = true;
    button.textContent = t("suggest.running");
    try {
        renderSuggestions(await get<Suggestions>("suggestions", {days}));
    } finally {
        button.disabled = false;
        button.textContent = t("suggest.run");
    }
}

// --------------------------------------------------------------------------------------------------------------------
// Loading
// --------------------------------------------------------------------------------------------------------------------

function showError(err: unknown): void {
    const box = $("#error");
    box.textContent = t("error", {msg: err instanceof Error ? err.message : String(err)});
    box.hidden = false;
}

async function load(): Promise<void> {
    if (state.loading) {
        return;
    }
    state.loading = true;
    try {
        const range = rangeParams();
        const [nodes, emergency, states, group, tokens, limited, ...tops] = await Promise.all([
            get<Nodes>("nodes"),
            get<Emergency>("emergency", range),
            get<Timeseries>("timeseries", {...range, by: "state"}),
            get<Timeseries>("timeseries", {...range, by: state.groupBy}),
            get<Timeseries>("timeseries", {...range, by: "token", kind: "request"}),
            get<Timeseries>("timeseries", {...range, by: "token", state: "429"}),
            ...["ip", "asn", "country", "path", "ua"].map(dim => get<Top>("top", {...range, dim, limit: TOP_LIMIT})),
        ]);
        renderNodes(nodes);
        renderStates(states, emergencyMarks(states, emergency));
        renderGroup(group, emergencyMarks(group, emergency));
        renderTokens(tokens, limited);
        tops.forEach(top => renderTop(top.dim, top));
        await loadIp();
        $("#error").hidden = true;
        $("#updated").textContent = t("updated", {time: fmtTime(Date.now() / 1000, true)});
    } catch (err) {
        showError(err);
    } finally {
        state.loading = false;
    }
}

function schedule(): void {
    window.clearInterval(state.timer);
    const auto = (<HTMLInputElement>$("#auto-refresh")).checked;
    if (auto) {
        state.timer = window.setInterval(() => {
            if (!document.hidden) {
                load();
            }
        }, REFRESH);
    }
}

function selectRange(range: number): void {
    state.range = range;
    document.querySelectorAll<HTMLButtonElement>("[data-range]").forEach(b =>
        b.classList.toggle("active", Number(b.dataset.range) === range));
    load();
}

function init(): void {
    translateDom();
    document.title = `mod_repudiator ${t("title")}`;

    document.querySelectorAll<HTMLButtonElement>("[data-range]").forEach(b =>
        b.addEventListener("click", () => selectRange(Number(b.dataset.range))));
    $("#group-by").addEventListener("change", ev => {
        state.groupBy = (<HTMLSelectElement>ev.target).value;
        load();
    });
    $("#auto-refresh").addEventListener("change", schedule);
    $("#ip-form").addEventListener("submit", ev => {
        ev.preventDefault();
        showIp((<HTMLInputElement>$("#ip-input")).value);
    });
    $("#suggest-form").addEventListener("submit", ev => {
        ev.preventDefault();
        loadSuggestions().catch(showError);
    });
    document.addEventListener("visibilitychange", () => {
        if (!document.hidden) {
            load();
        }
    });
    let resizeTimer = 0;
    window.addEventListener("resize", () => {
        window.clearTimeout(resizeTimer);
        resizeTimer = window.setTimeout(load, 300);
    });

    const hash = new URLSearchParams(location.hash.slice(1));
    state.ip = hash.get("ip") ?? "";
    (<HTMLInputElement>$("#ip-input")).value = state.ip;

    schedule();
    selectRange(state.range);
}

document.addEventListener("DOMContentLoaded", init);
