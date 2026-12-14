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

// Admin view: requests (approve, reject), tokens (new retrieval link, renew, revoke) and the audit log. The page and
// api/admin/ are protected by the login of the web server in front; all texts of the requests are set as text, never
// as HTML.

import "./tokend.scss";
import {ApiError, get, post} from "./api";
import {errorText, showAlert} from "./common";
import {lang, t, translateDom} from "./i18n";

interface Config {
    user: string;
    tokenDays: number;
    retrieveDays: number;
    tokenHeader: string;
    signKey: string;
    now: number;
    quota: boolean;
    reminderDays: number;
}

interface Request {
    id: number;
    created: number;
    status: string;
    name: string;
    email: string;
    organization: string;
    purpose: string;
    nets: string | null;
    rate: number | null;
    lang: string;
    clientIp: string;
    decidedBy: string | null;
    decided: number | null;
    reason: string | null;
    otherRequests: number;
    renews: number | null;
    renewsTokenId: string | null;
    renewsPayload: string | null;
    renewsQuota: number | null;
    renewsQuotaPeriod: string | null;
}

interface Payload {
    id: string;
    exp: number;
    nets?: string[];
    damp?: number;
    rate?: number;
    burst?: number;
    conc?: number;
}

interface Token {
    id: number;
    request: number;
    tokenId: string;
    kid: string;
    payload: string;
    exp: number;
    status: string;
    created: number;
    createdBy: string;
    retrieveExpires: number | null;
    delivered: number | null;
    revoked: number | null;
    revokedBy: string | null;
    revokeReason: string | null;
    replaces: string | null;
    replacedBy: string | null;
    quota: number | null;
    quotaPeriod: string | null;
    quotaUsed: number | null;
    quotaChecked: number | null;
    reminded: number | null;
    suspendedUntil: number | null;
    name: string;
    email: string;
    organization: string;
}

interface AuditEntry {
    id: number;
    time: number;
    actor: string;
    action: string;
    request: number | null;
    token: number | null;
    tokenId: string | null;
    detail: string | null;
}

type Tab = "requests" | "tokens" | "audit";

const filters: Record<Tab, string[]> = {
    requests: ["pending", "unconfirmed", "approved", "rejected", "all"],
    tokens: ["active", "issued", "revoked", "expired", "all"],
    audit: ["all"],
};

translateDom();

const alertBox = document.getElementById("error")!;
const noticeBox = document.getElementById("notice")!;
const list = document.getElementById("list")!;
const filter = document.getElementById("filter") as HTMLSelectElement;
const filterExtra = document.getElementById("filter-extra")!;
let config: Config;
let tab: Tab = "requests";
let auditScope: { request?: number; token?: number } = {};

// --------------------------------------------------------------------------------------------------------------------
// DOM helpers
// --------------------------------------------------------------------------------------------------------------------

type Child = Node | string | null | undefined | false;

function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Record<string, string> = {},
                                                    ...children: Child[]): HTMLElementTagNameMap[K] {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
        e.setAttribute(k, v);
    }
    for (const c of children) {
        if (c !== null && c !== undefined && c !== false) {
            e.append(c);
        }
    }
    return e;
}

function button(label: string, onClick: () => void, cls = "secondary"): HTMLButtonElement {
    const b = h("button", {type: "button", class: cls}, label);
    b.addEventListener("click", onClick);
    return b;
}

function date(t: number | null | undefined): string {
    return t ? new Date(t * 1000).toLocaleDateString(lang, {year: "numeric", month: "2-digit", day: "2-digit"}) : "–";
}

function dateTime(t: number | null | undefined): string {
    return t ? new Date(t * 1000).toLocaleString(lang, {dateStyle: "short", timeStyle: "short"}) : "–";
}

// A list of facts: [label, value] pairs, empty values left out
function facts(rows: [string, Child][]): HTMLDListElement {
    const dl = h("dl", {class: "facts"});
    for (const [k, v] of rows) {
        if (v !== null && v !== undefined && v !== false && v !== "") {
            dl.append(h("dt", {}, k), h("dd", {}, v));
        }
    }
    return dl;
}

function badge(status: string): HTMLSpanElement {
    return h("span", {class: `badge badge-${status}`}, t(`admin.status.${status}`));
}

function notify(msg: string): void {
    showAlert(alertBox, "");
    showAlert(noticeBox, msg);
}

// Runs an action of a form: disables its buttons meanwhile, shows the error in the form
async function act(form: HTMLElement, action: () => Promise<string>): Promise<void> {
    const err = form.querySelector<HTMLElement>(".alert")!;
    const buttons = form.querySelectorAll("button");
    buttons.forEach(b => b.disabled = true);
    showAlert(err, "");
    try {
        const msg = await action();
        notify(msg);
        await load();
    } catch (e) {
        showAlert(err, e instanceof ApiError ? errorText(e) : (e as Error).message);
    } finally {
        buttons.forEach(b => b.disabled = false);
    }
}

// --------------------------------------------------------------------------------------------------------------------
// Token values (approve, renew)
// --------------------------------------------------------------------------------------------------------------------

// A proposal for the id of a token: the organization in lower case, letters, digits and '-' only
function proposeId(organization: string): string {
    const id = organization.replace(/ä/gi, "ae").replace(/ö/gi, "oe").replace(/ü/gi, "ue").replace(/ß/g, "ss")
        .normalize("NFKD").replace(/[̀-ͯ]/g, "").toLowerCase()
        .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
    return id || "token";
}

function dayInput(t: number): string {
    return new Date(t * 1000).toISOString().slice(0, 10);
}

function input(name: string, value: string, attrs: Record<string, string> = {}): HTMLInputElement {
    const e = h("input", {name, ...attrs});
    e.value = value;
    return e;
}

function field(label: string, control: HTMLElement, hint?: string): HTMLLabelElement {
    return h("label", {class: "field"}, h("span", {}, label), control, hint ? h("small", {}, hint) : null);
}

function num(v: number | null | undefined): string {
    return v === null || v === undefined ? "" : String(v);
}

interface Quota {
    quota?: number | null;
    quotaPeriod?: string | null;
}

// The quota fields (only with StatsApi): period (none, day, month) and the number of requests
function quotaFields(q: Quota): HTMLElement | null {
    if (!config.quota) {
        return null;
    }
    const period = h("select", {name: "quotaPeriod"},
        ...["", "day", "month"].map(v => {
            const o = h("option", {value: v}, t(`admin.quota.period.${v || "none"}`));
            o.selected = (q.quota ? q.quotaPeriod ?? "" : "") === v;
            return o;
        }));
    return h("div", {class: "row quota"},
        field(t("admin.quota.period.label"), period),
        field(t("admin.quota.limit"), input("quota", num(q.quota), {inputmode: "numeric"}), t("admin.quota.hint")));
}

function readQuota(form: HTMLElement): Record<string, unknown> {
    if (!config.quota) {
        return {};
    }
    const period = (form.querySelector("[name=quotaPeriod]") as HTMLSelectElement).value;
    const raw = (form.querySelector("[name=quota]") as HTMLInputElement).value.trim().replace(/[.\s]/g, "");
    if (period === "") {
        return {quota: null};
    }
    const quota = Number(raw);
    if (raw === "" || !Number.isInteger(quota) || quota < 1) {
        throw new Error(t("admin.quota.invalid"));
    }
    return {quota, quotaPeriod: period};
}

// "1.234 of 10.000 per day (as of ...)"; "" without a quota
function quotaText(tk: Token): string {
    if (!tk.quota) {
        return "";
    }
    const n = (v: number) => Math.round(v).toLocaleString(lang);
    const per = t(`admin.quota.per.${tk.quotaPeriod}`);
    return tk.quotaUsed === null
        ? t("admin.quota.notCounted", {quota: n(tk.quota), per})
        : t("admin.quota.used", {used: n(tk.quotaUsed), quota: n(tk.quota), per, time: dateTime(tk.quotaChecked)});
}

// The fields of a token; spec gives the values shown
function specFields(spec: Partial<Payload>, idHint?: string, q: Quota = {}): HTMLElement {
    const nets = h("textarea", {name: "nets", rows: "2", spellcheck: "false"});
    nets.value = (spec.nets ?? []).join("\n");
    return h("div", {class: "spec"},
        field(t("admin.spec.id"), input("id", spec.id ?? "", {maxlength: "64", spellcheck: "false"}), idHint),
        field(t("admin.spec.exp"), input("exp", dayInput(spec.exp ?? config.now + config.tokenDays * 86400),
            {type: "date"})),
        field(t("admin.spec.nets"), nets, t("admin.spec.netsHint")),
        h("div", {class: "row"},
            field(t("admin.spec.rate"), input("rate", num(spec.rate), {inputmode: "decimal"})),
            field(t("admin.spec.burst"), input("burst", num(spec.burst), {inputmode: "decimal"})),
            field(t("admin.spec.conc"), input("conc", num(spec.conc), {inputmode: "decimal"})),
            field(t("admin.spec.damp"), input("damp", num(spec.damp), {inputmode: "decimal"}))),
        h("small", {}, t("admin.spec.limitsHint")),
        quotaFields(q));
}

// Reads the fields of specFields; throws on a number that isn't one
function readSpec(form: HTMLElement): Record<string, unknown> {
    const v = (n: string) => (form.querySelector(`[name=${n}]`) as HTMLInputElement).value.trim();
    const number = (n: string) => {
        const s = v(n).replace(",", ".");
        if (s === "") {
            return null;
        }
        const x = Number(s);
        if (!Number.isFinite(x)) {
            throw new Error(t("admin.notNumber", {field: t(`admin.spec.${n}`)}));
        }
        return x;
    };
    const day = v("exp");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) {
        throw new Error(t("admin.spec.expMissing"));
    }
    return {
        id: v("id"),
        exp: Math.floor(Date.parse(day + "T23:59:59Z") / 1000),
        nets: v("nets").split(/[\s,]+/).filter(s => s !== ""),
        rate: number("rate"),
        burst: number("burst"),
        conc: number("conc"),
        damp: number("damp"),
        ...readQuota(form),
    };
}

// A form below a card, opened by a button; only one at a time per card
function openForm(card: HTMLElement, title: string, body: HTMLElement[], submitLabel: string,
                  submit: (form: HTMLElement) => Promise<string>, danger = false): void {
    card.querySelector(".card-form")?.remove();
    const err = h("div", {class: "alert", role: "alert", hidden: ""});
    const form = h("div", {class: "card-form"}, h("h3", {}, title), err, ...body);
    form.append(h("div", {class: "actions"},
        button(submitLabel, () => act(form, () => submit(form)), danger ? "danger" : ""),
        button(t("admin.cancel"), () => form.remove())));
    card.append(form);
    form.querySelector<HTMLElement>("input, textarea")?.focus();
}

function reasonField(): HTMLLabelElement {
    return field(t("admin.reason"), h("textarea", {name: "reason", rows: "3", maxlength: "1000"}),
        t("admin.reasonHint"));
}

function reasonOf(form: HTMLElement): string {
    return (form.querySelector("[name=reason]") as HTMLTextAreaElement).value.trim();
}

// --------------------------------------------------------------------------------------------------------------------
// Requests
// --------------------------------------------------------------------------------------------------------------------

function requestCard(r: Request): HTMLElement {
    const card = h("article", {class: "card"},
        h("header", {},
            h("strong", {}, `#${r.id} ${r.organization}`), badge(r.status),
            h("span", {class: "hint"}, dateTime(r.created))),
        facts([
            [t("admin.req.name"), r.name],
            [t("admin.req.email"), h("a", {href: `mailto:${r.email}`}, r.email)],
            [t("admin.req.purpose"), h("div", {class: "pre"}, r.purpose)],
            [t("admin.req.nets"), r.nets ? r.nets.split(",").join(", ") : t("admin.req.anyNet")],
            [t("admin.req.rate"), r.rate !== null ? String(r.rate) : "–"],
            [t("admin.req.client"), `${r.clientIp} · ${r.lang}`],
            [t("admin.req.others"), r.otherRequests > 0 ? String(r.otherRequests) : ""],
            [t("admin.req.renews"), r.renewsTokenId ? h("span", {class: "mono"}, r.renewsTokenId) : ""],
            [t("admin.req.decided"), r.decidedBy ? `${r.decidedBy}, ${dateTime(r.decided)}` : ""],
            [t("admin.reason"), r.reason ? h("div", {class: "pre"}, r.reason) : ""],
        ]));
    const actions = h("div", {class: "actions"});
    if (r.status === "pending") {
        actions.append(
            button(t("admin.approve"), () => openForm(card, t("admin.approveTitle"),
                [...(r.renewsTokenId ? [h("p", {}, t("admin.approveRenewal", {id: r.renewsTokenId}))] : []),
                    specFields({
                        // A renewal keeps the limits of the old token; the server takes its next id version
                        ...(r.renewsPayload ? JSON.parse(r.renewsPayload) as Payload : {}),
                        id: r.renewsTokenId ? "" : proposeId(r.organization),
                        exp: undefined,
                        nets: r.nets ? r.nets.split(",") : [],
                        rate: r.rate ?? undefined,
                    }, r.renewsTokenId ? t("admin.renewIdHint") : undefined,
                    {quota: r.renewsQuota, quotaPeriod: r.renewsQuotaPeriod})],
                t("admin.approveSubmit"),
                async form => {
                    const spec = readSpec(form);
                    await post("admin/approve", {request: r.id, ...spec});
                    return t("admin.approved", {id: String(spec.id), email: r.email});
                }), ""),
            button(t("admin.reject"), () => openForm(card, t("admin.rejectTitle"), [reasonField()],
                t("admin.rejectSubmit"), async form => {
                    await post("admin/reject", {request: r.id, reason: reasonOf(form)});
                    return t("admin.rejected", {email: r.email});
                }, true)));
    }
    actions.append(button(t("admin.history"), () => showAudit({request: r.id})));
    card.append(actions);
    return card;
}

// --------------------------------------------------------------------------------------------------------------------
// Tokens
// --------------------------------------------------------------------------------------------------------------------

function tokenStatus(tk: Token): string {
    if (tk.status !== "revoked" && tk.exp <= config.now) {
        return "expired";
    }
    return tk.status !== "revoked" && tk.suspendedUntil !== null && tk.suspendedUntil > config.now
        ? "suspended" : tk.status;
}

function limits(p: Payload): string {
    const parts: string[] = [];
    for (const k of ["rate", "burst", "conc", "damp"] as const) {
        if (p[k] !== undefined) {
            parts.push(`${k} ${p[k]}`);
        }
    }
    return parts.length ? parts.join(", ") : t("admin.tok.noLimits");
}

function tokenCard(tk: Token): HTMLElement {
    const p = JSON.parse(tk.payload) as Payload;
    const status = tokenStatus(tk);
    const card = h("article", {class: "card"},
        h("header", {},
            h("strong", {class: "mono"}, tk.tokenId), badge(status),
            h("span", {class: "hint"}, `${tk.organization ?? ""}`)),
        facts([
            [t("admin.tok.user"), tk.email ? `${tk.name} <${tk.email}>` : ""],
            [t("admin.tok.exp"), date(tk.exp)],
            [t("admin.req.nets"), p.nets?.length ? p.nets.join(", ") : t("admin.req.anyNet")],
            [t("admin.tok.limits"), limits(p)],
            [t("admin.quota.label"), quotaText(tk)],
            [t("admin.quota.suspended"), status === "suspended"
                ? t("admin.quota.suspendedUntil", {time: dateTime(tk.suspendedUntil)}) : ""],
            [t("admin.tok.created"), `${tk.createdBy}, ${dateTime(tk.created)} · ${tk.kid}`],
            [t("admin.tok.link"), tk.status === "issued" ? t("admin.tok.linkUntil", {date: dateTime(tk.retrieveExpires)}) : ""],
            [t("admin.tok.delivered"), tk.delivered ? dateTime(tk.delivered) : ""],
            [t("admin.tok.revoked"), tk.revoked
                ? `${tk.revokedBy}, ${dateTime(tk.revoked)}${tk.revokeReason ? " – " + tk.revokeReason : ""}` : ""],
            [t("admin.tok.replaces"), tk.replaces ? h("span", {class: "mono"}, tk.replaces) : ""],
            [t("admin.tok.replacedBy"), tk.replacedBy ? h("span", {class: "mono"}, tk.replacedBy) : ""],
            [t("admin.tok.reminded"), tk.reminded ? dateTime(tk.reminded) : ""],
        ]));
    const actions = h("div", {class: "actions"});
    if (tk.status === "issued") {
        actions.append(button(t("admin.newLink"), () => openForm(card, t("admin.newLinkTitle"),
            [h("p", {}, t("admin.newLinkText", {email: tk.email, days: config.retrieveDays}))],
            t("admin.newLinkSubmit"), async () => {
                await post("admin/link", {token: tk.id});
                return t("admin.linkSent", {email: tk.email});
            })));
    }
    if (tk.status !== "revoked") {
        actions.append(
            button(t("admin.renew"), () => openForm(card, t("admin.renewTitle"),
                [h("p", {}, t("admin.renewText")),
                    specFields({...p, id: "", exp: Math.max(tk.exp, config.now) + config.tokenDays * 86400},
                        t("admin.renewIdHint"), tk)],
                t("admin.renewSubmit"), async form => {
                    const r = await post<{ id: string }>("admin/renew", {token: tk.id, ...readSpec(form)});
                    return t("admin.renewed", {id: r.id, email: tk.email});
                })),
            ...(config.quota ? [button(t("admin.quota.edit"), () => {
                openForm(card, t("admin.quota.editTitle", {id: tk.tokenId}), [quotaFields(tk)!], t("admin.quota.save"),
                    async form => {
                        await post("admin/quota", {token: tk.id, ...readQuota(form)});
                        return t("admin.quota.saved", {id: tk.tokenId});
                    });
            })] : []),
            button(t("admin.revoke"), () => {
                const notifyBox = h("input", {type: "checkbox", name: "notify", checked: ""});
                openForm(card, t("admin.revokeTitle", {id: tk.tokenId}),
                    [h("p", {}, t("admin.revokeText")), reasonField(),
                        h("label", {class: "check"}, notifyBox, t("admin.revokeNotify"))],
                    t("admin.revokeSubmit"), async form => {
                        const r = await post<{ mailed: boolean }>("admin/revoke",
                            {token: tk.id, reason: reasonOf(form), notify: notifyBox.checked});
                        return t(r.mailed ? "admin.revokedMailed" : "admin.revoked", {id: tk.tokenId});
                    }, true);
            }));
    }
    actions.append(button(t("admin.history"), () => showAudit({request: tk.request})));
    card.append(actions);
    return card;
}

// --------------------------------------------------------------------------------------------------------------------
// Audit
// --------------------------------------------------------------------------------------------------------------------

function auditTable(entries: AuditEntry[]): HTMLElement {
    const tbody = h("tbody");
    for (const a of entries) {
        tbody.append(h("tr", {},
            h("td", {class: "nowrap"}, dateTime(a.time)),
            h("td", {}, a.actor),
            h("td", {}, t(`admin.action.${a.action}`)),
            h("td", {}, a.request ? `#${a.request}` : ""),
            h("td", {class: "mono"}, a.tokenId ?? ""),
            h("td", {class: "detail"}, a.detail ?? "")));
    }
    return h("div", {class: "table-wrap"}, h("table", {class: "audit"},
        h("thead", {}, h("tr", {}, ...["time", "actor", "action", "request", "token", "detail"]
            .map(k => h("th", {}, t(`admin.audit.${k}`))))),
        tbody));
}

function showAudit(scope: { request?: number; token?: number }): void {
    auditScope = scope;
    if (location.hash === "#audit") {
        setTab();
    } else {
        location.hash = "audit"; // keeps the scope: setTab only clears it for the other tabs
    }
}

// --------------------------------------------------------------------------------------------------------------------
// Tabs
// --------------------------------------------------------------------------------------------------------------------

function setTab(): void {
    const name = location.hash.slice(1);
    const next: Tab = name === "tokens" || name === "audit" ? name : "requests";
    if (next !== tab) {
        filter.dataset.value = "";
    }
    if (next !== "audit") {
        auditScope = {};
    }
    tab = next;
    document.querySelectorAll<HTMLAnchorElement>("a[data-tab]")
        .forEach(a => a.classList.toggle("active", a.dataset.tab === tab));
    const current = filter.dataset.value || filters[tab][0];
    filter.replaceChildren(...filters[tab].map(f => {
        const o = h("option", {value: f}, t(`admin.filter.${f}`));
        o.selected = f === current;
        return o;
    }));
    filter.disabled = tab === "audit";
    void load();
}

async function load(): Promise<void> {
    const f = filter.value;
    filter.dataset.value = f;
    filterExtra.replaceChildren();
    try {
        if (tab === "requests") {
            const r = await get<{ requests: Request[] }>(`admin/requests?status=${f}`);
            list.replaceChildren(...(r.requests.length ? r.requests.map(requestCard)
                : [h("p", {class: "hint"}, t("admin.noRequests"))]));
        } else if (tab === "tokens") {
            const r = await get<{ tokens: Token[] }>(`admin/tokens?status=${f}`);
            list.replaceChildren(...(r.tokens.length ? r.tokens.map(tokenCard)
                : [h("p", {class: "hint"}, t("admin.noTokens"))]));
        } else {
            const q = new URLSearchParams();
            if (auditScope.request) {
                q.set("request", String(auditScope.request));
                filterExtra.append(t("admin.auditOf", {request: auditScope.request}), " ",
                    button(t("admin.auditAll"), () => {
                        auditScope = {};
                        void load();
                    }));
            }
            const r = await get<{ audit: AuditEntry[] }>(`admin/audit?${q}`);
            list.replaceChildren(r.audit.length ? auditTable(r.audit) : h("p", {class: "hint"}, t("admin.noAudit")));
        }
        showAlert(alertBox, "");
    } catch (e) {
        showAlert(alertBox, errorText(e));
    }
}

async function start(): Promise<void> {
    try {
        config = await get<Config>("admin/config");
    } catch (e) {
        showAlert(alertBox, errorText(e));
        return;
    }
    document.getElementById("user")!.textContent = config.user;
    filter.addEventListener("change", () => {
        showAlert(noticeBox, "");
        void load();
    });
    document.getElementById("reload")!.addEventListener("click", () => void load());
    window.addEventListener("hashchange", () => {
        showAlert(noticeBox, "");
        setTab();
    });
    setTab();
}

void start();
