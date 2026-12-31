// Configuration wizard: binds the form (pages/wizard.js) to the state and shows the generated files. Nothing is sent
// anywhere; the state is kept in the session storage of the tab, for a reload and the switch of the language.

import {activeNodes, connChecks, generate, Host, isDebian, quotasPossible, splitList, statdAt, tokendAt} from "./wizard/generate";
import {defaults, newNode, State} from "./wizard/model";
import {Errors, validate} from "./wizard/validate";
import {Entry, zip} from "./wizard/zip";

interface Texts {
    version: string;
    steps: string[];
    env: { name: string; ip: string; removeNode: string };
    output: { commands: string; copy: string; copied: string; copyFailed: string };
    errors: Record<string, string>;
    resetAsk: string;
}

type Field = HTMLInputElement | HTMLSelectElement;

const STORAGE = "mod-repudiator-wizard";
const MAX_NODES = 8;
const GEO_DIR = {rpm: "/usr/share/GeoIP/", deb: "/var/lib/GeoIP/"};

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const texts = JSON.parse($("texts").textContent!) as Texts;
const form = $<HTMLFormElement>("wizard");
const fields = [...form.querySelectorAll<Field>("[data-key]")];
const stepCount = texts.steps.length;

let state = load();
let step = 0;
let hosts: Host[] = [];
let errors: Errors = {};
let hostId = "";
let fileIndex = 0;
const touched = new Set<string>(); // errors are shown once a field was left

const conditions: Record<string, () => boolean> = {
    single: () => !state.cluster,
    cluster: () => state.cluster,
    lb: () => state.lb,
    geo: () => state.geo,
    countries: () => state.geo && splitList(state.countries).length > 0,
    pow: () => state.pow,
    conn: () => connChecks(state.os),
    el8: () => !connChecks(state.os),
    emergency: () => state.pow && state.emergency,
    observeNote: () => state.observe && ((state.emergency && state.pow) || (state.maxConns > 0 && connChecks(state.os))),
    statd: () => state.statd,
    statdOwn: () => state.statd && state.statdPlace === "own",
    tokend: () => state.tokens === "tokend",
    tokendOwn: () => tokendAt(state) === "tokens",
    quotas: () => quotasPossible(state),
    noQuotas: () => state.tokens === "tokend" && !quotasPossible(state),
    "note-observe": () => state.observe,
    "note-el8": () => !connChecks(state.os),
    "note-lb": () => state.lb,
    "note-transport": () => statdAt(state) === "stats" || (state.statd && state.cluster),
    "note-tls": () => state.statd || state.tokens === "tokend",
    "note-mail": () => state.tokens === "tokend",
    "note-search": () => state.pow,
};

// --------------------------------------------------------------------------------------------------------------------
// State
// --------------------------------------------------------------------------------------------------------------------

function load(): State {
    const s = defaults();
    try {
        const saved = JSON.parse(sessionStorage.getItem(STORAGE) ?? "{}") as Partial<State>;
        return {...s, ...saved};
    } catch {
        return s;
    }
}

function save(): void {
    try {
        sessionStorage.setItem(STORAGE, JSON.stringify(state));
    } catch {
        // storage switched off: only a reload loses the input
    }
}

function set(key: string, value: string | number | boolean): void {
    const wasDebian = isDebian(state.os);
    (state as unknown as Record<string, unknown>)[key] = value;
    if (key === "os" && isDebian(state.os) !== wasDebian) {
        // geoipupdate writes to another directory; a path of the user's own stays
        const [from, to] = wasDebian ? [GEO_DIR.deb, GEO_DIR.rpm] : [GEO_DIR.rpm, GEO_DIR.deb];
        state.geoAsn = state.geoAsn.replace(from, to);
        state.geoCountry = state.geoCountry.replace(from, to);
        fill();
    }
    if (key === "statd" && !state.statd && state.tokendPlace === "statd") {
        state.tokendPlace = "own";
        fill();
    }
}

function read(f: Field): string | number | boolean {
    if (f instanceof HTMLInputElement && f.type === "checkbox") {
        return f.checked;
    }
    if (f.dataset.type === "boolean") {
        return f.value === "true";
    }
    if (f.dataset.type === "number") {
        const v = f.value.trim().replace("−", "-");
        // 4.500 and 4,500: separators between groups of three digits
        const plain = /^-?\d{1,3}([.,\s]\d{3})+$/.test(v) ? v.replace(/[.,\s]/g, "") : v;
        return /^-?\d+$/.test(plain) ? Number(plain) : NaN;
    }
    return f.value.trim();
}

function fill(): void {
    for (const f of fields) {
        const value = (state as unknown as Record<string, unknown>)[f.dataset.key!];
        if (f instanceof HTMLInputElement && f.type === "checkbox") {
            f.checked = value === true;
        } else if (f instanceof HTMLInputElement && f.type === "radio") {
            f.checked = f.value === String(value);
        } else {
            f.value = value === null || Number.isNaN(value) ? "" : String(value);
        }
    }
}

// --------------------------------------------------------------------------------------------------------------------
// Proxies
// --------------------------------------------------------------------------------------------------------------------

function renderNodes(): void {
    $("nodes").replaceChildren(...activeNodes(state).map((node, i) => {
        const row = document.createElement("div");
        row.className = "node";
        for (const key of ["name", "ip"] as const) {
            const id = `f-nodes.${i}.${key}`;
            const box = document.createElement("div");
            box.className = "field";
            const label = document.createElement("label");
            label.htmlFor = id;
            label.textContent = texts.env[key];
            const input = document.createElement("input");
            Object.assign(input, {id, type: "text", value: node[key], autocomplete: "off", spellcheck: false});
            input.setAttribute("autocapitalize", "off");
            input.setAttribute("aria-describedby", `${id}-error`);
            input.addEventListener("input", () => {
                node[key] = input.value.trim();
                update();
            });
            input.addEventListener("change", () => {
                touched.add(`nodes.${i}.${key}`);
                update();
            });
            const error = document.createElement("p");
            Object.assign(error, {id: `${id}-error`, className: "error", hidden: true});
            box.append(label, input, error);
            row.append(box);
        }
        if (state.cluster && state.nodes.length > 2) {
            const remove = document.createElement("button");
            Object.assign(remove, {type: "button", className: "plain", textContent: texts.env.removeNode});
            remove.setAttribute("aria-label", `${texts.env.removeNode}: ${node.name}`);
            remove.addEventListener("click", () => {
                state.nodes.splice(i, 1);
                renderNodes();
                update();
                $("add-node").focus();
            });
            row.append(remove);
        }
        return row;
    }));
    $<HTMLButtonElement>("add-node").disabled = state.nodes.length >= MAX_NODES;
}

function addNode(): void {
    let n = state.nodes.length + 1;
    const used = (k: "name" | "ip", v: string) => state.nodes.some(o => o[k] === v);
    while (used("name", `proxy${n}`) || used("ip", `10.0.0.${n}`)) {
        ++n;
    }
    state.nodes.push(newNode(`proxy${n}`, `10.0.0.${n}`));
    renderNodes();
    update();
    $(`f-nodes.${state.nodes.length - 1}.name`).focus();
}

// --------------------------------------------------------------------------------------------------------------------
// Output
// --------------------------------------------------------------------------------------------------------------------

function current(): { path: string; content: string } {
    const host = hosts.find(h => h.id === hostId)!;
    return host.files[fileIndex] ?? {path: "INSTALL.txt", content: host.commands};
}

function renderOutput(): void {
    if (!hosts.some(h => h.id === hostId)) {
        hostId = hosts[0].id;
    }
    const select = $<HTMLSelectElement>("host");
    select.replaceChildren(...hosts.map(h => new Option(h.label, h.id, false, h.id === hostId)));
    const host = hosts.find(h => h.id === hostId)!;
    fileIndex = Math.min(fileIndex, host.files.length);

    const names = [...host.files.map(f => f.path.split("/").pop()!), texts.output.commands];
    const bar = $("files");
    // The buttons are only replaced if they changed, so they keep the focus
    if (bar.childElementCount !== names.length || names.some((n, i) => bar.children[i].textContent !== n)) {
        bar.replaceChildren(...names.map((n, i) => {
            const b = document.createElement("button");
            b.type = "button";
            b.textContent = n;
            b.addEventListener("click", () => {
                fileIndex = i;
                renderOutput();
                $("code").scrollTop = 0;
            });
            return b;
        }));
    }
    [...bar.children].forEach((b, i) => b.setAttribute("aria-pressed", String(i === fileIndex)));

    const file = current();
    $("path").textContent = file.path;
    $("code").replaceChildren(...file.content.split(/(?<=\n)/).map(l => {
        const span = document.createElement("span");
        span.className = /^\s*#/.test(l) ? "comment" : "";
        span.textContent = l;
        return span;
    }));

    const invalid = Object.keys(errors).length > 0;
    $("invalid").hidden = !invalid;
    for (const id of ["copy", "save", "download"]) {
        $<HTMLButtonElement>(id).disabled = invalid;
    }
}

function download(name: string, parts: BlobPart[], type: string): void {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob(parts, {type}));
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
}

function archive(): void {
    const entries: Entry[] = hosts.flatMap(h => [
        ...h.files.map(f => ({name: `${h.id}${f.path}`, content: f.content, mode: f.secret ? 0o600 : 0o644})),
        {name: `${h.id}/INSTALL.txt`, content: h.commands, mode: 0o644},
    ]).map(e => ({...e, name: `mod_repudiator/${e.name}`}));
    download("mod_repudiator-config.zip", zip(entries), "application/zip");
}

// --------------------------------------------------------------------------------------------------------------------
// Form
// --------------------------------------------------------------------------------------------------------------------

function stepOf(key: string): number {
    const el = document.getElementById(`f-${key}`) ?? $("nodes");
    return Number(el.closest<HTMLElement>(".step")!.dataset.step);
}

function renderErrors(): void {
    for (const p of form.querySelectorAll<HTMLElement>(".error")) {
        const key = p.id.slice(2, -"-error".length);
        const visible = key in errors && (touched.has(key) || step === stepCount - 1);
        p.hidden = !visible;
        p.textContent = visible ? texts.errors[errors[key]] : "";
        document.getElementById(`f-${key}`)?.setAttribute("aria-invalid", String(visible));
    }
    const keys = Object.keys(errors);
    $("problems").hidden = keys.length === 0;
    $("ready").hidden = keys.length > 0;
    $("problems").querySelector("ul")!.replaceChildren(...keys.map(key => {
        const li = document.createElement("li");
        const b = document.createElement("button");
        b.type = "button";
        b.className = "link";
        const label = document.querySelector(`label[for="${CSS.escape(`f-${key}`)}"]`)?.textContent ?? "";
        b.textContent = `${texts.steps[stepOf(key)]}${label ? `, ${label}` : ""}`;
        b.addEventListener("click", () => {
            touched.add(key);
            goto(stepOf(key));
            document.getElementById(`f-${key}`)?.focus();
        });
        li.append(b, ` ${texts.errors[errors[key]]}`);
        return li;
    }));
    for (const b of form.querySelectorAll<HTMLElement>("[data-goto]")) {
        const i = Number(b.dataset.goto);
        b.classList.toggle("bad", keys.some(k => touched.has(k) && stepOf(k) === i));
    }
}

function update(): void {
    for (const el of document.querySelectorAll<HTMLElement>("[data-show]")) {
        el.hidden = !conditions[el.dataset.show!]();
    }
    errors = validate(state);
    hosts = generate(state, texts.version);
    $("hosts").replaceChildren(...hosts.map(h => {
        const li = document.createElement("li");
        const b = document.createElement("strong");
        b.textContent = h.label;
        li.append(b, ` ${h.files.map(f => f.path.split("/").pop()).join(", ")}`);
        return li;
    }));
    renderErrors();
    renderOutput();
    save();
}

function goto(i: number, focus = true): void {
    step = Math.max(0, Math.min(stepCount - 1, i));
    for (const s of form.querySelectorAll<HTMLElement>(".step")) {
        s.hidden = Number(s.dataset.step) !== step;
    }
    for (const b of form.querySelectorAll<HTMLElement>("[data-goto]")) {
        if (Number(b.dataset.goto) === step) {
            b.setAttribute("aria-current", "step");
            // Only the bar of steps scrolls, not the page
            const bar = b.closest<HTMLElement>(".steps")!;
            bar.scrollLeft = b.offsetLeft - bar.offsetLeft - 16;
        } else {
            b.removeAttribute("aria-current");
        }
    }
    $("back").hidden = step === 0;
    $("next").hidden = step === stepCount - 1;
    renderErrors();
    if (focus) {
        const heading = form.querySelector<HTMLElement>(`.step[data-step="${step}"] h2`)!;
        heading.focus({preventScroll: true});
        if (form.getBoundingClientRect().top < 0) {
            form.scrollIntoView();
        }
    }
}

for (const f of fields) {
    const key = f.dataset.key!;
    const changed = () => {
        set(key, read(f));
        if (key === "cluster") {
            renderNodes();
        }
        update();
    };
    f.addEventListener("input", changed);
    f.addEventListener("change", () => {
        touched.add(key);
        changed();
    });
}
form.addEventListener("submit", e => e.preventDefault());
form.addEventListener("click", e => {
    const target = (e.target as HTMLElement).closest<HTMLElement>("[data-goto]");
    if (target) {
        goto(Number(target.dataset.goto));
    }
});
$("back").addEventListener("click", () => goto(step - 1));
$("next").addEventListener("click", () => goto(step + 1));
$("add-node").addEventListener("click", addNode);
$("host").addEventListener("change", () => {
    hostId = $<HTMLSelectElement>("host").value;
    renderOutput();
});
$("copy").addEventListener("click", async () => {
    const b = $("copy");
    try {
        await navigator.clipboard.writeText(current().content);
        b.textContent = texts.output.copied;
    } catch {
        getSelection()?.selectAllChildren($("code"));
        b.textContent = texts.output.copyFailed;
    }
    setTimeout(() => b.textContent = texts.output.copy, 2000);
});
$("save").addEventListener("click", () => {
    const f = current();
    download(f.path.split("/").pop()!, [f.content], "text/plain");
});
$("download").addEventListener("click", archive);
$("reset").addEventListener("click", () => {
    if (confirm(texts.resetAsk)) {
        state = defaults();
        touched.clear();
        fill();
        renderNodes();
        update();
        goto(0);
    }
});

fill();
renderNodes();
update();
goto(0, false);
