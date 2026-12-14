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

import messages from "./messages.json";

type Messages = { [key: string]: string | Messages };

const all = messages as unknown as Record<string, Messages>;

// The language of the page: ?lang=de|en (links in the mails, language switch), else the browser's
function detect(): string {
    const param = new URLSearchParams(location.search).get("lang");
    if (param !== null && param in all) {
        return param;
    }
    for (const l of navigator.languages ?? [navigator.language]) {
        const short = l.split("-")[0];
        if (short in all) {
            return short;
        }
    }
    return "en";
}

export const lang = detect();

function find(l: string, key: string): string | null {
    let cur: string | Messages | undefined = all[l];
    for (const part of key.split(".")) {
        if (cur === undefined || typeof cur === "string") {
            return null;
        }
        cur = cur[part];
    }
    return typeof cur === "string" ? cur : null;
}

// The message for key, {name} replaced by params
export function t(key: string, params: Record<string, string | number> = {}): string {
    let msg = find(lang, key) ?? find("en", key) ?? key;
    for (const [k, v] of Object.entries(params)) {
        msg = msg.split(`{${k}}`).join(String(v));
    }
    return msg;
}

export function has(key: string): boolean {
    return find(lang, key) !== null || find("en", key) !== null;
}

// Fills the elements with data-i18n (text) and data-i18n-placeholder (attribute); marks the active language link
export function translateDom(root: ParentNode = document): void {
    document.documentElement.lang = lang;
    document.title = t(document.body.dataset.title ?? "pageTitle");
    root.querySelectorAll<HTMLElement>("[data-i18n]").forEach(e => e.textContent = t(e.dataset.i18n!));
    root.querySelectorAll<HTMLInputElement>("[data-i18n-placeholder]")
        .forEach(e => e.placeholder = t(e.dataset.i18nPlaceholder!));
    root.querySelectorAll<HTMLAnchorElement>("a[data-lang]").forEach(a => {
        const url = new URL(location.href);
        url.searchParams.set("lang", a.dataset.lang!);
        a.href = url.pathname + url.search + url.hash;
        a.classList.toggle("active", a.dataset.lang === lang);
    });
}
