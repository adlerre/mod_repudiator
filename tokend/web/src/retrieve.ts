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

// Retrieval page: shows an approved token once. As on the confirmation page, the code is in the fragment of the link
// and only posted on a click.

import "./tokend.scss";
import {post} from "./api";
import {errorText, showAlert} from "./common";
import {lang, t, translateDom} from "./i18n";

interface Retrieved {
    token: string;
    id: string;
    exp: number;
    header: string;
    payload: { nets?: string[] };
}

translateDom();

const code = location.hash.slice(1);
const alert = document.getElementById("error")!;
const section = document.getElementById("retrieve")!;
const result = document.getElementById("result")!;
const button = document.getElementById("retrieve-button") as HTMLButtonElement;
const tokenField = document.getElementById("token") as HTMLTextAreaElement;
const copy = document.getElementById("copy-button") as HTMLButtonElement;

if (!/^[A-Za-z0-9_-]{43}$/.test(code)) {
    section.hidden = true;
    showAlert(alert, t("confirm.noCode"));
}

button.addEventListener("click", async () => {
    showAlert(alert, "");
    button.disabled = true;
    button.textContent = t("retrieve.sending");
    try {
        const r = await post<Retrieved>("retrieve", {code});
        history.replaceState(null, "", location.pathname + location.search);
        section.hidden = true;
        result.hidden = false;
        document.getElementById("token-id")!.textContent = r.id;
        document.getElementById("token-exp")!.textContent =
            new Date(r.exp * 1000).toLocaleDateString(lang, {year: "numeric", month: "long", day: "numeric"});
        document.getElementById("token-nets")!.textContent =
            r.payload.nets?.length ? r.payload.nets.join(", ") : t("retrieve.anyNet");
        tokenField.value = r.token;
        document.getElementById("example")!.textContent = `curl -H "${r.header}: ${r.token}" https://…`;
        tokenField.select();
    } catch (e) {
        showAlert(alert, errorText(e));
        button.disabled = false;
        button.textContent = t("retrieve.submit");
    }
});

copy.addEventListener("click", async () => {
    try {
        await navigator.clipboard.writeText(tokenField.value);
    } catch {
        tokenField.select();
        document.execCommand("copy");
    }
    copy.textContent = t("retrieve.copied");
    setTimeout(() => copy.textContent = t("retrieve.copy"), 2000);
});
