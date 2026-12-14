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

// Request form: posts the fields to api/request and shows the result

import "./tokend.scss";
import {ApiError, post} from "./api";
import {errorText, showAlert} from "./common";
import {lang, t, translateDom} from "./i18n";

translateDom();

const form = document.getElementById("request-form") as HTMLFormElement;
const alert = document.getElementById("error")!;
const done = document.getElementById("done")!;
const submit = form.querySelector<HTMLButtonElement>("button[type=submit]")!;

function field(name: string): HTMLInputElement | HTMLTextAreaElement {
    return form.elements.namedItem(name) as HTMLInputElement | HTMLTextAreaElement;
}

function value(name: string): string {
    return field(name).value.trim();
}

// Renewal: the link of the reminder mail opens the form with #renew=<code>; the form is filled in with the values of
// the token, the e-mail address can't be changed, and the request needs no confirmation
interface Renewal {
    tokenId: string;
    exp: number;
    name: string;
    email: string;
    organization: string;
    purpose: string;
    nets: string[];
    rate: number | null;
}

const renewMatch = /^#renew=([A-Za-z0-9_-]{43})$/.exec(location.hash);
const renew = renewMatch?.[1] ?? "";

async function startRenewal(): Promise<void> {
    try {
        const r = await post<Renewal>("renewal", {code: renew});
        field("name").value = r.name;
        field("email").value = r.email;
        field("email").readOnly = true;
        field("organization").value = r.organization;
        field("purpose").value = r.purpose;
        field("nets").value = r.nets.join(", ");
        field("rate").value = r.rate === null ? "" : String(r.rate);
        const box = document.getElementById("renewal")!;
        box.textContent = t("request.renewal", {
            id: r.tokenId,
            date: new Date(r.exp * 1000).toLocaleDateString(lang, {year: "numeric", month: "long", day: "numeric"}),
        });
        box.hidden = false;
        document.getElementById("intro")!.hidden = true; // speaks of the confirmation, which a renewal doesn't need
        document.querySelector("h2")!.textContent = t("request.renewalHeading");
    } catch (e) {
        form.hidden = true;
        showAlert(alert, e instanceof ApiError && e.status === 404 ? t("request.renewalInvalid") : errorText(e));
    }
}

if (renew !== "") {
    void startRenewal();
}

form.addEventListener("submit", async ev => {
    ev.preventDefault();
    showAlert(alert, "");
    const rate = value("rate");
    const body = {
        name: value("name"),
        email: value("email"),
        organization: value("organization"),
        purpose: value("purpose"),
        nets: value("nets"),
        rate: rate === "" ? null : Number(rate.replace(",", ".")),
        lang,
        website: value("website"),
        ...(renew !== "" ? {renew} : {}),
    };
    submit.disabled = true;
    submit.textContent = t("request.sending");
    try {
        const r = await post<{ status: string }>("request", body);
        form.hidden = true;
        document.getElementById("renewal")!.hidden = true;
        if (r.status === "pending") {
            done.textContent = t("request.renewalSent");
            history.replaceState(null, "", location.pathname + location.search);
        }
        done.hidden = false;
    } catch (e) {
        showAlert(alert, errorText(e));
    } finally {
        submit.disabled = false;
        submit.textContent = t("request.submit");
    }
});
