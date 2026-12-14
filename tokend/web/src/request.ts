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
import {post} from "./api";
import {errorText, showAlert} from "./common";
import {lang, t, translateDom} from "./i18n";

translateDom();

const form = document.getElementById("request-form") as HTMLFormElement;
const alert = document.getElementById("error")!;
const done = document.getElementById("done")!;
const submit = form.querySelector<HTMLButtonElement>("button[type=submit]")!;

function value(name: string): string {
    return (form.elements.namedItem(name) as HTMLInputElement | HTMLTextAreaElement).value.trim();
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
    };
    submit.disabled = true;
    submit.textContent = t("request.sending");
    try {
        await post("request", body);
        form.hidden = true;
        done.hidden = false;
    } catch (e) {
        showAlert(alert, errorText(e));
    } finally {
        submit.disabled = false;
        submit.textContent = t("request.submit");
    }
});
