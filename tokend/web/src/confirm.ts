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

// Confirmation page: the link of the mail carries the code in the fragment (#code), so it reaches neither the server
// logs nor a Referer. The code is only posted when the user clicks, so a link scanner that opens the page confirms
// nothing.

import "./tokend.scss";
import {post} from "./api";
import {errorText, showAlert} from "./common";
import {t, translateDom} from "./i18n";

translateDom();

const code = location.hash.slice(1);
const alert = document.getElementById("error")!;
const done = document.getElementById("done")!;
const section = document.getElementById("confirm")!;
const button = document.getElementById("confirm-button") as HTMLButtonElement;

if (!/^[A-Za-z0-9_-]{43}$/.test(code)) {
    section.hidden = true;
    showAlert(alert, t("confirm.noCode"));
}

button.addEventListener("click", async () => {
    showAlert(alert, "");
    button.disabled = true;
    button.textContent = t("confirm.sending");
    try {
        await post("confirm", {code});
        section.hidden = true;
        done.hidden = false;
        history.replaceState(null, "", location.pathname + location.search);
    } catch (e) {
        showAlert(alert, errorText(e));
        button.disabled = false;
        button.textContent = t("confirm.submit");
    }
});
