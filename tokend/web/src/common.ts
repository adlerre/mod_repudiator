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

// Shared by the pages of repudiator-tokend: the text of an API error

import {ApiError} from "./api";
import {has, t} from "./i18n";

export function errorText(e: unknown): string {
    if (e instanceof ApiError) {
        if (e.status === 0) {
            return t("errors.network");
        }
        const key = `errors.${e.message}`;
        return has(key) ? t(key) : t("errors.other", {msg: `${e.status} ${e.message}`});
    }
    return t("errors.other", {msg: String(e)});
}

// Shows msg in the alert element el (empty msg: hides it)
export function showAlert(el: HTMLElement, msg: string): void {
    el.textContent = msg;
    el.hidden = msg === "";
}
