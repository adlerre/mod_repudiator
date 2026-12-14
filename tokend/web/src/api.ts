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

// Client of the public part of the repudiator-tokend API. The base URL is "api/" relative to the page, or the content
// of <meta name="repudiator-api">.

const base = document.querySelector<HTMLMetaElement>("meta[name=repudiator-api]")?.content ?? "api/";

export class ApiError extends Error {
    constructor(readonly status: number, message: string) {
        super(message);
    }
}

// POSTs body as JSON; resolves with the JSON answer, rejects with an ApiError (status 0: network error)
export async function post<T>(path: string, body: unknown): Promise<T> {
    let res: Response;
    try {
        res = await fetch(base + path, {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify(body),
        });
    } catch (e) {
        throw new ApiError(0, String(e));
    }
    let data: { error?: string } = {};
    try {
        data = await res.json();
    } catch {
        // not JSON (e.g. an error page of the web server in front)
    }
    if (!res.ok) {
        throw new ApiError(res.status, data.error ?? res.statusText);
    }
    return data as T;
}
