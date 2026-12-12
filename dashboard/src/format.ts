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

import {lang} from "./i18n";

const integer = new Intl.NumberFormat(lang, {maximumFractionDigits: 0});
const compact = new Intl.NumberFormat(lang, {notation: "compact", maximumFractionDigits: 1});
const decimal = new Intl.NumberFormat(lang, {maximumFractionDigits: 2});
const percent = new Intl.NumberFormat(lang, {style: "percent", maximumFractionDigits: 1});
const relative = new Intl.RelativeTimeFormat(lang, {numeric: "auto"});

export function fmtInt(n: number): string {
    return integer.format(Math.round(n));
}

export function fmtCompact(n: number): string {
    return Math.abs(n) < 10000 ? integer.format(Math.round(n)) : compact.format(n);
}

export function fmtDecimal(n: number | null): string {
    return n === null ? "–" : decimal.format(n);
}

export function fmtPercent(n: number): string {
    return percent.format(n);
}

export function fmtBytes(n: number): string {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) {
        n /= 1024;
        ++i;
    }
    return `${decimal.format(n)} ${units[i]}`;
}

// Seconds since 1970 as local date and time; the date only if it isn't today
export function fmtTime(sec: number, withSeconds = false): string {
    const d = new Date(sec * 1000);
    const today = new Date().toDateString() === d.toDateString();
    return d.toLocaleString(lang, {
        ...(today ? {} : {day: "2-digit", month: "2-digit"}),
        hour: "2-digit",
        minute: "2-digit",
        ...(withSeconds ? {second: "2-digit"} : {}),
    });
}

// Axis label for a tick: the time, at midnight the date
export function fmtTick(sec: number, step: number): string {
    const d = new Date(sec * 1000);
    if (step >= 86400 || (d.getHours() === 0 && d.getMinutes() === 0)) {
        return d.toLocaleDateString(lang, {day: "2-digit", month: "2-digit"});
    }
    return d.toLocaleTimeString(lang, {hour: "2-digit", minute: "2-digit"});
}

export function fmtAgo(sec: number, now: number): string {
    const diff = Math.round(sec - now);
    const abs = Math.abs(diff);
    if (abs < 60) {
        return relative.format(diff, "second");
    }
    if (abs < 3600) {
        return relative.format(Math.round(diff / 60), "minute");
    }
    if (abs < 86400) {
        return relative.format(Math.round(diff / 3600), "hour");
    }
    return relative.format(Math.round(diff / 86400), "day");
}
