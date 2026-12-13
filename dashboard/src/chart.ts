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

// Stacked area chart as SVG, with axes, a legend and a tooltip that follows the mouse

import {fmtCompact, fmtInt, fmtTick, fmtTime} from "./format";

export interface ChartSeries {
    label: string;
    color: string;
    values: number[]; // one per time
}

// Steps that are highlighted in the background, e.g. the emergency mode, with the nodes it applied to
export interface ChartMarks {
    label: string;
    nodes: string[][]; // one per time, empty if not marked
}

export interface ChartData {
    times: number[]; // seconds since 1970, equally spaced by step
    step: number;
    series: ChartSeries[];
    marks?: ChartMarks;
}

const SVG = "http://www.w3.org/2000/svg";
const HEIGHT = 240;
const MARGIN = {top: 10, right: 10, bottom: 24, left: 52};
const TICK_STEPS = [60, 300, 600, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800];

function svg<K extends keyof SVGElementTagNameMap>(name: K, attrs: Record<string, string | number> = {},
                                                    parent?: Element): SVGElementTagNameMap[K] {
    const e = document.createElementNS(SVG, name);
    for (const [k, v] of Object.entries(attrs)) {
        e.setAttribute(k, String(v));
    }
    parent?.appendChild(e);
    return e;
}

// 1, 2 or 5 times a power of ten, so that max is covered by about n steps
function niceStep(max: number, n: number): number {
    const raw = Math.max(max / n, 1e-9);
    const pow = Math.pow(10, Math.floor(Math.log10(raw)));
    const f = raw / pow;
    return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * pow;
}

function el(tag: string, cls?: string, text?: string): HTMLElement {
    const e = document.createElement(tag);
    if (cls) {
        e.className = cls;
    }
    if (text !== undefined) {
        e.textContent = text;
    }
    return e;
}

export function renderChart(container: HTMLElement, data: ChartData, emptyText: string): void {
    container.replaceChildren();
    container.classList.add("chart");
    const n = data.times.length;
    const totals = data.times.map((_, i) => data.series.reduce((s, ser) => s + ser.values[i], 0));
    const max = Math.max(0, ...totals);
    if (n === 0 || max === 0) {
        container.appendChild(el("p", "chart-empty", emptyText));
        return;
    }

    const width = Math.max(container.clientWidth, 320);
    const plotW = width - MARGIN.left - MARGIN.right;
    const plotH = HEIGHT - MARGIN.top - MARGIN.bottom;
    const t0 = data.times[0];
    const t1 = data.times[n - 1] + data.step;
    const x = (t: number) => MARGIN.left + (t - t0) / (t1 - t0) * plotW;
    const yStep = niceStep(max, 4);
    const yMax = Math.ceil(max / yStep) * yStep;
    const y = (v: number) => MARGIN.top + plotH - v / yMax * plotH;

    const root = svg("svg", {width, height: HEIGHT, viewBox: `0 0 ${width} ${HEIGHT}`, role: "img"});

    // Grid and y axis
    for (let v = 0; v <= yMax + yStep / 2; v += yStep) {
        svg("line", {x1: MARGIN.left, x2: width - MARGIN.right, y1: y(v), y2: y(v), class: "grid"}, root);
        const label = svg("text", {x: MARGIN.left - 6, y: y(v) + 4, "text-anchor": "end", class: "axis"}, root);
        label.textContent = fmtCompact(v);
    }

    // x axis: ticks at round local times
    const tz = -new Date().getTimezoneOffset() * 60;
    const tickStep = TICK_STEPS.find(s => (t1 - t0) / s <= 7) ?? 604800;
    for (let t = Math.ceil((t0 + tz) / tickStep) * tickStep - tz; t <= t1; t += tickStep) {
        svg("line", {x1: x(t), x2: x(t), y1: MARGIN.top + plotH, y2: MARGIN.top + plotH + 4, class: "tick"}, root);
        const label = svg("text", {x: x(t), y: HEIGHT - 6, "text-anchor": "middle", class: "axis"}, root);
        label.textContent = fmtTick(t, tickStep);
    }

    // Marked steps behind the areas
    const marks = data.marks;
    marks?.nodes.forEach((nodes, i) => {
        if (nodes.length > 0 && i < n) {
            const xa = x(data.times[i]);
            svg("rect", {x: xa, y: MARGIN.top, width: Math.max(1, x(data.times[i] + data.step) - xa), height: plotH,
                class: "mark"}, root);
        }
    });

    // Areas: each series on top of the ones before; a point covers its step
    const below = new Array<number>(n).fill(0);
    for (const ser of data.series) {
        let top = "";
        let bottom = "";
        for (let i = 0; i < n; ++i) {
            const xa = x(data.times[i]);
            const xb = x(data.times[i] + data.step);
            const yt = y(below[i] + ser.values[i]);
            const yb = y(below[i]);
            top += `${i === 0 ? "M" : "L"}${xa.toFixed(1)},${yt.toFixed(1)}L${xb.toFixed(1)},${yt.toFixed(1)}`;
            bottom = `L${xb.toFixed(1)},${yb.toFixed(1)}L${xa.toFixed(1)},${yb.toFixed(1)}` + bottom;
        }
        // As style: presentation attributes don't resolve var()
        svg("path", {d: top + bottom + "Z", class: "area"}, root).style.fill = ser.color;
        ser.values.forEach((v, i) => below[i] += v);
    }

    // Tooltip
    const cursor = svg("line", {y1: MARGIN.top, y2: MARGIN.top + plotH, class: "cursor", visibility: "hidden"}, root);
    const tip = el("div", "chart-tip");
    tip.hidden = true;
    const overlay = svg("rect", {x: MARGIN.left, y: MARGIN.top, width: plotW, height: plotH, fill: "transparent"},
        root);
    overlay.addEventListener("mousemove", ev => {
        const box = root.getBoundingClientRect();
        const px = ev.clientX - box.left;
        const i = Math.min(n - 1, Math.max(0, Math.floor((px - MARGIN.left) / plotW * n)));
        const cx = x(data.times[i] + data.step / 2);
        cursor.setAttribute("x1", String(cx));
        cursor.setAttribute("x2", String(cx));
        cursor.setAttribute("visibility", "visible");

        tip.replaceChildren(el("div", "chart-tip-time", fmtTime(data.times[i])));
        for (const ser of [...data.series].reverse()) {
            if (ser.values[i] > 0) {
                const row = el("div", "chart-tip-row");
                const sw = el("span", "swatch");
                sw.style.backgroundColor = ser.color;
                row.append(sw, el("span", "", ser.label), el("span", "value", fmtInt(ser.values[i])));
                tip.appendChild(row);
            }
        }
        const total = el("div", "chart-tip-row total");
        total.append(el("span"), el("span", "value", fmtInt(totals[i])));
        tip.appendChild(total);
        const marked = marks?.nodes[i] ?? [];
        if (marks && marked.length > 0) {
            tip.appendChild(el("div", "chart-tip-mark", `${marks.label}: ${marked.join(", ")}`));
        }
        tip.hidden = false;
        const left = cx + 12 + tip.offsetWidth > width ? cx - 12 - tip.offsetWidth : cx + 12;
        tip.style.left = `${left}px`;
        tip.style.top = `${MARGIN.top}px`;
    });
    overlay.addEventListener("mouseleave", () => {
        cursor.setAttribute("visibility", "hidden");
        tip.hidden = true;
    });

    // Legend with the totals of the range
    const legend = el("div", "chart-legend");
    for (const ser of data.series) {
        const item = el("span", "chart-legend-item");
        const sw = el("span", "swatch");
        sw.style.backgroundColor = ser.color;
        item.append(sw, el("span", "", ser.label),
            el("span", "value", fmtCompact(ser.values.reduce((a, b) => a + b, 0))));
        legend.appendChild(item);
    }
    if (marks && marks.nodes.some(m => m.length > 0)) {
        const item = el("span", "chart-legend-item");
        item.append(el("span", "swatch mark"), el("span", "", marks.label));
        legend.appendChild(item);
    }

    container.append(root, tip, legend);
}
