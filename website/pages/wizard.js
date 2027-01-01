// Form of the configuration wizard. data-key is the field in the state (src/wizard/model.ts), data-show the name of a
// condition in src/wizard.ts that shows the element.
const {layout} = require("./layout");

module.exports = function wizard(t, {imprint}) {
    const w = t.wizard;
    const show = s => s ? ` data-show="${s}"` : "";
    const hint = (id, text) => text ? `<small id="${id}-hint">${text}</small>` : "";

    const check = (key, [label, text], cond) => `<label class="check"${show(cond)}><input type="checkbox" id="f-${key}" data-key="${key}"><span><b>${label}</b><small>${text}</small></span></label>`;
    const field = (key, label, control, text, cond) => `<div class="field"${show(cond)}><label for="f-${key}">${label}</label>${control}${hint(`f-${key}`, text)}<p class="error" id="f-${key}-error" hidden></p></div>`;
    const described = (key, text) => `aria-describedby="${text ? `f-${key}-hint ` : ""}f-${key}-error"`;
    const text = (key, label, help, cond) => field(key, label, `<input type="text" id="f-${key}" data-key="${key}" autocomplete="off" autocapitalize="off" spellcheck="false" ${described(key, help)}>`, help, cond);
    const number = (key, label, help, cond) => field(key, label, `<input type="text" inputmode="numeric" class="num" id="f-${key}" data-key="${key}" data-type="number" autocomplete="off" ${described(key, help)}>`, help, cond);
    const select = (key, label, options, help, cond) => field(key, label, `<select id="f-${key}" data-key="${key}" ${described(key, help)}>${options.map(([v, l, c]) => `<option value="${v}"${show(c)}>${l}</option>`).join("")}</select>`, help, cond);
    const cards = (key, label, options, bool) => `<fieldset class="cards"><legend>${label}</legend>${options.map(([v, [l, d]]) => `<label><input type="radio" name="${key}" data-key="${key}" value="${v}"${bool ? " data-type=\"boolean\"" : ""}><span><b>${l}</b><small>${d}</small></span></label>`).join("")}</fieldset>`;
    const group = (legend, ...items) => `<fieldset><legend>${legend}</legend>${items.join("")}</fieldset>`;
    const step = (i, title, ...items) => `<section class="step" data-step="${i}"${i ? " hidden" : ""}><h2 tabindex="-1">${title}</h2>${items.join("\n")}</section>`;

    const steps = [
        step(0, w.env.title,
            select("os", w.env.os, [["el10", "Rocky Linux 10 / RHEL 10"], ["el9", "Rocky Linux 9 / RHEL 9"], ["el8", "Rocky Linux 8 / RHEL 8"], ["debian13", "Debian 13"], ["ubuntu24.04", "Ubuntu 24.04"]]),
            cards("cluster", w.env.mode, [["false", w.env.single], ["true", w.env.cluster]], true),
            `<fieldset><legend><span data-show="single">${w.env.node}</span><span data-show="cluster">${w.env.nodes}</span></legend>
<p class="help" data-show="single">${w.env.nodeHint}</p><p class="help" data-show="cluster">${w.env.nodesHint}</p>
<div id="nodes"></div><p class="error" id="f-nodes-error" hidden></p>
<button type="button" class="plain" id="add-node" data-show="cluster">${w.env.addNode}</button></fieldset>`,
            select("peerMode", w.env.peerMode, [["counters", w.env.counters], ["verdict", w.env.verdict]], w.env.peerModeHint, "cluster"),
            number("peerPort", w.env.peerPort, "", "cluster"),
            check("reverseProxy", w.env.reverseProxy),
            check("lb", w.env.lb),
            text("lbAddrs", w.env.lbAddrs, "", "lb"),
            check("geo", w.env.geo),
            text("geoAsn", w.env.geoAsn, "", "geo"),
            text("geoCountry", w.env.geoCountry, "", "geo")),
        step(1, w.rules.title,
            check("observe", w.rules.observe),
            number("limit", w.rules.limit, w.rules.limitHint),
            text("trusted", w.rules.trusted, w.rules.trustedHint),
            group(w.rules.paths, check("ruleScanner", w.rules.ruleScanner), check("ruleInjection", w.rules.ruleInjection),
                check("ruleWordpress", w.rules.ruleWordpress), check("rulePhp", w.rules.rulePhp)),
            group(w.rules.clients, check("ruleOldBrowsers", w.rules.ruleOldBrowsers), check("ruleAiCrawlers", w.rules.ruleAiCrawlers),
                check("ruleSearch", w.rules.ruleSearch, "geo")),
            text("countries", w.rules.countries, w.rules.countriesHint, "geo"),
            number("countryValue", w.rules.countryValue, w.rules.countryValueHint, "countries")),
        step(2, w.protect.title,
            check("pow", w.protect.pow),
            number("powDifficulty", w.protect.powDifficulty, w.protect.powDifficultyHint, "pow"),
            number("powHours", w.protect.powHours, w.protect.powHoursHint, "pow"),
            check("errorRatio", w.protect.errorRatio),
            `<p class="note" data-show="el8">${w.notes.el8}</p>`,
            `<fieldset data-show="conn"><legend>${w.protect.conn}</legend>${check("earlyReject", w.protect.earlyReject)}${check("slow", w.protect.slow)}${number("maxConns", w.protect.maxConns, w.protect.maxConnsHint)}</fieldset>`,
            check("emergency", w.protect.emergency, "pow"),
            number("emergencyRate", w.protect.emergencyRate, w.protect.emergencyRateHint, "emergency"),
            `<p class="note" data-show="observeNote">${w.protect.observeNote}</p>`),
        step(3, w.stats.title,
            check("statd", w.stats.statd),
            select("statdPlace", w.stats.place, [["own", w.stats.own], ["node", w.stats.node]], "", "statd"),
            text("statdHost", w.stats.host, "", "statdOwn"),
            select("anonymize", w.stats.anonymize, [["Off", w.stats.anonOff], ["truncate", w.stats.anonTruncate], ["hmac", w.stats.anonHmac]], w.stats.anonHint, "statd"),
            number("rawDays", w.stats.rawDays, "", "statd"),
            number("hourDays", w.stats.hourDays, "", "statd")),
        step(4, w.tokens.title,
            cards("tokens", w.tokens.kind, [["none", w.tokens.none], ["script", w.tokens.script], ["tokend", w.tokens.tokend]]),
            select("tokendPlace", w.tokens.place, [["own", w.tokens.own], ["statd", w.tokens.statd, "statd"], ["node", w.tokens.node]], "", "tokend"),
            text("tokendHost", w.tokens.host, "", "tokendOwn"),
            text("publicUrl", w.tokens.publicUrl, w.tokens.publicUrlHint, "tokend"),
            text("mailFrom", w.tokens.mailFrom, "", "tokend"),
            text("adminMail", w.tokens.adminMail, "", "tokend"),
            number("tokenDays", w.tokens.tokenDays, "", "tokend"),
            check("quotas", w.tokens.quotas, "quotas"),
            `<p class="note" data-show="noQuotas">${w.tokens.quotasNote}</p>`),
        step(5, w.result.title,
            `<div id="problems" class="note bad" hidden><p>${w.result.fix}</p><ul></ul></div>`,
            `<div id="ready"><p>${w.result.text}</p>
<p><button type="button" class="button" id="download">${w.result.download}</button></p>
<h3>${w.result.hosts}</h3><ul id="hosts" class="hosts"></ul>
<h3>${w.result.next}</h3><ol>${w.result.nextSteps.map(s => `<li>${s}</li>`).join("")}</ol>
<h3>${w.result.notes}</h3><ul id="notes">${["observe", "el8", "lb", "transport", "tls", "mail", "search"].map(n => `<li data-show="note-${n}">${w.notes[n]}</li>`).join("")}</ul></div>`),
    ];

    // Texts for the script; "<" is escaped, so the JSON can't end the script element
    const texts = JSON.stringify({steps: w.steps, env: w.env, output: w.output, errors: w.errors, resetAsk: w.resetAsk}).replace(/</g, "\\u003c");

    const body = `<div class="band toolhead"><div class="inner"><h1>${w.heading}</h1><p>${w.intro}</p></div></div>
<noscript><div class="band"><p class="inner note">${w.noscript}</p></div></noscript>
<div class="band"><div class="inner wizard">
<form id="wizard" novalidate>
<nav class="steps" aria-label="${w.heading}"><ol>${w.steps.map((s, i) => `<li><button type="button" data-goto="${i}">${s}</button></li>`).join("")}</ol></nav>
${steps.join("\n")}
<div class="controls"><button type="button" class="plain" id="back">${w.back}</button><button type="button" class="button" id="next">${w.next}</button><button type="button" class="plain reset" id="reset">${w.reset}</button></div>
</form>
<section class="output" aria-labelledby="output-title">
<div class="outhead"><h2 id="output-title">${w.output.title}</h2><label for="host">${w.output.host}</label><select id="host"></select></div>
<div class="files" id="files" role="group" aria-labelledby="output-title"></div>
<p class="path"><code id="path"></code></p>
<p class="note bad" id="invalid" hidden>${w.output.invalid}</p>
<pre id="code" tabindex="0"></pre>
<div class="controls"><button type="button" class="plain" id="copy">${w.output.copy}</button><button type="button" class="plain" id="save">${w.output.save}</button></div>
</section>
</div></div>
<script type="application/json" id="texts">${texts}</script>`;
    return layout({t, page: "wizard/", title: w.title, description: w.description, body, imprint});
};
