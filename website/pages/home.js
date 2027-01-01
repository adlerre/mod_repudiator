const {layout, REPO, SITE} = require("./layout");

const LIMIT = 1150; // points shown on the scale of the demo

function demo(t) {
    const d = t.demo;
    const number = (v, digits = 0) => v.toLocaleString(t.lang, {maximumFractionDigits: digits}).replace("-", "−");
    const pos = v => (Math.min(-v, LIMIT) / LIMIT * 100).toFixed(1);
    const start = 1; // the crawler: the most interesting case first
    return `<section class="demo" aria-labelledby="demo-title">
<h2 id="demo-title">${d.title}</h2>
<div class="tabs">
${d.clients.map((c, i) => `<input type="radio" name="client" id="client-${i}"${i === start ? " checked" : ""}><label for="client-${i}">${c.name}</label>`).join("\n")}
${d.clients.map(c => {
        const sum = c.parts.reduce((a, p) => a + p[1], 0);
        const zone = sum < -1000 ? 2 : sum < -150 ? 1 : 0;
        return `<div class="panel zone-${zone}">
<p class="who">${c.name}, ${c.detail}</p>
<table>${c.parts.map(p => `<tr><td>${p[0]}</td><td>${number(p[1], 1)}</td></tr>`).join("")}<tr class="sum"><td>${d.total}</td><td>${number(sum)}</td></tr></table>
<div class="scale"><i style="left:${pos(sum)}%"></i><span style="width:${pos(-150)}%"></span><span style="width:${pos(-1000) - pos(-150)}%"></span><span></span></div>
<div class="marks" aria-hidden="true"><b>0</b><b style="left:${pos(-150)}%">−150</b><b style="left:${pos(-1000)}%">${number(-1000)}</b></div>
<p class="verdict"><strong>${d.zones[zone]}</strong> ${c.result}</p>
</div>`;
    }).join("\n")}
</div>
<p class="fine">${d.note}</p>
</section>`;
}

function diagram(d) {
    const node = (y, n) => `<rect x="250" y="${y}" width="150" height="58" class="proxy"/><text x="325" y="${y + 35}" class="mid inv">${d.proxy} ${n}</text>`;
    return `<div class="diagram"><svg viewBox="0 0 860 330" role="img" aria-label="${d.label}">
<defs><marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M0 0l8 4-8 4z"/></marker></defs>
<g class="bricks">${[0, 1, 2, 3, 4, 5].map(i => `<rect x="${i % 2 ? 48 : 12}" y="${70 + i * 32}" width="62" height="24"/>`).join("")}</g>
<text x="12" y="50">${d.clients}</text>
<path class="flow" d="M122 122L242 72"/><path class="flow" d="M122 165H242"/><path class="flow" d="M122 208L242 258"/>
${node(42, 1)}${node(136, 2)}${node(230, 3)}
<path class="peer" d="M325 103V133M325 197V227M403 60C450 90 450 240 403 270"/>
<text x="250" y="24">${d.peers}</text>
<path class="flow" d="M446 100H602"/><text x="524" y="88" class="mid">${d.events}</text>
<path class="flow" d="M602 232H446"/><text x="524" y="220" class="mid">${d.revoked}</text>
<rect x="610" y="66" width="236" height="68" class="box"/><text x="728" y="96" class="mid">${d.stats}</text><text x="728" y="118" class="mid mono">repudiator-statd</text>
<rect x="610" y="198" width="236" height="68" class="box"/><text x="728" y="228" class="mid">${d.tokens}</text><text x="728" y="250" class="mid mono">repudiator-tokend</text>
</svg></div>`;
}

module.exports = function home(t, {version, img, imprint}) {
    const shot = ([name, caption], cls = "") => {
        const light = img(`${name}.${t.lang}.light.webp`);
        const dark = img(`${name}.${t.lang}.dark.webp`);
        return `<figure class="shot ${cls}"><a href="../${light.src}"><picture><source media="(prefers-color-scheme: dark)" srcset="../${dark.src}" width="${dark.width}" height="${dark.height}"><img src="../${light.src}" width="${light.width}" height="${light.height}" alt="${caption}" loading="lazy"></picture></a><figcaption>${caption}</figcaption></figure>`;
    };
    const repository = `${SITE}/repo`;
    const rocky = `dnf -y install epel-release
curl -fsSL -o /etc/yum.repos.d/mod_repudiator.repo \\
  ${repository}/mod_repudiator.repo
dnf -y install mod_repudiator
vi /etc/httpd/conf.d/mod_repudiator.conf
apachectl configtest && systemctl restart httpd`;
    const deb = dist => `curl -fsSL -o /etc/apt/keyrings/mod-repudiator.asc \\
  ${repository}/mod-repudiator.asc
curl -fsSL -o /etc/apt/sources.list.d/mod-repudiator.sources \\
  ${repository}/${dist}.sources
apt update && apt install libapache2-mod-repudiator
vi /etc/apache2/mods-available/repudiator.conf
apache2ctl configtest && systemctl restart apache2`;
    const systems = [["el10", rocky], ["el9", rocky], ["el8", rocky], ["debian13", deb("debian13")], ["ubuntu", deb("ubuntu24.04")]];

    const body = `<div class="band hero"><div class="inner">
<div class="claim">
<h1>${t.hero.title}</h1>
<p>${t.hero.text}</p>
<p class="actions"><a class="button" href="wizard/">${t.hero.wizard}</a> <a href="${REPO}">${t.hero.github}</a></p>
</div>
${demo(t)}
</div></div>

<section class="band" id="how"><div class="inner">
<h2>${t.how.title}</h2>
<p class="lead">${t.how.lead}</p>
<dl class="grid four">${t.how.sources.map(s => `<div><dt>${s[0]}</dt><dd>${s[1]}</dd></div>`).join("")}</dl>
<h3>${t.how.reactionsTitle}</h3>
<div class="reactions">${t.how.reactions.map(r => `<div class="${r[0]}"><h4>${r[1]}</h4><p>${r[2]}</p></div>`).join("")}</div>
<p>${t.how.more}</p>
</div></section>

<section class="band dark" id="cluster"><div class="inner">
<h2>${t.cluster.title}</h2>
<p class="lead">${t.cluster.text}</p>
${diagram(t.cluster.diagram)}
<h3>${t.protect.title}</h3>
<dl class="grid four">${t.protect.items.map(s => `<div><dt>${s[0]}</dt><dd>${s[1]}</dd></div>`).join("")}</dl>
</div></section>

<section class="band" id="stats"><div class="inner">
<div class="split"><div><h2>${t.stats.title}</h2><p class="lead">${t.stats.text}</p></div>
<dl>${t.stats.points.map(s => `<div><dt>${s[0]}</dt><dd>${s[1]}</dd></div>`).join("")}</dl></div>
<div class="shots">${shot(t.stats.shots[0])}${shot(t.stats.shots[1])}</div>
<p class="fine">${t.shotNote}</p>
</div></section>

<section class="band tint" id="tokens"><div class="inner">
<h2>${t.tokens.title}</h2>
<p class="lead">${t.tokens.text}</p>
<ol class="flowsteps">${t.tokens.steps.map(s => `<li><strong>${s[0]}</strong> ${s[1]}</li>`).join("")}</ol>
<div class="shots">${shot(t.tokens.shots[0])}${shot(t.tokens.shots[1])}</div>
</div></section>

<section class="band" id="install"><div class="inner split">
<div>
<h2>${t.install.title}</h2>
<p>${t.install.text.replace("{version}", version)}</p>
<div class="tabs">
${systems.map(([id], i) => `<input type="radio" name="system" id="system-${id}"${i === 0 ? " checked" : ""}><label for="system-${id}">${t.install.tabs[id]}</label>`).join("\n")}
${systems.map(([, cmd]) => `<div class="panel code"><button type="button" class="copy" data-copied="${t.install.copied}">${t.install.copy}</button><pre tabindex="0">${cmd}</pre></div>`).join("\n")}
</div>
<p>${t.install.after}</p>
</div>
<div>
<h3>${t.install.limitsTitle}</h3>
<ul>${t.install.limits.map(l => `<li>${l}</li>`).join("")}</ul>
</div>
</div></section>

<section class="band cta"><div class="inner"><div><h2>${t.cta.title}</h2><p>${t.cta.text}</p></div><a class="button" href="wizard/">${t.cta.button}</a></div></section>`;
    return layout({t, page: "", title: t.title, description: t.description, body, imprint});
};
