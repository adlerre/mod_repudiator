// Frame of every page. root is the relative path to the top directory of the site.
const REPO = "https://github.com/adlerre/mod_repudiator";
const SITE = "https://mod-repudiator.de";
const LICENSE = `<!--
  This program is free software; you can use it, redistribute it and / or modify it under the terms of the GNU General
  Public License (GPL) as published by the Free Software Foundation; either version 3 of the License or (at your option)
  any later version.
-->`;

// The logo of templates/src/assets, without its frame
const LOGO = `<svg class="logo" viewBox="14 18 98 92" aria-hidden="true"><path fill="currentColor" d="M16 20h36v12H16zM16 36h16v16H16zM36 36h16v16H36zM16 56h36v16H16zM16 76h16v16H16zM36 76h16v16H36zM16 96h36v12H16zM56 24h28c16 0 24 8 24 20s-8 20-24 20H56zM56 64h28l24 40H88L70 76H56z"/></svg>`;

function layout({t, page, title, description, body, imprint}) {
    const root = page === "" ? "../" : "../../";
    const home = page === "" ? "./" : "../";
    const other = `${root}${t.other.lang}/${page}`;
    return `<!DOCTYPE html>
${LICENSE}
<html lang="${t.lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<meta name="description" content="${description}">
<meta name="color-scheme" content="light dark">
<link rel="canonical" href="${SITE}/${t.lang}/${page}">
<link rel="alternate" hreflang="de" href="${SITE}/de/${page}">
<link rel="alternate" hreflang="en" href="${SITE}/en/${page}">
<link rel="alternate" hreflang="x-default" href="${SITE}/en/${page}">
<link rel="icon" href="${root}favicon.svg" type="image/svg+xml">
</head>
<body class="${page === "" ? "home" : "tool"}">
<a class="skip" href="#main">${t.skip}</a>
<header class="top">
  <a class="brand" href="${home}">${LOGO}<span>mod_repudiator</span></a>
  <nav>
    <a class="wide" href="${home}#how">${t.nav.how}</a>
    <a class="wide" href="${home}#stats">${t.nav.stats}</a>
    <a class="wide" href="${home}#tokens">${t.nav.tokens}</a>
    <a class="wide" href="${home}#install">${t.nav.install}</a>
    <a href="${page === "" ? "wizard/" : "./"}"${page === "" ? "" : " aria-current=\"page\""}>${t.nav.wizard}</a>
    <a href="${other}" lang="${t.other.lang}" hreflang="${t.other.lang}">${t.other.label}</a>
  </nav>
</header>
<main id="main">
${body}
</main>
<footer>
  <p>${t.footer.license}</p>
  <nav>
    <a href="${REPO}">GitHub</a>
    <a href="${REPO}#readme">${t.footer.docs}</a>
    <a href="${REPO}/releases">${t.footer.releases}</a>
    <a href="${REPO}/issues">${t.footer.issues}</a>
    ${imprint ? `<a href="${home}legal/">${t.footer.imprint}</a>` : ""}
  </nav>
</footer>
</body>
</html>`;
}

module.exports = {layout, LOGO, REPO, SITE};
