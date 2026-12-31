// Start page: sends the visitor to the language of the browser (src/root.ts); without JavaScript, two links
const {LOGO, SITE} = require("./layout");

module.exports = (de, en) => `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mod_repudiator</title>
<meta name="description" content="${en.description}">
<meta name="color-scheme" content="light dark">
<link rel="canonical" href="${SITE}/en/">
<link rel="alternate" hreflang="de" href="${SITE}/de/">
<link rel="alternate" hreflang="en" href="${SITE}/en/">
<link rel="icon" href="favicon.svg" type="image/svg+xml">
</head>
<body class="root">
<main>${LOGO}<h1>mod_repudiator</h1>
<p><a class="button" href="de/" lang="de" hreflang="de">${de.root.text}</a> <a class="button" href="en/" hreflang="en">${en.root.text}</a></p></main>
</body>
</html>`;
