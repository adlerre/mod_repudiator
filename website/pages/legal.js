// Legal notice and privacy policy. The text holds personal data and is not in the repository: website/legal.<lang>.html
// (HTML fragment, ignored by git). Without the files, the page and its link are left out.
const {layout} = require("./layout");

module.exports = (t, html) => layout({
    t, page: "legal/", title: `${t.footer.imprint} – mod_repudiator`, description: t.footer.imprint, imprint: true,
    body: `<div class="band"><div class="inner prose">${html}</div></div>`,
});
