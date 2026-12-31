// Website https://mod-repudiator.de: static files in dist/website, German in de/, English in en/
const fs = require("node:fs");
const path = require("node:path");
const HtmlWebpackPlugin = require("html-webpack-plugin");
const MiniCssExtractPlugin = require("mini-css-extract-plugin");
const TerserPlugin = require("terser-webpack-plugin");
const CssMinimizerPlugin = require("css-minimizer-webpack-plugin");
const {sources, Compilation} = require("webpack");
const home = require("./pages/home");
const wizard = require("./pages/wizard");
const root = require("./pages/root");
const legal = require("./pages/legal");

const languages = [require("./content/de"), require("./content/en")];

// The latest release: the first version in the changelog
const version = /^#+ \[?(\d+\.\d+\.\d+)/m.exec(fs.readFileSync(path.join(__dirname, "../CHANGELOG.md"), "utf8"))[1];

// Size of a lossy or lossless WebP file, so the page reserves the space of an image before it is loaded
function img(name) {
    const b = fs.readFileSync(path.join(__dirname, "img", name));
    const kind = b.toString("latin1", 12, 16);
    const size = kind === "VP8 " ? [b.readUInt16LE(26) & 0x3fff, b.readUInt16LE(28) & 0x3fff]
        : kind === "VP8L" ? [(b.readUInt32LE(21) & 0x3fff) + 1, (b.readUInt32LE(21) >> 14 & 0x3fff) + 1]
            : [b.readUIntLE(24, 3) + 1, b.readUIntLE(27, 3) + 1];
    return {src: `img/${name}`, width: size[0], height: size[1]};
}

const legalText = Object.fromEntries(languages.map(t => [t.lang, path.join(__dirname, `legal.${t.lang}.html`)])
    .filter(([, file]) => fs.existsSync(file)).map(([lang, file]) => [lang, fs.readFileSync(file, "utf8")]));
if (Object.values(legalText).some(html => html.includes("{{"))) {
    throw new Error("website/legal.<lang>.html still holds a {{placeholder}}");
}
const options = {version, img, imprint: languages.every(t => legalText[t.lang])};

const page = (filename, chunk, content, publicPath) => new HtmlWebpackPlugin({
    filename, chunks: ["site", ...(chunk ? [chunk] : [])], templateContent: content, publicPath, minify: false,
});

// Images and the icon keep their names
class StaticFiles {
    apply(compiler) {
        compiler.hooks.thisCompilation.tap("StaticFiles", c => c.hooks.processAssets.tap(
            {name: "StaticFiles", stage: Compilation.PROCESS_ASSETS_STAGE_ADDITIONAL}, () => {
                const dir = path.join(__dirname, "img");
                for (const f of fs.readdirSync(dir).filter(n => n.endsWith(".webp"))) {
                    c.emitAsset(`img/${f}`, new sources.RawSource(fs.readFileSync(path.join(dir, f))));
                }
                c.emitAsset("favicon.svg", new sources.RawSource(fs.readFileSync(path.join(dir, "favicon.svg"))));
            }));
    }
}

module.exports = {
    context: __dirname,
    entry: {site: "./src/site.ts", wizard: "./src/wizard.ts", root: "./src/root.ts"},
    output: {
        path: path.resolve(__dirname, "../dist/website"),
        filename: "[name].[contenthash:8].js",
        clean: true,
    },
    module: {
        rules: [
            {
                test: /\.ts$/,
                use: {loader: "ts-loader", options: {configFile: path.resolve(__dirname, "tsconfig.json")}},
                exclude: /node_modules/,
            },
            {test: /\.woff2$/, type: "asset/resource", generator: {filename: "fonts/[name].[contenthash:8][ext]"}},
            {test: /\.s[ac]ss$/i, use: [{loader: MiniCssExtractPlugin.loader, options: {publicPath: ""}}, "css-loader", "sass-loader"]},
        ],
    },
    resolve: {extensions: [".ts", ".js"]},
    optimization: {minimizer: [new CssMinimizerPlugin(), new TerserPlugin()]},
    plugins: [
        page("index.html", "root", () => root(...languages), ""),
        ...languages.flatMap(t => [
            page(`${t.lang}/index.html`, null, () => home(t, options), "../"),
            page(`${t.lang}/wizard/index.html`, "wizard", () => wizard(t, options), "../../"),
            ...(options.imprint ? [page(`${t.lang}/legal/index.html`, null, () => legal(t, legalText[t.lang]), "../../")] : []),
        ]),
        new MiniCssExtractPlugin({filename: "[name].[contenthash:8].css"}),
        new StaticFiles(),
    ],
};
