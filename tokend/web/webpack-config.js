// Pages of repudiator-tokend: static files in dist/tokend, served by the web server in front of tokend
const path = require("node:path");
const HtmlWebpackPlugin = require("html-webpack-plugin");
const MiniCssExtractPlugin = require("mini-css-extract-plugin");
const TerserPlugin = require("terser-webpack-plugin");
const CssMinimizerPlugin = require("css-minimizer-webpack-plugin");

// One entry and one HTML file per page
const pages = [
    {name: "request", file: "index.html"},
    {name: "confirm", file: "confirm.html"},
    {name: "retrieve", file: "retrieve.html"},
    // Protected by the login of the web server in front, as api/admin/; its scripts are one level up
    {name: "admin", file: "admin/index.html", publicPath: "../"},
];

module.exports = {
    context: path.resolve(__dirname),
    entry: Object.fromEntries(pages.map(p => [p.name, `./src/${p.name}.ts`])),
    output: {
        path: path.resolve(__dirname, "../../dist/tokend"),
        publicPath: "",
        // The content hash in the names makes a browser load new files after an update (the pages are never cached,
        // see conf/repudiator-tokend-httpd.conf)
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
            {
                test: /\.svg$/i,
                type: "asset/inline",
            },
            {
                test: /\.s[ac]ss$/i,
                use: [MiniCssExtractPlugin.loader, "css-loader", "sass-loader"],
            },
        ],
    },
    resolve: {
        extensions: [".ts", ".js"],
    },
    optimization: {
        minimizer: [new CssMinimizerPlugin(), new TerserPlugin()],
    },
    plugins: [
        ...pages.map(p => new HtmlWebpackPlugin({
            title: "mod_repudiator",
            filename: p.file,
            template: `./src/${p.name}.html`,
            chunks: [p.name],
            ...(p.publicPath ? {publicPath: p.publicPath} : {}),
        })),
        new MiniCssExtractPlugin({filename: "[name].[contenthash:8].css"}),
    ],
};
