// Dashboard of repudiator-statd: static files in dist/dashboard, served by the web server in front of statd
const path = require("node:path");
const HtmlWebpackPlugin = require("html-webpack-plugin");
const MiniCssExtractPlugin = require("mini-css-extract-plugin");
const TerserPlugin = require("terser-webpack-plugin");
const CssMinimizerPlugin = require("css-minimizer-webpack-plugin");

module.exports = {
    context: path.resolve(__dirname),
    entry: {
        dashboard: "./src/dashboard.ts",
    },
    output: {
        path: path.resolve(__dirname, "../dist/dashboard"),
        publicPath: "",
        // The content hash in the names makes a browser load new files after an update (index.html is never cached,
        // see conf/repudiator-statd-httpd.conf)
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
                // flag-icons: one file per flag, loaded by the browser only for the countries shown
                test: /\.svg$/i,
                include: /node_modules[\\/]flag-icons/,
                type: "asset/resource",
                generator: {filename: "flags/[name].[contenthash:8][ext]"},
            },
            {
                test: /\.svg$/i,
                exclude: /node_modules[\\/]flag-icons/,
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
        new HtmlWebpackPlugin({
            title: "mod_repudiator statistics",
            filename: "index.html",
            template: "./src/index.html",
        }),
        new MiniCssExtractPlugin({filename: "[name].[contenthash:8].css"}),
    ],
};
