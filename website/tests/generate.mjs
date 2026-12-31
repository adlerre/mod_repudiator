// Generates the configurations of several setups with the code of the wizard and checks them roughly.
//
//   node website/tests/generate.mjs [directory]
//
// With a directory, the files are written to <directory>/<setup>/<host>/..., for tests/check-config.sh, which checks
// them with the real httpd, repudiator-statd and repudiator-tokend in a container.
import assert from "node:assert/strict";
import {mkdirSync, writeFileSync} from "node:fs";
import {dirname, join} from "node:path";
import {generate} from "../src/wizard/generate.ts";
import {defaults, newNode} from "../src/wizard/model.ts";
import {isIPv6, isNet, validate} from "../src/wizard/validate.ts";

const VERSION = process.env.REPUDIATOR_VERSION ?? "1.32.1";
const rules = {
    ruleOldBrowsers: true, ruleAiCrawlers: true, ruleWordpress: true, rulePhp: true, ruleSearch: true,
    countries: "de, AT", trusted: "203.0.113.0/24 2001:db8::/32",
};
const armed = {observe: false, maxConns: 200, emergency: true};
const local = {statd: true, statdPlace: "node", tokens: "tokend", tokendPlace: "node"};
// 127.0.0.x can be bound in the container
const cluster = {cluster: true, nodes: [newNode("proxy1", "127.0.0.1"), newNode("proxy2", "127.0.0.2"), newNode("proxy3", "127.0.0.3")]};

const setups = {
    default: {},
    minimal: {geo: false, reverseProxy: false, ruleScanner: false, ruleInjection: false, errorRatio: false, earlyReject: false, slow: false, pow: false},
    armed: {...rules, ...armed},
    noPow: {...armed, pow: false},
    loadBalancer: {...armed, lb: true, lbAddrs: "10.0.0.5, 10.1.0.0/16"},
    allLocal: {...rules, ...armed, ...local, anonymize: "hmac", hourDays: 3},
    script: {...armed, tokens: "script"},
    cluster: {...rules, ...armed, ...local, ...cluster},
    clusterVerdict: {...cluster, peerMode: "verdict", statd: true, statdHost: "127.0.0.9", tokens: "tokend", tokendPlace: "statd", anonymize: "truncate"},
    clusterOwn: {...cluster, statd: true, statdHost: "127.0.0.9", tokens: "tokend", tokendHost: "127.0.0.10"},
    ipv6: {cluster: true, nodes: [newNode("proxy1", "::1"), newNode("proxy2", "2001:db8::2")], statd: true, statdHost: "::1"},
};

let count = 0;
for (const os of ["el9", "el8", "debian13", "ubuntu24.04"]) {
    for (const [name, values] of Object.entries(setups)) {
        const state = {...defaults(), os, ...values};
        assert.deepEqual(validate(state), {}, `${os}/${name}`);
        const hosts = generate(state, VERSION);
        for (const host of hosts) {
            for (const f of [...host.files, {path: "/INSTALL.txt", content: host.commands}]) {
                assert.doesNotMatch(f.content, /undefined|NaN|null|\[object/, `${os}/${name}/${host.id}${f.path}`);
                if (process.argv[2]) {
                    const file = join(process.argv[2], os, name, host.id, f.path);
                    mkdirSync(dirname(file), {recursive: true});
                    writeFileSync(file, f.content);
                }
                ++count;
            }
        }
        const confs = hosts.filter(h => h.proxy).map(h => h.files[0].content);
        assert.ok(confs.every(c => c === confs[0]), "the module configuration is the same on all nodes");
        for (const secret of [state.secretPeer, state.secretPow, state.secretToken, ...state.nodes.map(n => n.statsSecret)]) {
            assert.ok(!confs[0].includes(secret), "no secret in the module configuration");
        }
    }
}

// Validation
assert.ok(isNet("10.0.0.0/8") && isNet("::1") && isNet("2001:db8::/32") && isIPv6("fe80::1"));
assert.ok(!isNet("10.0.0.0/33") && !isNet("10.0.0") && !isNet("1::2::3") && !isNet("10.0.0.1; x") && !isNet("010.0.0.1"));
const bad = validate({
    ...defaults(), cluster: true, nodes: [newNode("a b", "10.0.0.1"), newNode("p2", "10.0.0.1")], limit: NaN,
    geoAsn: "/x\nInclude /etc/passwd", statd: true, statdHost: "x y", tokens: "tokend", publicUrl: "https://a/ b", mailFrom: "a@b",
});
assert.deepEqual(Object.keys(bad).sort(), ["geoAsn", "limit", "mailFrom", "nodes.0.name", "nodes.1.ip", "publicUrl", "statdHost"]);
console.log(`${count} files generated, all checks passed`);
