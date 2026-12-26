// Exercise the complete message path with synthetic router and browser APIs.
import assert from "node:assert/strict";
import {createHash, webcrypto} from "node:crypto";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";

const load = name => readFileSync(new URL(name + ".js", import.meta.url), "utf8");
const id = "test-extension";
const vpn = "10.77.0.2";
const key = Buffer.alloc(32, 1).toString("base64");
const fingerprint = createHash("sha256").update(key).digest("hex");
const domain = "a".repeat(24) + ".keenetic.io";
const panel = new URL("https://panel.example.test/routers/1/?setup=wg");
const sender = {id, frameId: 0, tab: {id: 1}, url: panel.href};
const manifest = {host_permissions: ["http://192.168.1.1/*", "https://192.168.1.1/*"],
                  content_scripts: [{matches: [panel.origin + "/routers/*"]}]};
const calls = [];
let actual = key, valid = true, wrongTab = false, secondary = {};
let router, worker;
runInNewContext(load("router"), {
  chrome: {runtime: {id, onMessage: {addListener: fn => router = fn}}},
  location: new URL("http://192.168.1.1/otherConnections"), AbortSignal,
  async fetch(path, options) {
    calls.push(path);
    assert.equal(options.mode, "same-origin");
    assert.equal(options.redirect, "error");
    assert.equal(options.credentials, "same-origin");
    assert.equal(options.body, undefined);
    const data = {
      "/rci/show/interface": {Wireguard1: {address: vpn}, Wireguard2: {address: "10.2.0.2"}},
      "/rci/show/interface/Wireguard1": {address: vpn, id: "Wireguard1", wireguard: {"public-key": actual}},
      "/rci/show/acme": {acme: {"default-domain": domain, "default-domain-certificate-valid": valid,
                                "acme-account": "must-not-leak", ...secondary}}
    };
    return {ok: true, text: async () => JSON.stringify(data[path])};
  }
});
function send(handler, message, source) {
  return new Promise(resolve => {
    if (!handler(message, source, resolve)) resolve(undefined);
  });
}
runInNewContext(load("worker"), {
  URL, TextEncoder, crypto: webcrypto,
  chrome: {runtime: {id, getManifest: () => manifest, onMessage: {addListener: fn => worker = fn}},
    tabs: {
      query: async ({url}) => {
        assert.deepEqual(url, manifest.host_permissions);
        return wrongTab ? [{id: 2}, {id: 3}] : [{id: 2}];
      },
      sendMessage: async (tab, message, options) => {
        assert.equal(options.frameId, 0);
        if (tab === 3) return {key, name: "b".repeat(24) + ".keenetic.io"};
        return send(router, message, {id});
      }
    }}
});
const find = {type: "find", vpn, fingerprint};
for (const bad of [{url: "https://other.invalid/routers/1/?setup=wg"}, {frameId: 1},
                   {id: "other"}, {url: panel.origin + panel.pathname}]) {
  assert.equal(await send(worker, find, {...sender, ...bad}), undefined);
}
assert.equal(await send(router, {type: "match", vpn}, sender), undefined);
assert.equal(calls.length, 0);
assert.equal(await send(worker, {...find, vpn: "10.77.0.3"}, sender), null);
actual = Buffer.alloc(32, 2).toString("base64");
assert.equal(await send(worker, find, sender), null);
actual = key;
valid = false;
assert.equal(await send(worker, find, sender), null);
secondary = {"ndns-domain": "studio.netcraze.link", "ndns-domain-acme": true, "ndns-domain-error": false};
assert.equal(await send(worker, find, sender), "studio.netcraze.link");
secondary["ndns-domain-error"] = true;
assert.equal(await send(worker, find, sender), null);
secondary["ndns-domain-error"] = false;
secondary["ndns-domain"] = "studio.netcraze.link.invalid";
assert.equal(await send(worker, find, sender), null);
valid = true;
wrongTab = true;
assert.equal(await send(worker, find, sender), null);
wrongTab = false;
calls.length = 0;
let submissions = 0;
const form = {action: panel.origin + panel.pathname + "wg/access/", dataset: {vpn, wgPair: fingerprint},
              elements: {hostname: {}}, requestSubmit() { submissions++; }};
await runInNewContext(load("panel"), {
  URLSearchParams, location: panel, chrome: {runtime: {sendMessage: m => send(worker, m, sender)}},
  document: {querySelector: selector => selector.startsWith("form") ? form : selector.includes("status") ? {} : null}
});
assert.equal(submissions, 1);
assert.equal(form.elements.hostname.value, domain);
assert.deepEqual(calls, ["/rci/show/interface", "/rci/show/interface/Wireguard1", "/rci/show/acme"]);
console.log("Pairing passed. Restricted origins, interface, key, certificate and ambiguity checks OK.");
