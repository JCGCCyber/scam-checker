// The website lookup, with made-up answers in place of the outside services.
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import site from "../src/index.js";

const ago = n => new Date(Date.now() - n * 864e5).toISOString();
const AGE = { "new-shop.com": 5, "old-bakery.com": 5000 };
const FORWARDS = { "bit.ly/good": "https://old-bakery.com/menu", "bit.ly/chain": "https://tinyurl.com/x", "tinyurl.com/x": "https://new-shop.com/pay", "bit.ly/loop": "https://bit.ly/loop", "bit.ly/js": "javascript:alert(1)" };
const json = (x, status = 200) => new Response(JSON.stringify(x), { status });
let asked = [], visitor = 0;

globalThis.fetch = async (url, options = {}) => {
  const u = new URL(url), name = u.searchParams.get("name");
  asked.push(JSON.stringify([u.href, options.headers]));
  if (u.host === "security.cloudflare-dns.com") {
    if (name === "down.com") return json({}, 500);
    if (name === "gone.com") return json({ Status: 3 });
    return json({ Status: 0, Answer: [{ type: 1, data: name === "malware.testcategory.com" ? "0.0.0.0" : "93.184.216.34" }] });
  }
  if (u.host === "data.iana.org") return json({ services: [[["com"], ["https://rdap.verisign.com/com/v1/"]]] });
  if (u.host === "rdap.verisign.com") {
    const n = u.pathname.split("/").pop();
    if (n === "down.com") return json({}, 500);
    return AGE[n] ? json({ events: [{ eventAction: "registration", eventDate: ago(AGE[n]) }] }) : json({}, 404);
  }
  if (FORWARDS[u.host + u.pathname]) return new Response(null, { status: 301, headers: { location: FORWARDS[u.host + u.pathname] } });
  throw new Error("asked for something it shouldn't: " + u.href);
};

const ask = async (body, { headers = {}, method = "POST", from } = {}) => {
  const h = { "content-type": "application/json", "sec-fetch-site": "same-origin", "cf-connecting-ip": from || `192.0.2.${++visitor}`, ...headers };
  for (const k in h) if (h[k] === null) delete h[k];
  const r = await site.fetch(new Request("https://site.example/api/link", { method, headers: h, body: method === "GET" ? undefined : typeof body === "string" ? body : JSON.stringify(body) }), {}, { waitUntil() {} });
  return { status: r.status, ...await r.json() };
};
const host = (h, reg = h) => ask({ host: h, reg });
beforeEach(() => { asked = []; });

test("reports age, danger list and missing sites", async () => {
  assert.equal((await host("new-shop.com")).registered, ago(5).slice(0, 10));
  assert.deepEqual((await host("malware.testcategory.com", "testcategory.com")).lists, ["cloudflare"]);
  assert.equal((await host("gone.com")).exists, false);
  assert.equal((await host("shop.us")).registered, null);
});

test("says so when nothing answers", async () => assert.equal((await host("down.com")).status, 502));

test("follows short links without opening the page behind them", async () => {
  const to = async short => (await ask({ short })).to;
  assert.equal(await to("https://bit.ly/good"), "https://old-bakery.com/menu");
  assert.equal(await to("https://bit.ly/chain"), "https://new-shop.com/pay");
  assert.equal(await to("https://bit.ly/loop"), null);
  assert.equal(await to("https://bit.ly/js"), null);
  assert.ok(!asked.some(x => x.includes("old-bakery.com") || x.includes("new-shop.com")));
});

test("won't be sent to other addresses", async () => {
  for (const short of ["https://evil.example/x", "https://bit.ly@evil.example/x", "https://bit.ly:8080/x", "ftp://bit.ly/x", "http://169.254.169.254/"]) assert.equal((await ask({ short })).status, 400, short);
  for (const h of ["localhost", "127.0.0.1", "db.internal", "a.com/x", "a.com?x=1", "a.com\n", "A.com"]) assert.equal((await host(h, "a.com")).status, 400, h);
  assert.equal((await ask({ host: "evila.com", reg: "a.com" })).status, 400);
  assert.deepEqual(asked, []);
});

test("only answers this site's own pages", async () => {
  const q = { host: "old-bakery.com", reg: "old-bakery.com" };
  assert.equal((await ask(q, { headers: { "sec-fetch-site": "cross-site" } })).status, 403);
  assert.equal((await ask(q, { headers: { "sec-fetch-site": null, origin: "https://evil.example" } })).status, 403);
  assert.equal((await ask(q, { headers: { "sec-fetch-site": null, origin: "https://site.example" } })).status, 200);
  assert.equal((await ask(q, { headers: { "content-type": "text/plain" } })).status, 415);
  assert.equal((await ask(q, { method: "GET" })).status, 405);
  assert.equal((await ask("{{")).status, 400);
  assert.equal((await ask("x".repeat(5000))).status, 413);
});

test("slows down a flood, but only for that visitor", async () => {
  const codes = [];
  for (let i = 0; i < 24; i++) codes.push((await ask({ host: "old-bakery.com", reg: "old-bakery.com" }, { from: "198.51.100.7" })).status);
  assert.equal(codes.filter(c => c === 429).length, 4);
  assert.equal((await host("old-bakery.com")).status, 200);
});

test("tells the outside services nothing about the visitor", async () => {
  await ask({ host: "new-shop.com", reg: "new-shop.com" }, { from: "198.51.100.99", headers: { "user-agent": "secret-browser" } });
  assert.ok(asked.length && !asked.some(x => x.includes("198.51.100") || x.includes("secret-browser")));
});
