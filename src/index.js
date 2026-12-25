/* JCGCCyber link lookup.

   One small job: POST /api/link with a website's name, and get back how long it has been registered,
   whether it still exists, and whether it is on a list of dangerous sites. Everything else on the
   site is plain files that Cloudflare serves without running this.

   Privacy: it receives a website's name (or a short link, if that's what is being checked), never the
   message. It writes no logs. Answers about a website may be kept for a few hours to save time, with
   nothing about who asked.

   Optional: a secret named WEBRISK_KEY adds Google's Web Risk list. Without it, that step is skipped. */

const DNS = "https://security.cloudflare-dns.com/dns-query";              // answers 0.0.0.0 for known dangerous sites
const RDAP_LIST = "https://data.iana.org/rdap/dns.json";                  // which registry holds which ending
const WEBRISK = "https://webrisk.googleapis.com/v1/uris:search";

// Used if the list above can't be reached.
const RDAP_BACKUP = {
  com: "https://rdap.verisign.com/com/v1/", net: "https://rdap.verisign.com/net/v1/", org: "https://rdap.publicinterestregistry.org/rdap/",
  top: "https://rdap.zdnsgtld.com/top/", xyz: "https://rdap.centralnic.com/xyz/", shop: "https://rdap.gmoregistry.net/rdap/",
  info: "https://rdap.identitydigital.services/rdap/", live: "https://rdap.identitydigital.services/rdap/", pro: "https://rdap.identitydigital.services/rdap/",
  click: "https://rdap.registry.click/rdap/", vip: "https://rdap.nic.vip/", icu: "https://rdap.centralnic.com/icu/", help: "https://rdap.centralnic.com/help/",
  online: "https://rdap.radix.host/rdap/", site: "https://rdap.radix.host/rdap/", store: "https://rdap.radix.host/rdap/",
  app: "https://pubapi.registry.google/rdap/", dev: "https://pubapi.registry.google/rdap/", cc: "https://tld-rdap.verisign.com/cc/v1/", club: "https://rdap.nic.club/",
};

// The only addresses this will open, and only to read where they forward. Never the page behind them.
const SHORT = new Set(("bit.ly bitly.com tinyurl.com t.co goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly rb.gy shorturl.at t.ly tiny.cc tiny.one s.id qrco.de " +
  "bl.ink soo.gd v.gd shorter.me urlz.fr surl.li snip.ly short.io kutt.it n9.cl u.to clck.ru dlvr.it trib.al adf.ly").split(" "));

const WAIT = 4500;
const HOST = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
const PRIVATE = /(?:^|\.)(?:localhost|local|internal|intranet|lan|home|corp|test|invalid|example|onion|arpa)$/;

const reply = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: {
  "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer", "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
} });
const goodHost = h => typeof h === "string" && HOST.test(h) && !PRIVATE.test(h);
const get = (url, headers = {}, extra = {}) => fetch(url, { headers, signal: AbortSignal.timeout(WAIT), ...extra });

/* A gentle speed limit. Each Cloudflare location counts on its own, so this slows abuse down rather than
   ruling it out. The addresses live only in memory for a minute and are never written anywhere. */
const seen = new Map();
let swept = 0;
function tooMany(who, now = Date.now()) {
  if (now - swept > 60000 || seen.size > 5000) { for (const [k, v] of seen) if (now - v.start > 60000 || seen.size > 5000) seen.delete(k); swept = now; }
  const x = seen.get(who);
  if (!x || now - x.start > 60000) { seen.set(who, { start: now, n: 1 }); return false; }
  return ++x.n > 20;
}

// Is it blocked by Cloudflare's security filter, and does it exist at all?
async function askDNS(host) {
  const r = await get(`${DNS}?name=${encodeURIComponent(host)}&type=A`, { accept: "application/dns-json" });
  if (!r.ok) throw new Error("dns");
  const d = await r.json(), answers = Array.isArray(d.Answer) ? d.Answer : [];
  if (answers.some(a => a.type === 1 && a.data === "0.0.0.0")) return { listed: true, exists: true };
  return { listed: false, exists: d.Status === 3 ? false : d.Status === 0 ? true : null };
}

async function registry(ending) {
  try {
    const r = await get(RDAP_LIST, { accept: "application/json" }, { cf: { cacheTtl: 86400, cacheEverything: true } });
    if (r.ok) {
      const list = await r.json(), row = (list.services || []).find(s => s[0]?.includes(ending));
      const base = row?.[1]?.find(u => u.startsWith("https://"));
      if (base) return base.endsWith("/") ? base : base + "/";
      if (list.services?.length) return null;                             // some endings, like .us and .io, publish nothing
    }
  } catch { /* use the backup */ }
  return RDAP_BACKUP[ending] || null;
}

// When was the name first registered?
async function askAge(reg) {
  const base = await registry(reg.split(".").pop());
  if (!base) return { registered: null };
  const r = await get(base + "domain/" + encodeURIComponent(reg), { accept: "application/rdap+json" });
  if (r.status === 404) return { registered: null };
  if (!r.ok) throw new Error("rdap");
  const d = await r.json(), e = (d.events || []).find(x => x.eventAction === "registration"), t = Date.parse(e?.eventDate);
  return { registered: Number.isFinite(t) && t < Date.now() + 86400000 ? new Date(t).toISOString().slice(0, 10) : null };
}

// Google's list, only when a key has been added. It gets the website's name, not the full address.
async function askGoogle(host, key) {
  const q = new URLSearchParams({ uri: `http://${host}/`, key });
  for (const t of ["SOCIAL_ENGINEERING", "MALWARE", "UNWANTED_SOFTWARE"]) q.append("threatTypes", t);
  const r = await get(`${WEBRISK}?${q}`);
  if (!r.ok) throw new Error("webrisk");
  return { listed: ((await r.json()).threat?.threatTypes || []).length > 0 };
}

// Reads where a short link forwards, without opening the final page.
async function unshorten(link) {
  let u = new URL(link), hops = 0;
  while (SHORT.has(u.hostname.replace(/^www\./, "")) && hops++ < 4) {
    const r = await get(u.href, { "user-agent": "Mozilla/5.0 (compatible; JCGCCyber link check)" }, { redirect: "manual" });
    const to = r.headers.get("location");
    await r.body?.cancel();
    if (!to || r.status < 300 || r.status > 399) return null;
    u = new URL(to, u);
    if (!/^https?:$/.test(u.protocol)) return null;
  }
  return SHORT.has(u.hostname.replace(/^www\./, "")) || u.href.length > 2000 ? null : u.href;
}

async function lookUp(host, reg, env, ctx) {
  const cache = globalThis.caches?.default, slot = new Request(`https://link-lookup.jcgccyber.com/${host}/${reg}`);
  const ok = p => p.then(v => v, () => null);
  // Google's answer is always asked for fresh and never kept.
  const google = env.WEBRISK_KEY ? ok(askGoogle(host, env.WEBRISK_KEY)) : null;
  const kept = await cache?.match(slot).then(r => r?.json()).catch(() => null);
  const [dns, age] = kept ? [kept.dns, kept.age] : await Promise.all([ok(askDNS(host)), ok(askAge(reg))]);
  if (!kept && dns && age && cache) ctx.waitUntil(cache.put(slot, new Response(JSON.stringify({ dns, age }), { headers: { "cache-control": "max-age=10800", "content-type": "application/json" } })).catch(() => {}));
  const g = await google;
  if (!dns && !age && !g) return null;
  return {
    host, reg,
    lists: [dns?.listed && "cloudflare", g?.listed && "google"].filter(Boolean),
    checked: [dns && "cloudflare", g && "google"].filter(Boolean),
    exists: dns ? dns.exists : null,
    registered: age?.registered || null,
  };
}

async function handle(request, env, ctx) {
  if (request.method !== "POST") return reply({ error: "method" }, 405);
  // Only this website's own pages may ask.
  const site = request.headers.get("sec-fetch-site"), origin = request.headers.get("origin");
  if (site ? site !== "same-origin" : origin !== new URL(request.url).origin) return reply({ error: "origin" }, 403);
  if (!/^application\/json\b/i.test(request.headers.get("content-type") || "")) return reply({ error: "type" }, 415);
  if (tooMany(request.headers.get("cf-connecting-ip") || "unknown")) return reply({ error: "slow" }, 429);
  const raw = await request.text();
  if (raw.length > 3000) return reply({ error: "size" }, 413);
  let q; try { q = JSON.parse(raw); } catch { return reply({ error: "json" }, 400); }

  if (typeof q?.short === "string") {
    let u; try { u = new URL(q.short); } catch { return reply({ error: "link" }, 400); }
    if (!/^https?:$/.test(u.protocol) || u.username || u.port || !SHORT.has(u.hostname.replace(/^www\./, ""))) return reply({ error: "link" }, 400);
    return reply({ short: q.short, to: await unshorten(u.href).catch(() => null) });
  }
  const host = q?.host, reg = q?.reg;
  if (!goodHost(host) || !goodHost(reg) || !(host === reg || host.endsWith("." + reg))) return reply({ error: "host" }, 400);
  const found = await lookUp(host, reg, env, ctx);
  return found ? reply(found) : reply({ error: "down" }, 502);
}

export default {
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url);
    if (pathname === "/api/link") return handle(request, env, ctx).catch(() => reply({ error: "failed" }, 502));
    if (pathname.startsWith("/api/")) return reply({ error: "not found" }, 404);
    return env.ASSETS.fetch(request);
  },
};
