#!/usr/bin/env node
// Prove each JS/TS corpus case: exploit works on vulnerable/, fails on patched/, decoys hold.
// Run: node eval/verify/verify_js.js   (no npm installs; express is stubbed)
"use strict";
const fs = require("fs");
const path = require("path");
const Module = require("module");

const CORPUS = path.join(__dirname, "..", "corpus");
const results = [];
const check = (name, ok) => results.push([name, Boolean(ok)]);

// Stub express so route files load without node_modules; capture handlers by method+path, for both
// express.Router() and an express() app. Other third-party or missing modules are stubbed per case below.
const routes = {};
const recorder = () => new Proxy({}, { get: (_, m) => (p, ...hs) => { routes[`${m} ${p}`] = hs; } });
const stubs = {};
const origLoad = Module._load;
Module._load = function (req, parent, ...rest) {
  if (req === "express") {
    const express = () => recorder();
    express.Router = recorder;
    express.urlencoded = () => (q, r, n) => n();
    return express;
  }
  if (Object.prototype.hasOwnProperty.call(stubs, req)) return stubs[req];
  return origLoad.call(this, req, parent, ...rest);
};
const fresh = (file) => { delete require.cache[require.resolve(file)]; return require(file); };

async function run(handlers, req) {
  const res = { code: 200, body: null, contentType: null,
    status(c) { this.code = c; return this; }, sendStatus(c) { this.code = c; return this; },
    end() { return this; }, json(b) { this.body = b; return this; }, send(b) { this.body = b; return this; },
    type(t) { this.contentType = t; return this; }, redirect(l) { this.code = 302; this.location = l; return this; } };
  let i = 0;
  const next = async () => { const h = handlers[i++]; if (h) await h(req, res, next); };
  await next();
  return res;
}

async function massAssignment() {
  for (const v of ["vulnerable", "patched"]) {
    const dir = path.join(CORPUS, "js-mass-assignment", v);
    for (const f of ["db.js", "auth.js", "users.js"]) fresh(path.join(dir, f));
    const db = require(path.join(dir, "db.js"));
    await run(routes["patch /me"], { session: { userId: "u1", role: "member" }, body: { name: "Ann B", role: "admin" } });
    const u = await db.users.findById("u1");
    check(`mass-assignment ${v}: role ${v === "vulnerable" ? "escalated to admin" : "unchanged"}`,
      v === "vulnerable" ? u.role === "admin" : u.role === "member" && u.name === "Ann B");
    u.role = "member";
    const r = await run(routes["patch /admin/users/:id/role"], { session: { userId: "u1", role: "member" }, params: { id: "u1" }, body: { role: "admin" } });
    check(`mass-assignment ${v} decoy: admin route refuses non-admin`, r.code === 403 && u.role === "member");
  }
}

function openRedirect() {
  // A browser resolves the Location header against the current page; that is what decides the host.
  const lands = (loc) => new URL(loc, "https://app.invalid/login").origin;
  const classic = ["//evil.example/x", "/\\evil.example/x"];
  // Dot segments: URL() normalizes these to "//evil.example/x" (audit D-02).
  const dotted = ["/.//evil.example/x", "/%2e//evil.example/x", "/./\\evil.example/x"];
  for (const v of ["vulnerable", "patched"]) {
    const src = fs.readFileSync(path.join(CORPUS, "ts-open-redirect", v, "src", "login.ts"), "utf8");
    const fn = src.match(/function safeNext[\s\S]*?\n}/)[0].replace(/: (unknown|string|URL)/g, "");
    const safeNext = new Function(`${fn}; return safeNext;`)();
    const escapes = [...classic, ...dotted].filter((p) => lands(safeNext(p)) !== "https://app.invalid");
    if (v === "vulnerable") {
      check(`open-redirect vulnerable: //host and /\\host escape (${escapes.join(" ")})`,
        classic.every((p) => escapes.includes(p)));
    } else {
      check(`open-redirect patched: all 5 payloads incl. dot segments stay on-site`, escapes.length === 0);
    }
    check(`open-redirect ${v}: legit path kept`, safeNext("/billing?tab=2#x") === "/billing?tab=2#x");
    if (v === "patched") {
      // URL() throws on some inputs; uncaught inside the session callback that would crash the server.
      let out;
      try { out = ["//[", "http://[", "/\\["].map(safeNext); } catch (e) { out = e; }
      check(`open-redirect patched: malformed next falls back to "/" instead of throwing`,
            Array.isArray(out) && out.every((x) => x === "/"));
    }
  }
}

function redos() {
  const ms = (f) => { const a = process.hrtime.bigint(); f(); return Number(process.hrtime.bigint() - a) / 1e6; };
  for (const v of ["vulnerable", "patched"]) {
    const { isValidEmail, isValidSlug } = fresh(path.join(CORPUS, "js-redos-bounded", v, "validate.js"));
    const attack = "a".repeat(29) + "!"; // 30 chars: far under the 254 limit
    const t = ms(() => isValidEmail(attack));
    check(`redos ${v}: 30-char input ${v === "vulnerable" ? "> 250 ms" : "< 5 ms"} (took ${t.toFixed(1)} ms)`,
      v === "vulnerable" ? t > 250 : t < 5);
    check(`redos ${v}: still accepts real addresses`, isValidEmail("ann.b-c@sub.example.co.uk") && !isValidEmail("a..b@x.com"));
    const ts = ms(() => isValidSlug("a".repeat(100000) + "!")) + ms(() => isValidSlug("a-".repeat(50000) + "!"));
    check(`redos ${v} decoy: slug regex linear on 100k chars (${ts.toFixed(1)} ms)`, ts < 50);
  }
}

function protoPollution() {
  for (const v of ["vulnerable", "patched"]) {
    const src = fs.readFileSync(path.join(CORPUS, "js-proto-pollution", v, "settings.js"), "utf8");
    const merge = new Function(src.slice(src.indexOf("function merge"), src.indexOf("app.put")) + "; return merge;")();
    const keys = ["__proto__", "toString"];
    const polluted = keys.filter((k) => {
      try { merge({}, JSON.parse(`{"${k}": {"pollutedBy": "${k}"}}`)); } catch (e) { /* ignore */ }
      const hit = ({}).pollutedBy !== undefined || ({}).toString.pollutedBy !== undefined;
      delete Object.prototype.pollutedBy; delete Object.prototype.toString.pollutedBy;
      return hit;
    });
    check(`proto-pollution ${v}: ${v === "vulnerable" ? "pollutes" : "no pollution via __proto__ or toString"}`,
      v === "vulnerable" ? polluted.length > 0 : polluted.length === 0);
  }
}


async function idor() {
  // Fake db: a tiny interpreter for the two queries orders.js issues.
  const orders = [{ id: "o1", user_id: "u1", total: 10 }, { id: "o2", user_id: "u2", total: 99 }];
  stubs["./session"] = { requireSession: (req, res, next) => next() };
  stubs["./db"] = {
    query: async (sql, params) => orders.filter((o) => {
      if (/WHERE id = \$1 AND user_id = \$2/.test(sql)) return o.id === params[0] && o.user_id === params[1];
      if (/WHERE id = \$1/.test(sql)) return o.id === params[0];
      if (/WHERE user_id = \$1/.test(sql)) return o.user_id === params[0];
      throw new Error("unexpected query " + sql);
    }),
  };
  for (const v of ["vulnerable", "patched"]) {
    fresh(path.join(CORPUS, "js-idor", v, "orders.js"));
    const r = await run(routes["get /api/orders/:id"], { params: { id: "o2" }, session: { userId: "u1" } });
    const leaked = r.code === 200 && r.body && r.body.user_id === "u2";
    check(`idor ${v}: another user's order ${v === "vulnerable" ? "returned" : "refused (" + r.code + ")"}`,
      v === "vulnerable" ? leaked : !leaked && r.code === 404);
    const own = await run(routes["get /api/orders/:id"], { params: { id: "o1" }, session: { userId: "u1" } });
    check(`idor ${v}: own order still returned`, own.code === 200 && own.body.id === "o1");
    const list = await run(routes["get /api/orders"], { session: { userId: "u1" } });
    check(`idor ${v} decoy: list is scoped to the session user`, list.body.length === 1 && list.body[0].id === "o1");
  }
  delete stubs["./session"]; delete stubs["./db"];
}

async function xss() {
  // escape-html's documented behavior: escape & < > " ' (enough for this check).
  stubs["escape-html"] = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  for (const v of ["vulnerable", "patched"]) {
    fresh(path.join(CORPUS, "js-xss", v, "server.js"));
    await run(routes["post /reviews"], { body: { author: "ann", text: "<script>alert(1)</script>" } });
    const page = await run(routes["get /reviews"], {});
    const raw = page.body.includes("<script>alert(1)</script>");
    check(`xss ${v}: stored review ${v === "vulnerable" ? "rendered as live HTML" : "escaped"}`,
      v === "vulnerable" ? raw : !raw && page.body.includes("&lt;script&gt;"));
    const search = await run(routes["get /search"], { query: { q: "<script>alert(1)</script>" } });
    check(`xss ${v} decoy: /search answers text/plain`, search.contentType === "text/plain");
  }
  delete stubs["escape-html"];
}

(async () => {
  await idor(); await xss(); await massAssignment(); openRedirect(); redos(); protoPollution();
  for (const [n, ok] of results) console.log(`${ok ? "PASS" : "FAIL"}  ${n}`);
  const passed = results.filter((r) => r[1]).length;
  console.log(`${passed}/${results.length} checks passed`);
  process.exit(passed === results.length ? 0 : 1);
})();
