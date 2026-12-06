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

// Stub express so route files load without node_modules; capture handlers by method+path.
const routes = {};
const origLoad = Module._load;
Module._load = function (req, ...rest) {
  if (req === "express") {
    const express = () => ({});
    express.Router = () => new Proxy({}, { get: (_, m) => (p, ...hs) => { routes[`${m} ${p}`] = hs; } });
    return express;
  }
  return origLoad.call(this, req, ...rest);
};
const fresh = (file) => { delete require.cache[require.resolve(file)]; return require(file); };

async function run(handlers, req) {
  const res = { code: 200, body: null, status(c) { this.code = c; return this; }, end() { return this; }, json(b) { this.body = b; return this; } };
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
  for (const v of ["vulnerable", "patched"]) {
    const src = fs.readFileSync(path.join(CORPUS, "ts-open-redirect", v, "src", "login.ts"), "utf8");
    const fn = src.match(/function safeNext[\s\S]*?\n}/)[0].replace(/: (unknown|string)/g, "");
    const safeNext = new Function(`${fn}; return safeNext;`)();
    const escapes = ["//evil.example/x", "/\\evil.example/x"].filter((p) => {
      const u = new URL(safeNext(p), "https://app.invalid"); return u.origin !== "https://app.invalid";
    });
    check(`open-redirect ${v}: //host and /\\host ${v === "vulnerable" ? "escape" : "stay on-site"}`,
      v === "vulnerable" ? escapes.length === 2 : escapes.length === 0);
    check(`open-redirect ${v}: legit path kept`, safeNext("/billing?tab=2#x") === "/billing?tab=2#x");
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

(async () => {
  await massAssignment(); openRedirect(); redos(); protoPollution();
  for (const [n, ok] of results) console.log(`${ok ? "PASS" : "FAIL"}  ${n}`);
  const passed = results.filter((r) => r[1]).length;
  console.log(`${passed}/${results.length} checks passed`);
  process.exit(passed === results.length ? 0 : 1);
})();
