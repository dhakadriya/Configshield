import puppeteer from "puppeteer-core";
import { existsSync } from "node:fs";

const BASE = "http://127.0.0.1:8090";
const EDGE = ["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"].find((p) => existsSync(p));

// login
const login = await fetch(`${BASE}/api/auth/login`, {
  method: "POST", headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ username: "admin", password: "test1234" }),
}).then((r) => r.json());

const browser = await puppeteer.launch({ executablePath: EDGE, headless: "new", args: ["--no-sandbox"] });
const page = await browser.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(`PAGEERROR: ${e.message}`));
page.on("console", (m) => { if (m.type() === "error") errors.push(`CONSOLE: ${m.text()}`); });
page.on("requestfailed", (r) => errors.push(`REQFAIL: ${r.url()} ${r.failure()?.errorText}`));

// seed token before the app boots
await page.evaluateOnNewDocument((t) => { try { sessionStorage.setItem("configshield.token", t); } catch {} }, login.token);

const results = [];
async function visit(hash, probe) {
  await page.goto(`${BASE}/#${hash}`, { waitUntil: "networkidle0" });
  await new Promise((r) => setTimeout(r, 700));
  const body = await page.evaluate(() => document.body.innerText);
  const ok = probe.every((s) => body.toLowerCase().includes(s.toLowerCase()));
  results.push(`${ok ? "PASS" : "FAIL"}  #/${hash}  (${probe.join(", ")})`);
}

await visit("overview", ["Dashboard", "Open findings", "Assets"]);
await visit("assets", ["Scan Infrastructure", "shop-web", "Scan"]);
await visit("findings", ["Findings", "WEB-"]);
await visit("policies", ["Security Policies", "LNX-SSH-001", "APPLIES TO"]);
await visit("compliance", ["Compliance", "NIST"]);
await visit("drift", ["Drift"]);
await visit("reports", ["Audit Reports", "PDF"]);
await visit("activity", ["Audit"]);

// findings detail drawer via route param
await page.goto(`${BASE}/#/findings/11`, { waitUntil: "networkidle0" });
await new Promise((r) => setTimeout(r, 900));
const drawerText = await page.evaluate(() => document.body.innerText);
results.push(`${drawerText.toUpperCase().includes("OBSERVED") && drawerText.toUpperCase().includes("EXPECTED") ? "PASS" : "FAIL"}  #/findings/11 detail drawer`);

// sidebar collapse
await page.goto(`${BASE}/#/overview`, { waitUntil: "networkidle0" });
const collapsedWidth = await page.evaluate(() => document.querySelector('nav[aria-label="Main"]')?.offsetWidth);
await page.click('button[title], .border-t button').catch(() => {});
await new Promise((r) => setTimeout(r, 500));
const collapsedWidth2 = await page.evaluate(() => document.querySelector('nav[aria-label="Main"]')?.offsetWidth);
results.push(`INFO  sidebar widths: ${collapsedWidth} -> ${collapsedWidth2}`);

console.log(results.join("\n"));
console.log(errors.length ? `ERRORS (${errors.length}):\n` + [...new Set(errors)].slice(0, 12).join("\n") : "NO JS ERRORS");
await browser.close();
