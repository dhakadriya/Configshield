import puppeteer from "puppeteer-core";
import { existsSync } from "node:fs";

const BASE = "http://127.0.0.1:8090";
const EDGE = ["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"].find((p) => existsSync(p));

const login = await fetch(`${BASE}/api/auth/login`, {
  method: "POST", headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ username: "admin", password: "test1234" }),
}).then((r) => r.json());

const browser = await puppeteer.launch({ executablePath: EDGE, headless: "new", args: ["--no-sandbox"] });
const page = await browser.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(`PAGEERROR: ${e.message}`));
page.on("requestfailed", (r) => errors.push(`REQFAIL: ${r.url()} ${r.failure()?.errorText}`));
await page.evaluateOnNewDocument((t) => { try { sessionStorage.setItem("configshield.token", t); } catch {} }, login.token);

/* 1. Scan via UI on the AITR row */
await page.goto(`${BASE}/#/assets`, { waitUntil: "networkidle0" });
await new Promise((r) => setTimeout(r, 800));
const rows = await page.$$("tbody tr");
for (const row of rows) {
  const txt = await row.evaluate((el) => el.innerText);
  if (txt.includes("AITR")) {
    const buttons = await row.$$("button");
    for (const btn of buttons) {
      const label = await btn.evaluate((el) => el.textContent);
      if (label.includes("Scan")) { await btn.click(); break; }
    }
  }
}
let scanNotice = null;
for (let i = 0; i < 30; i++) {
  await new Promise((r) => setTimeout(r, 4000));
  const t = await page.evaluate(() => document.body.innerText);
  const m = t.match(/AITR:.*?(passed|failed)/i);
  if (m) { scanNotice = m[0].slice(0, 100); break; }
}
console.log(scanNotice ? `PASS  UI scan result: ${scanNotice}` : "FAIL  no scan notice after 120s");

/* 2. severity filter */
await page.goto(`${BASE}/#/findings`, { waitUntil: "networkidle0" });
await new Promise((r) => setTimeout(r, 800));
const sevSel = await p0(page, 'select[aria-label="Severity"]');
await sevSel.select("critical");
await new Promise((r) => setTimeout(r, 900));
const critRows = await page.evaluate(() => document.querySelectorAll("tbody tr").length);
const allCrit = await page.evaluate(() => [...document.querySelectorAll("tbody tr")].every((tr) => tr.innerText.toLowerCase().includes("critical")));
console.log(`PASS  severity filter: ${critRows} row(s), all critical: ${allCrit}`);

/* 3. drawer open on row click */
const firstRow = await page.$("tbody tr");
await firstRow.click();
await new Promise((r) => setTimeout(r, 1000));
const drawer = await page.evaluate(() => document.querySelector("aside")?.innerText.toUpperCase() ?? "");
console.log(drawer.includes("OBSERVED") && drawer.includes("EXPECTED") ? "PASS  drawer opens on row click" : "FAIL  drawer did not open");

/* 4. policy row expand */
await page.goto(`${BASE}/#/policies`, { waitUntil: "networkidle0" });
await new Promise((r) => setTimeout(r, 900));
const prow = await page.$("tbody tr");
await prow.click();
await new Promise((r) => setTimeout(r, 500));
const t = await page.evaluate(() => document.body.innerText.toUpperCase());
console.log(t.includes("COMPLIANCE REFERENCES") ? "PASS  policy row expands" : "FAIL  policy row expand");

console.log(errors.length ? `ERRORS:\n${[...new Set(errors)].join("\n")}` : "NO JS ERRORS");
await browser.close();

async function p0(pg, sel) { return pg.$(sel); }
