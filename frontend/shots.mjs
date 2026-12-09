import puppeteer from "puppeteer-core";
import { existsSync, mkdirSync } from "node:fs";

const BASE = "http://127.0.0.1:8090";
const EDGE = ["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"].find((p) => existsSync(p));
mkdirSync("shots", { recursive: true });
const login = await fetch(`${BASE}/api/auth/login`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "admin", password: "test1234" }) }).then((r) => r.json());
const b = await puppeteer.launch({ executablePath: EDGE, headless: "new", args: ["--window-size=1600,900"] });
const p = await b.newPage();
await p.setViewport({ width: 1600, height: 900 });
await p.evaluateOnNewDocument((t) => { try { sessionStorage.setItem("configshield.token", t); } catch {} }, login.token);

await p.goto(`${BASE}/`, { waitUntil: "networkidle0" });
await new Promise((r) => setTimeout(r, 1200));
await p.screenshot({ path: "shots/landing-hero.png" });
await p.evaluate(() => document.getElementById("capabilities")?.scrollIntoView());
await new Promise((r) => setTimeout(r, 1500));
await p.screenshot({ path: "shots/landing-capabilities.png" });

for (const [hash, name, extra] of [
  ["overview", "dashboard", 2500],
  ["findings", "findings", 1500],
  ["findings/11", "finding-detail", 2000],
  ["policies", "policies", 1500],
  ["drift/3", "drift", 2000],
  ["reports", "reports", 1200],
]) {
  await p.goto(`${BASE}/#/${hash}`, { waitUntil: "networkidle0" });
  await new Promise((r) => setTimeout(r, extra));
  await p.screenshot({ path: `shots/${name}.png` });
}
await b.close();
console.log("done");
