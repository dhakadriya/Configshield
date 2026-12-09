export type Severity = "critical" | "high" | "medium" | "low";
export type FindingStatus = "open" | "acknowledged" | "accepted_risk" | "false_positive" | "verified";
export interface AddressCheck { ok: boolean; target: string; checks: { name: string; ok: boolean; detail: string }[];
  known: { name: string; archived: boolean; scans: number; findings: number; last_scan: string | null } | null }

export interface Scan {
  id: number; asset_id: number; started_at: string; finished_at: string; status: string; kind: string;
  error: string | null; passed: number; failed: number; unable: number; risk_score: number; risk_level: Severity;
  posture: number;
}
export interface Asset {
  id: number; name: string; type: "web" | "linux"; target: string; importance: string; exposure: string;
  local: boolean; use_sudo: boolean; ssh_user: string | null; ssh_port: number; tags: string; created_at: string;
  open_findings: number; last_scan: Scan | null; notify_email: string | null; address_key: string; archived: boolean;
}
export interface Finding {
  id: number; asset_id: number; asset: string; rule_id: string; title: string; severity: Severity;
  status: FindingStatus; risk_score: number; risk_level: Severity; observed: string; expected: string;
  first_seen_at: string; last_seen_at: string; verified_at: string | null; reopened_count: number; status_note: string | null;
}
export interface FindingDetail extends Finding {
  risk_breakdown: { score: number; level: string; factors: Record<string, number>; weights: Record<string, number> };
  evidence_source: string; evidence_excerpt: string; explanation: string | null; explanation_source: string | null;
  asset_target: string;
  events: { at: string; event: string; detail: string; actor: string }[];
  rule: { category: string; impact: string; attack: string; remediation: string; fix_commands: string[];
          references: Record<string, string>; fact: string; operator: string; scope: string; confidence: number } | null;
}
export interface Summary {
  assets: number; open_findings: number; verified_findings: number; posture: number;
  checks: { passed: number; failed: number; unable: number };
  by_severity: Record<Severity, number>; by_category: { category: string; count: number }[];
  highest_risk: number;
  trend: { scan_id: number; asset: string; at: string; failed: number; passed: number; risk: number; posture: number }[];
  top_findings: Finding[]; activity: Activity[];
}
export interface Activity { at: string; actor: string; action: string; detail: string }
export interface DriftReport {
  asset_id: number; from_scan: number; to_scan: number; from_time: string; to_time: string;
  worsened: number; improved: number;
  fact_changes: { fact: string; change: string; before: string; after: string; rules: string[]; effect: string }[];
  rule_changes: { rule_id: string; title: string; severity: Severity; before: string; after: string; effect: string }[];
}
export interface ScanDetail extends Scan {
  asset: string;
  results: { rule_id: string; title: string; severity: Severity; category: string; status: string; observed: string;
             expected: string; message: string }[];
  evidence: { source: string; ok: boolean; content: string }[];
}
export interface Control { control: string; pass: number; fail: number; unable: number; rules: string[]; state: string }

const TOKEN_KEY = "configshield.token";
let token: string | null = null;
try { token = sessionStorage.getItem(TOKEN_KEY); } catch { /* storage unavailable */ }

export const auth = {
  get token() { return token; },
  set(t: string | null) {
    token = t;
    try { t ? sessionStorage.setItem(TOKEN_KEY, t) : sessionStorage.removeItem(TOKEN_KEY); } catch { /* ignore */ }
  },
};

export class ApiError extends Error { constructor(public status: number, msg: string) { super(msg); } }
let onUnauthorized: () => void = () => {};
export const setUnauthorizedHandler = (fn: () => void) => { onUnauthorized = fn; };

// In development (npm run dev) this is "" — Vite's proxy handles /api → backend.
// In a cloud deployment where the frontend is hosted separately, set
// VITE_API_BASE_URL=https://api.your-host.com in the build environment.
// When served by `configshield dashboard` (same origin), leave it blank.
const API_BASE: string = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "";

async function request<T>(method: string, url: string, body?: unknown): Promise<T> {
  const res = await fetch(API_BASE + url, {
    method,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401 && url !== "/api/auth/login") { auth.set(null); onUnauthorized(); }
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const j = await res.json();
      msg = typeof j.detail === "string" ? j.detail : Array.isArray(j.detail) ? j.detail.map((d: { msg: string }) => d.msg).join(", ") : msg;
    } catch { /* not json */ }
    throw new ApiError(res.status, msg);
  }
  return res.status === 204 ? (undefined as T) : res.json();
}

export const api = {
  login: (username: string, password: string) =>
    request<{ token: string; username: string }>("POST", "/api/auth/login", { username, password }),
  me: () => request<{ username: string; version: string }>("GET", "/api/me"),
  summary: () => request<Summary>("GET", "/api/summary"),
  assets: () => request<Asset[]>("GET", "/api/assets"),
  addAsset: (a: Record<string, unknown>) => request<Asset & { relinked: boolean }>("POST", "/api/assets", a),
  checkAddress: (b: { type: string; target: string; ssh_port: number; local: boolean }) => request<AddressCheck>("POST", "/api/assets/check", b),
  setNotify: (id: number, email: string | null) => request<Asset>("PATCH", `/api/assets/${id}`, { notify_email: email }),
  emailReport: (id: number, to: string) => request<{ sent: boolean; to: string; subject: string }>("POST", `/api/assets/${id}/email`, { to }),
  setStatus: (id: number, status: string, note: string) => request<FindingDetail>("PATCH", `/api/findings/${id}/status`, { status, note }),
  deleteAsset: (id: number) => request<void>("DELETE", `/api/assets/${id}`),
  scanAsset: (id: number) =>
    request<{ scan: Scan; new_findings: string[]; verified: string[]; reopened: string[]; still_open: string[];
      first_scan_of_address: boolean; email: string | null }>("POST", `/api/assets/${id}/scan`),
  assetScans: (id: number) => request<Scan[]>("GET", `/api/assets/${id}/scans`),
  scan: (id: number) => request<ScanDetail>("GET", `/api/scans/${id}`),
  drift: (id: number, from?: number, to?: number) =>
    request<{ report: DriftReport | null; scans: Scan[] }>("GET",
      `/api/assets/${id}/drift?${from ? `from_scan=${from}&` : ""}${to ? `to_scan=${to}` : ""}`),
  findings: (q: { status?: string; severity?: string; asset_id?: number }) => {
    const p = new URLSearchParams();
    Object.entries(q).forEach(([k, v]) => v !== undefined && v !== "" && p.set(k, String(v)));
    return request<Finding[]>("GET", `/api/findings?${p}`);
  },
  finding: (id: number) => request<FindingDetail>("GET", `/api/findings/${id}`),
  explain: (id: number, refresh = false) =>
    request<{ explanation: string; source: string }>("POST", `/api/findings/${id}/explain?refresh=${refresh}`),
  verify: (id: number) =>
    request<{ result: string; message: string; finding: FindingDetail }>("POST", `/api/findings/${id}/verify`),
  policies: () => request<Policy[]>("GET", "/api/policies"),
  compliance: (framework: string) => request<Control[]>("GET", `/api/compliance?framework=${framework}`),
  activity: () => request<Activity[]>("GET", "/api/activity?limit=200"),
};

export async function download(url: string, filename: string) {
  const res = await fetch(API_BASE + url, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (!res.ok) throw new ApiError(res.status, `Download failed (${res.status})`);
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

export interface Policy {
  id: string; title: string; asset_type: string; category: string; severity: Severity;
  fact: string; operator: string; expected: string; references: Record<string, string>; remediation: string;
}
