import { Download, FileText, Mail } from "lucide-react";
import { useEffect, useState } from "react";
import { api, download, type Asset } from "../api";
import { PageHeader } from "../App";
import { Button, Card, Empty, ErrorBox, fmtDate, selectCls, Spinner } from "../components/ui";

export default function ReportsPage() {
  const [assets, setAssets] = useState<Asset[] | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [to, setTo] = useState<Record<number, string>>({});
  async function mail(a: Asset) {
    const addr = to[a.id] ?? a.notify_email ?? "";
    setBusy(`${a.id}-mail`); setError(null); setNotice(null);
    try { const r = await api.emailReport(a.id, addr); setNotice(`Sent "${r.subject}" to ${r.to}`); }
    catch (e) { setError((e as Error).message); } finally { setBusy(null); }
  }
  useEffect(() => { api.assets().then(setAssets).catch((e) => setError(e.message)); }, []);

  async function get(key: string, url: string, name: string) {
    setBusy(key); setError(null);
    try { await download(url, name); } catch (e) { setError((e as Error).message); } finally { setBusy(null); }
  }
  const fmts = ["pdf", "html", "json"] as const;

  return (
    <>
      <PageHeader title="Reports" subtitle="Evidence-backed assessment reports with remediation, drift and compliance mapping"
        actions={assets && assets.length > 0 && fmts.map((f) => (
          <Button key={f} variant={f === "pdf" ? "primary" : "secondary"} busy={busy === `all-${f}`}
            onClick={() => get(`all-${f}`, `/api/report?format=${f}`, `configshield-all.${f}`)}><Download className="h-4 w-4" />All assets · {f.toUpperCase()}</Button>))} />
      <ErrorBox error={error} />
      {notice && <div role="status" className="mb-4 rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">{notice}</div>}
      <Card>
        {!assets ? <Spinner /> : assets.length === 0 ? <Empty icon={<FileText className="h-7 w-7" />} title="No assets yet" /> : (
          <ul className="divide-y divide-slate-100">
            {assets.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center justify-between gap-3 py-4">
                <div><div className="font-semibold">{a.name}</div>
                  <div className="text-xs text-slate-500">{a.target} · last scan {a.last_scan ? fmtDate(a.last_scan.started_at) : "never"} · {a.open_findings} open finding(s)</div></div>
                <div className="flex flex-wrap items-center gap-2">{fmts.map((f) => (
                  <Button key={f} variant="secondary" disabled={!a.last_scan} busy={busy === `${a.id}-${f}`}
                    onClick={() => get(`${a.id}-${f}`, `/api/assets/${a.id}/report?format=${f}`, `configshield-${a.name}.${f}`)}>{f.toUpperCase()}</Button>))}
                  <input aria-label={`E-mail ${a.name} report to`} type="email" className={`${selectCls} w-56`} placeholder="client@company.com"
                    value={to[a.id] ?? a.notify_email ?? ""} onChange={(e) => setTo((p) => ({ ...p, [a.id]: e.target.value }))} />
                  <Button disabled={!a.last_scan || !(to[a.id] ?? a.notify_email)} busy={busy === `${a.id}-mail`} onClick={() => mail(a)}><Mail className="h-4 w-4" />E-mail PDF</Button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
  );
}
