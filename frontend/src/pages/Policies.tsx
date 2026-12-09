import { ListChecks } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api, type Policy } from "../api";
import { Card, Empty, ErrorBox, SeverityBadge, Spinner } from "../components/ui";

export default function PoliciesPage() {
  const [rows, setRows] = useState<Policy[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [severity, setSeverity] = useState("");

  useEffect(() => { api.policies().then(setRows).catch((e) => setError(e.message)); }, []);

  const types = useMemo(() => [...new Set((rows ?? []).map((r) => r.asset_type))], [rows]);
  const categories = useMemo(() => [...new Set((rows ?? []).map((r) => r.category))].sort(), [rows]);
  const [cat, setCat] = useState("");

  const filtered = (rows ?? []).filter((r) => {
    const t = q.trim().toLowerCase();
    return (!t || r.title.toLowerCase().includes(t) || r.id.toLowerCase().includes(t) || r.fact.toLowerCase().includes(t))
      && (!type || r.asset_type === type)
      && (!severity || r.severity === severity)
      && (!cat || r.category === cat);
  });

  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    (rows ?? []).forEach((r) => { c[r.category] = (c[r.category] ?? 0) + 1; });
    return Object.entries(c).sort((a, b) => b[1] - a[1]);
  }, [rows]);

  return (
    <>
      <div className="mb-4 flex flex-wrap gap-3">
        <input aria-label="Search policies" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search rule ID, title or fact…"
          className="w-full max-w-xs rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-500 shadow-sm focus:border-brand-400 focus:outline-none focus:ring-2 focus:ring-brand-200/40" />
        <select aria-label="Asset type" className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 shadow-sm" value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">All asset types</option>{types.map((t) => <option key={t} value={t}>{t === "web" ? "Websites" : "Linux servers"}</option>)}
        </select>
        <select aria-label="Severity" className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 shadow-sm" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">All severities</option>{["critical", "high", "medium", "low"].map((s) => <option key={s}>{s}</option>)}
        </select>
        <select aria-label="Category" className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 shadow-sm" value={cat} onChange={(e) => setCat(e.target.value)}>
          <option value="">All categories</option>{categories.map((c) => <option key={c}>{c}</option>)}
        </select>
      </div>
      <ErrorBox error={error} />
      <div className="grid gap-6 xl:grid-cols-4">
        <Card title={`Policy catalogue · ${filtered.length} rule${filtered.length === 1 ? "" : "s"}`} className="xl:col-span-3">
          {!rows ? <Spinner /> : rows.length === 0 ? (
            <Empty icon={<ListChecks className="h-7 w-7" />} title="No policies loaded">The YAML rule packs under configshield/policies/rules are loaded at startup.</Empty>
          ) : filtered.length === 0 ? (
            <Empty icon={<ListChecks className="h-7 w-7" />} title="No rules match">Adjust the filters above.</Empty>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead><tr className="border-b border-slate-200/70 text-left text-xs uppercase tracking-wide text-slate-500">
                  <th className="py-2 pr-3">Rule</th><th className="pr-3">Severity</th><th className="pr-3">Category</th>
                  <th className="pr-3">Applies to</th><th className="pr-3">Expected</th><th className="pr-3">Check</th></tr></thead>
                <tbody className="divide-y divide-slate-100/70">
                  {filtered.map((r) => (
                    <PolicyRow key={r.id} r={r} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <Card title="Rules by category">
          {!rows ? <Spinner /> : counts.length === 0 ? <p className="text-sm text-slate-500">—</p> : (
            <ul className="space-y-3">
              {counts.map(([c, n]) => (
                <li key={c}>
                  <div className="mb-1 flex justify-between text-sm"><span className="text-slate-700">{c}</span><span className="font-semibold text-slate-900">{n}</span></div>
                  <div className="h-2 rounded-full bg-slate-100">
                    <div className="h-2 rounded-full bg-gradient-to-r from-brand-400 to-brand-700 transition-all duration-700"
                      style={{ width: `${(100 * n) / Math.max(...counts.map(([, x]) => x))}%` }} />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </>
  );
}

function PolicyRow({ r }: { r: Policy }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <tr className="cursor-pointer transition-colors hover:bg-slate-50/40" onClick={() => setOpen(!open)}>
        <td className="py-3 pr-3">
          <div className="font-semibold text-slate-900">{r.title}</div>
          <div className="font-mono text-xs text-slate-500">{r.id}</div>
        </td>
        <td className="pr-3"><SeverityBadge s={r.severity} /></td>
        <td className="pr-3 text-slate-600">{r.category}</td>
        <td className="pr-3"><span className="rounded-md border border-white/5 bg-sky-100 px-2 py-0.5 text-xs font-semibold uppercase text-sky-700">{r.asset_type}</span></td>
        <td className="max-w-44 truncate pr-3 font-mono text-xs text-emerald-700">{JSON.stringify(r.expected)}</td>
        <td className="font-mono text-xs text-slate-500">{r.fact}</td>
      </tr>
      {open && (
        <tr className="anim-fade">
          <td colSpan={6} className="pb-4">
            <div className="grid gap-4 rounded-xl border border-slate-200/60 bg-slate-50/30 p-4 md:grid-cols-2">
              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Remediation</h4>
                <p className="mt-1.5 text-sm leading-relaxed text-slate-600">{r.remediation}</p>
              </div>
              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Compliance references</h4>
                <div className="mt-1.5 flex flex-wrap gap-2">
                  {Object.entries(r.references).map(([k, v]) => (
                    <span key={k} className="rounded-md border border-brand-200/50 bg-brand-100/50 px-2 py-1 text-xs text-brand-600">
                      <b>{k.toUpperCase()}</b> {v}
                    </span>
                  ))}
                </div>
                <h4 className="mt-4 text-xs font-semibold uppercase tracking-wide text-slate-500">Check definition</h4>
                <p className="mt-1 font-mono text-xs text-slate-500"><code className="rounded bg-slate-100 px-1.5 py-0.5">{r.fact}</code> {r.operator} <code className="rounded bg-slate-100 px-1.5 py-0.5 text-emerald-700">{JSON.stringify(r.expected)}</code></p>
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
