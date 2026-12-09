import { GitCompare } from "lucide-react";
import { useEffect, useState } from "react";
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, type Asset, type DriftReport, type Scan } from "../api";
import { PageHeader } from "../App";
import { Card, Empty, ErrorBox, fmtDate, selectCls, SeverityBadge, Spinner, StatusBadge } from "../components/ui";
import { useThemeTokens } from "../theme";

export default function DriftPage({ assetId }: { assetId?: number }) {
  const [assets, setAssets] = useState<Asset[] | null>(null);
  const [aid, setAid] = useState<number | undefined>(assetId);
  const [from, setFrom] = useState<number | undefined>();
  const [to, setTo] = useState<number | undefined>();
  const [data, setData] = useState<{ report: DriftReport | null; scans: Scan[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const tk = useThemeTokens();
  const axis = { fontSize: 12, fill: tk.chartAxis };

  useEffect(() => { api.assets().then((a) => { setAssets(a); if (!aid && a.length) setAid(a[0].id); }).catch((e) => setError(e.message)); }, []); // eslint-disable-line
  useEffect(() => { if (assetId) setAid(assetId); }, [assetId]);
  useEffect(() => {
    if (!aid) return;
    setData(null); setError(null);
    api.drift(aid, from, to).then(setData).catch((e) => setError(e.message));
  }, [aid, from, to]);

  const r = data?.report;
  return (
    <>
      <PageHeader title="Configuration drift" subtitle="What changed between two scans, and whether it made things better or worse" />
      <div className="mb-4 flex flex-wrap gap-3">
        <select aria-label="Asset" className={`${selectCls} w-52`} value={aid ?? ""} onChange={(e) => { setAid(Number(e.target.value)); setFrom(undefined); setTo(undefined); }}>
          {assets?.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
        {data && data.scans.length >= 2 && <>
          <select aria-label="From scan" className={`${selectCls} w-56`} value={from ?? r?.from_scan ?? ""} onChange={(e) => setFrom(Number(e.target.value))}>
            {data.scans.map((s) => <option key={s.id} value={s.id}>From #{s.id} · {fmtDate(s.started_at)}</option>)}</select>
          <select aria-label="To scan" className={`${selectCls} w-56`} value={to ?? r?.to_scan ?? ""} onChange={(e) => setTo(Number(e.target.value))}>
            {data.scans.map((s) => <option key={s.id} value={s.id}>To #{s.id} · {fmtDate(s.started_at)}</option>)}</select>
        </>}
      </div>
      <ErrorBox error={error} />
      {assets && assets.length === 0 ? <Card><Empty icon={<GitCompare className="h-7 w-7" />} title="No assets yet" /></Card> : !data ? <Spinner /> : (
        <div className="space-y-6">
          {data.scans.length >= 2 && (
            <Card title="Timeline">
              <div className="h-52"><ResponsiveContainer>
                <LineChart data={data.scans} margin={{ left: -20, right: 10 }}>
                  <CartesianGrid vertical={false} stroke={tk.chartGrid} />
                  <XAxis dataKey="id" tickFormatter={(v) => `#${v}`} tick={axis} />
                  <YAxis allowDecimals={false} tick={axis} />
                  <Tooltip labelFormatter={(v) => `Scan #${v}`} contentStyle={{ background: tk.tooltipBg, border: `1px solid ${tk.tooltipBorder}`, borderRadius: 10, color: tk.tooltipText }} labelStyle={{ color: tk.tooltipLabel }} itemStyle={{ color: tk.tooltipText }} /><Legend />
                  <Line dataKey="failed" name="Failed checks" stroke="#C4574F" strokeWidth={2.5} animationDuration={900} />
                  <Line dataKey="passed" name="Passed checks" stroke="#5C9A70" strokeWidth={2.5} animationDuration={900} />
                </LineChart>
              </ResponsiveContainer></div>
            </Card>
          )}
          {!r ? (
            <Card><Empty icon={<GitCompare className="h-7 w-7" />} title="Not enough scans yet">Drift needs at least two completed full scans of this asset. Run another scan from the Assets page.</Empty></Card>
          ) : (
            <>
              <div className="grid gap-4 sm:grid-cols-3">
                <div className="rounded-2xl border border-red-200 bg-red-50 p-5"><div className="text-sm text-red-700">Checks worsened</div><div className="font-display text-3xl font-bold text-red-700">{r.worsened}</div></div>
                <div className="rounded-2xl border border-emerald-200 bg-emerald-50 p-5"><div className="text-sm text-emerald-700">Checks improved</div><div className="font-display text-3xl font-bold text-emerald-700">{r.improved}</div></div>
                <div className="rounded-2xl border border-slate-200 bg-white p-5"><div className="text-sm text-slate-500">Settings changed</div><div className="font-display text-3xl font-bold">{r.fact_changes.length}</div>
                  <div className="text-xs text-slate-500">#{r.from_scan} ({fmtDate(r.from_time)}) → #{r.to_scan} ({fmtDate(r.to_time)})</div></div>
              </div>
              <Card title="Changed settings">
                {r.fact_changes.length === 0 ? <p className="text-sm text-emerald-700">No configuration changes between these scans.</p> : (
                  <div className="overflow-x-auto"><table className="w-full text-sm">
                    <thead><tr className="border-b text-left text-xs uppercase text-slate-500"><th className="py-2 pr-3">Setting</th><th className="pr-3">Change</th><th className="pr-3">Before</th><th className="pr-3">After</th><th className="pr-3">Effect</th><th>Rules</th></tr></thead>
                    <tbody className="divide-y divide-slate-100">{r.fact_changes.map((c) => (
                      <tr key={c.fact}><td className="py-2 pr-3 font-mono text-xs">{c.fact}</td><td className="pr-3">{c.change}</td>
                        <td className="max-w-48 truncate pr-3 font-mono text-xs text-slate-600">{c.before}</td><td className="max-w-48 truncate pr-3 font-mono text-xs">{c.after}</td>
                        <td className="pr-3"><StatusBadge s={c.effect} /></td><td className="text-xs text-slate-500">{c.rules.join(", ")}</td></tr>))}</tbody>
                  </table></div>
                )}
              </Card>
              {r.rule_changes.length > 0 && (
                <Card title="Check results that changed">
                  <table className="w-full text-sm"><tbody className="divide-y divide-slate-100">{r.rule_changes.map((c) => (
                    <tr key={c.rule_id}><td className="py-2 pr-3"><SeverityBadge s={c.severity} /></td><td className="pr-3"><div className="font-medium">{c.title}</div><div className="text-xs text-slate-500">{c.rule_id}</div></td>
                      <td className="pr-3"><StatusBadge s={c.before} /> → <StatusBadge s={c.after} /></td><td><StatusBadge s={c.effect} /></td></tr>))}</tbody></table>
                </Card>
              )}
            </>
          )}
        </div>
      )}
    </>
  );
}
