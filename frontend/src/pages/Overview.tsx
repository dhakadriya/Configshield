import { AlertTriangle, CheckCircle2, Gauge, Server, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, type Summary } from "../api";
import { go, PageHeader } from "../App";
import { Card, Empty, ErrorBox, fmtDate, riskColor, SEV, SeverityBadge, Spinner } from "../components/ui";
import { useThemeTokens } from "../theme";

function Kpi({ icon, label, value, sub, tone = "text-slate-900" }: { icon: React.ReactNode; label: string; value: React.ReactNode; sub?: string; tone?: string }) {
  return (
    <div className="panel rounded-2xl border border-slate-200/70 bg-white/95 p-5 shadow-sm transition-all duration-300 hover:-translate-y-0.5 hover:shadow-xl">
      <div className="flex items-center justify-between text-sm text-slate-500">{label}<span className="text-brand-600">{icon}</span></div>
      <div className={`mt-2 font-display text-3xl font-bold ${tone}`}>{value}</div>
      {sub && <div className="mt-1 text-xs text-slate-500">{sub}</div>}
    </div>
  );
}

export default function Overview() {
  const [data, setData] = useState<Summary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const tk = useThemeTokens();
  const axis = { fontSize: 12, fill: tk.chartAxis };
  useEffect(() => { api.summary().then(setData).catch((e) => setError(e.message)); }, []);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Spinner />;
  if (data.assets === 0)
    return (
      <>
        <PageHeader title="Security overview" />
        <Card><Empty icon={<Server className="h-7 w-7" />} title="No assets yet">
          Add a website or Linux server on the <a className="font-medium text-brand-600 underline" href="#/assets">Assets</a> page, or run{" "}
          <code className="rounded bg-slate-100 px-1">configshield asset add</code>, then start a scan.
        </Empty></Card>
      </>
    );

  const sevData = (["critical", "high", "medium", "low"] as const).map((k) => ({ name: k, value: data.by_severity[k], fill: SEV[k].hex }));
  return (
    <>
      <PageHeader title="Security overview" subtitle="Latest results across every registered asset" />
      <div className="stagger grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <Kpi icon={<Server className="h-5 w-5" />} label="Assets" value={data.assets} sub="registered and authorized" />
        <Kpi icon={<ShieldAlert className="h-5 w-5" />} label="Open findings" value={data.open_findings}
          sub={`${data.by_severity.critical} critical · ${data.by_severity.high} high`} tone={data.open_findings ? "text-red-700" : "text-emerald-700"} />
        <Kpi icon={<Gauge className="h-5 w-5" />} label="Highest risk" value={data.highest_risk} tone={riskColor(data.highest_risk)} sub="0–100 weighted score" />
        <Kpi icon={<CheckCircle2 className="h-5 w-5" />} label="Checks passed" value={`${data.posture}%`}
          sub={`${data.checks.passed} pass · ${data.checks.failed} fail · ${data.checks.unable} unable`} />
        <Kpi icon={<CheckCircle2 className="h-5 w-5" />} label="Verified fixes" value={data.verified_findings} tone="text-emerald-700" sub="confirmed by rescan" />
      </div>

      <div className="mt-6 grid gap-6 xl:grid-cols-3">
        <Card title="Open findings by severity">
          <div className="h-56">
            <ResponsiveContainer>
              <BarChart data={sevData} margin={{ left: -20 }}>
                <CartesianGrid vertical={false} stroke={tk.chartGrid} />
                <XAxis dataKey="name" tick={axis} tickLine={false} axisLine={false} />
                <YAxis allowDecimals={false} tick={axis} tickLine={false} axisLine={false} />
                <Tooltip cursor={{ fill: tk.chartCursor }} contentStyle={{ background: tk.tooltipBg, border: `1px solid ${tk.tooltipBorder}`, borderRadius: 10, color: tk.tooltipText }} labelStyle={{ color: tk.tooltipLabel }} itemStyle={{ color: tk.tooltipText }} />
                <Bar dataKey="value" name="Findings" radius={[6, 6, 0, 0]} animationDuration={900}>{sevData.map((d) => <Cell key={d.name} fill={d.fill} />)}</Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
        <Card title="Checks passed per scan (all assets)" className="xl:col-span-2">
          <div className="h-56">
            {data.trend.length < 2 ? <p className="py-20 text-center text-sm text-slate-500">Run more scans to see a trend.</p> : (
              <ResponsiveContainer>
                <LineChart data={data.trend} margin={{ left: -20, right: 10 }}>
                  <CartesianGrid vertical={false} stroke={tk.chartGrid} />
                  <XAxis dataKey="scan_id" tickFormatter={(v) => `#${v}`} tick={axis} tickLine={false} axisLine={false} />
                  <YAxis domain={[0, 100]} unit="%" tick={axis} tickLine={false} axisLine={false} />
                  <Tooltip labelFormatter={(v, p) => `Scan #${v} · ${p?.[0]?.payload?.asset ?? ""}`} contentStyle={{ background: tk.tooltipBg, border: `1px solid ${tk.tooltipBorder}`, borderRadius: 10, color: tk.tooltipText }} labelStyle={{ color: tk.tooltipLabel }} itemStyle={{ color: tk.tooltipText }} />
                  <Line type="linear" dataKey="posture" name="Passed %" stroke={tk.linePosture} strokeWidth={2.5} dot={{ r: 3, fill: tk.linePosture }} animationDuration={1000} />
                  <Line type="linear" dataKey="risk" name="Highest risk" stroke={tk.lineRisk} strokeWidth={2} dot={false} animationDuration={1000} />
                </LineChart>
              </ResponsiveContainer>
            )}
          </div>
        </Card>
      </div>

      <div className="mt-6 grid gap-6 xl:grid-cols-3">
        <Card title="Highest-risk open findings" className="xl:col-span-2"
          action={<a href="#/findings" className="text-sm font-medium text-brand-600 hover:underline">View all</a>}>
          {data.top_findings.length === 0 ? <p className="text-sm text-emerald-700">No open findings. 🎉</p> : (
            <ul className="divide-y divide-slate-100">
              {data.top_findings.map((f) => (
                <li key={f.id}>
                  <button onClick={() => go("findings", f.id)} className="flex w-full items-center gap-4 py-3 text-left hover:bg-slate-50">
                    <span className={`w-12 text-right font-display text-lg font-bold ${riskColor(f.risk_score)}`}>{f.risk_score}</span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-semibold text-slate-900">{f.title}</span>
                      <span className="text-xs text-slate-500">{f.asset} · {f.rule_id} · observed: {f.observed.slice(0, 60)}</span>
                    </span>
                    <SeverityBadge s={f.severity} />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card title="Open findings by category">
          {data.by_category.length === 0 ? <p className="text-sm text-slate-500">Nothing open.</p> : (
            <ul className="space-y-3">
              {data.by_category.map((c) => (
                <li key={c.category}>
                  <div className="mb-1 flex justify-between text-sm"><span className="text-slate-700">{c.category}</span><span className="font-semibold">{c.count}</span></div>
                  <div className="h-2 rounded-full bg-slate-100">
                    <div className="h-2 rounded-full bg-gradient-to-r from-brand-600 to-cyan-500"
                      style={{ width: `${(100 * c.count) / Math.max(...data.by_category.map((x) => x.count))}%` }} />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="Recent activity" className="mt-6" action={<a href="#/activity" className="text-sm font-medium text-brand-600 hover:underline">Audit log</a>}>
        <ul className="space-y-2 text-sm">
          {data.activity.map((a, i) => (
            <li key={i} className="flex gap-3"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-slate-300" />
              <span className="w-36 shrink-0 text-slate-500">{fmtDate(a.at)}</span><span className="font-medium text-slate-700">{a.action}</span>
              <span className="truncate text-slate-500">{a.detail}</span></li>
          ))}
        </ul>
      </Card>
    </>
  );
}
