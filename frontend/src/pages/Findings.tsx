import { marked } from "marked";
import { RefreshCw, ShieldCheck, Sparkles } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api, type Asset, type Finding, type FindingDetail } from "../api";
import { PageHeader } from "../App";
import { Button, Card, Drawer, Empty, ErrorBox, fmtDate, selectCls, riskColor, SeverityBadge, Spinner, StatusBadge } from "../components/ui";

export default function FindingsPage({ openId }: { openId?: number }) {
  const [rows, setRows] = useState<Finding[] | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [status, setStatus] = useState("active");
  const [severity, setSeverity] = useState("");
  const [assetId, setAssetId] = useState("");
  const [selected, setSelected] = useState<number | null>(openId ?? null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    setRows(null);
    api.findings({ status, severity, asset_id: assetId ? Number(assetId) : undefined }).then(setRows).catch((e) => setError(e.message));
  }, [status, severity, assetId]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { api.assets().then(setAssets).catch(() => {}); }, []);
  useEffect(() => { if (openId) setSelected(openId); }, [openId]);

  return (
    <>
      <PageHeader title="Findings" subtitle="Every finding is backed by collected evidence and a policy reference" />
      <div className="mb-4 flex flex-wrap gap-3">
        <select aria-label="Status" className={`${selectCls} w-40`} value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="active">Active (open + acknowledged)</option><option value="open">Open</option><option value="acknowledged">Acknowledged</option><option value="accepted_risk">Accepted risk</option><option value="false_positive">False positive</option><option value="verified">Verified (fixed)</option><option value="all">All</option></select>
        <select aria-label="Severity" className={`${selectCls} w-40`} value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">All severities</option>{["critical", "high", "medium", "low"].map((s) => <option key={s}>{s}</option>)}</select>
        <select aria-label="Asset" className={`${selectCls} w-48`} value={assetId} onChange={(e) => setAssetId(e.target.value)}>
          <option value="">All assets</option>{assets.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
      </div>
      <ErrorBox error={error} />
      <Card>
        {!rows ? <Spinner /> : rows.length === 0 ? (
          <Empty icon={<ShieldCheck className="h-7 w-7" />} title="No findings match">Try another filter, or run a scan from the Assets page.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500">
                <th className="py-2 pr-3">Risk</th><th className="pr-3">Severity</th><th className="pr-3">Finding</th><th className="pr-3">Asset</th>
                <th className="pr-3">Observed</th><th className="pr-3">Status</th><th>Last seen</th></tr></thead>
              <tbody className="divide-y divide-slate-100">
                {rows.map((f) => (
                  <tr key={f.id} className="cursor-pointer hover:bg-slate-50" onClick={() => setSelected(f.id)}>
                    <td className={`py-3 pr-3 font-display text-base font-bold ${riskColor(f.risk_score)}`}>{f.risk_score}</td>
                    <td className="pr-3"><SeverityBadge s={f.severity} /></td>
                    <td className="pr-3"><button className="text-left font-semibold text-slate-900 hover:text-brand-700">{f.title}</button>
                      <div className="text-xs text-slate-500">#{f.id} · {f.rule_id}</div></td>
                    <td className="pr-3 text-slate-600">{f.asset}</td>
                    <td className="max-w-56 truncate pr-3 font-mono text-xs text-red-700">{f.observed}</td>
                    <td className="pr-3"><StatusBadge s={f.status} /></td>
                    <td className="text-slate-500">{fmtDate(f.last_seen_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <FindingDrawer id={selected} onClose={() => { setSelected(null); if (window.location.hash.match(/findings\/\d+/)) window.location.hash = "/findings"; }} onChanged={load} />
    </>
  );
}

const FACTOR_LABEL: Record<string, string> = { severity: "Severity", exposure: "Exposure", importance: "Asset importance", confidence: "Evidence confidence" };

function FindingDrawer({ id, onClose, onChanged }: { id: number | null; onClose: () => void; onChanged: () => void }) {
  const [f, setF] = useState<FindingDetail | null>(null);
  const [explaining, setExplaining] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [verifyMsg, setVerifyMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [decision, setDecision] = useState("open");
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setF(null); setVerifyMsg(null); setError(null); setNote("");
    if (id) api.finding(id).then((x) => { setF(x); setDecision(x.status); }).catch((e) => setError(e.message));
  }, [id]);

  async function saveStatus() {
    if (!f) return;
    setSaving(true); setError(null);
    try { const r = await api.setStatus(f.id, decision, note); setF(r); setNote(""); onChanged(); }
    catch (e) { setError((e as Error).message); } finally { setSaving(false); }
  }

  async function explain(refresh = false) {
    if (!f) return;
    setExplaining(true); setError(null);
    try { const r = await api.explain(f.id, refresh); setF({ ...f, explanation: r.explanation, explanation_source: r.source }); }
    catch (e) { setError((e as Error).message); } finally { setExplaining(false); }
  }
  async function verify() {
    if (!f) return;
    setVerifying(true); setError(null);
    try {
      const r = await api.verify(f.id);
      setF(r.finding);
      setVerifyMsg({
        ok: r.result === "verified",
        text: { verified: "Verified: the check now passes on fresh evidence.", still_failing: `Still failing: observed ${r.finding.observed}.`,
          unable: `Unable to assess: ${r.message}`, error: `Scan failed: ${r.message}` }[r.result] ?? r.result,
      });
      onChanged();
    } catch (e) { setError((e as Error).message); } finally { setVerifying(false); }
  }

  return (
    <Drawer open={id !== null} onClose={onClose} title={f ? (
      <div><div className="mb-1 flex flex-wrap items-center gap-2"><SeverityBadge s={f.severity} /><StatusBadge s={f.status} />
        <span className="text-xs text-slate-500">#{f.id} · {f.rule_id} · {f.rule?.category}</span></div>
        <h2 className="font-display text-lg font-semibold text-slate-900">{f.title}</h2>
        <p className="text-sm text-slate-500">{f.asset} · {f.asset_target}</p></div>) : <span>Finding</span>}>
      <ErrorBox error={error} />
      {!f ? (!error && <Spinner />) : (
        <div className="space-y-6">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-xl border border-red-200 bg-red-50 p-4"><div className="text-xs font-semibold uppercase text-red-700">Observed</div>
              <div className="mt-1 break-words font-mono text-sm text-red-900">{f.observed}</div></div>
            <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-4"><div className="text-xs font-semibold uppercase text-emerald-700">Expected</div>
              <div className="mt-1 break-words font-mono text-sm text-emerald-900">{f.expected}</div></div>
          </div>

          <div className="flex flex-wrap gap-2">
            <Button onClick={verify} busy={verifying}><RefreshCw className="h-4 w-4" />Rescan &amp; verify fix</Button>
            <Button variant="secondary" onClick={() => explain(!!f.explanation)} busy={explaining}><Sparkles className="h-4 w-4" />{f.explanation ? "Regenerate explanation" : "Explain this finding"}</Button>
          </div>
          {f.status !== "verified" && (
            <div className="flex flex-wrap items-end gap-2 rounded-xl border border-slate-200 p-3">
              <label className="text-sm"><span className="mb-1 block font-medium text-slate-700">Decision</span>
                <select className={`${selectCls} w-44`} value={decision} onChange={(e) => setDecision(e.target.value)}>
                  <option value="open">Open</option><option value="acknowledged">Acknowledged</option>
                  <option value="accepted_risk">Accepted risk</option><option value="false_positive">False positive</option></select></label>
              <label className="min-w-48 flex-1 text-sm"><span className="mb-1 block font-medium text-slate-700">Note</span>
                <input className={`${selectCls} w-full`} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Why? (kept in the timeline)" /></label>
              <Button variant="secondary" onClick={saveStatus} busy={saving} disabled={decision === f.status && !note}>Save</Button>
            </div>
          )}
          {verifyMsg && <div role="status" className={`rounded-lg px-4 py-3 text-sm ${verifyMsg.ok ? "border border-emerald-200 bg-emerald-50 text-emerald-800" : "border border-amber-200 bg-amber-50 text-amber-900"}`}>{verifyMsg.text}</div>}

          <section>
            <h3 className="mb-2 font-display text-sm font-semibold">Risk score <span className={`ml-1 text-lg ${riskColor(f.risk_score)}`}>{f.risk_score}</span> <span className="text-slate-500">({f.risk_level})</span></h3>
            <div className="space-y-2">
              {Object.entries(f.risk_breakdown?.factors ?? {}).map(([k, v]) => (
                <div key={k} className="flex items-center gap-3 text-sm">
                  <span className="w-44 shrink-0 text-slate-600">{FACTOR_LABEL[k]} <span className="text-xs text-slate-400">×{f.risk_breakdown.weights[k]}</span></span>
                  <div className="h-2 flex-1 rounded-full bg-slate-100"><div className="h-2 rounded-full bg-brand-600" style={{ width: `${v}%` }} /></div>
                  <span className="w-10 text-right font-semibold">{v}</span>
                </div>
              ))}
            </div>
          </section>

          {f.explanation && (
            <section className="rounded-xl border border-cyan-200 bg-cyan-50/40 p-4">
              <div className="mb-1 flex items-center gap-2 text-xs font-semibold uppercase text-cyan-800"><Sparkles className="h-3.5 w-3.5" />Explanation · {f.explanation_source}</div>
              <div className="prose-md" dangerouslySetInnerHTML={{ __html: marked.parse(escapeHtml(f.explanation)) as string }} />
            </section>
          )}

          {f.rule && (
            <section className="space-y-3 text-sm">
              {!f.explanation && <>
                <div><h3 className="font-display font-semibold">Why it matters</h3><p className="text-slate-600">{f.rule.impact}</p></div>
                <div><h3 className="font-display font-semibold">How it could be exploited</h3><p className="text-slate-600">{f.rule.attack}</p></div>
              </>}
              <div><h3 className="font-display font-semibold">Remediation</h3><p className="text-slate-600">{f.rule.remediation}</p>
                {f.rule.fix_commands.length > 0 && <pre className="mt-2 overflow-x-auto rounded-lg bg-black p-3 text-xs text-slate-500">{f.rule.fix_commands.join("\n")}</pre>}</div>
              <div><h3 className="font-display font-semibold">Compliance mapping</h3>
                <div className="mt-1 flex flex-wrap gap-2">{Object.entries(f.rule.references).map(([k, v]) => (
                  <span key={k} className="rounded-md bg-brand-50 px-2 py-1 text-xs text-brand-900"><b>{k.toUpperCase()}</b> {v}</span>))}</div></div>
              <div className="text-xs text-slate-500">Check: <code>{f.rule.fact}</code> {f.rule.operator} · scope {f.rule.scope} · evidence confidence {f.rule.confidence}</div>
            </section>
          )}

          <section>
            <h3 className="mb-2 font-display text-sm font-semibold">Evidence (proof) <span className="font-normal text-slate-500">· {f.evidence_source}</span></h3>
            <pre className="max-h-80 overflow-auto rounded-lg bg-black p-3 text-xs leading-relaxed text-slate-500">{f.evidence_excerpt || "No excerpt stored."}</pre>
          </section>

          {f.events.length > 0 && (
            <section>
              <h3 className="mb-2 font-display text-sm font-semibold">Tracking timeline</h3>
              <ol className="space-y-2 border-l-2 border-slate-200 pl-4">
                {f.events.map((e, i) => (
                  <li key={i} className="text-sm"><span className="font-semibold capitalize text-slate-800">{e.event}</span>
                    <span className="ml-2 text-xs text-slate-500">{fmtDate(e.at)} · {e.actor}</span>
                    <div className="text-slate-600">{e.detail}</div></li>))}
              </ol>
            </section>
          )}
          <p className="text-xs text-slate-500">First seen {fmtDate(f.first_seen_at)} · last seen {fmtDate(f.last_seen_at)}
            {f.verified_at && ` · verified ${fmtDate(f.verified_at)}`}{f.reopened_count > 0 && ` · reopened ${f.reopened_count}×`}</p>
        </div>
      )}
    </Drawer>
  );
}

// LLM output is untrusted: escape raw HTML before rendering Markdown.
function escapeHtml(s: string) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
