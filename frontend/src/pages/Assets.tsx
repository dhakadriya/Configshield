import { Globe, Play, Plus, Server, Terminal, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type AddressCheck, type Asset, type Scan, type ScanDetail } from "../api";
import { go, PageHeader } from "../App";
import { Button, Card, Drawer, Empty, ErrorBox, Field, fmtDate, inputCls, Modal, riskColor, SeverityBadge, Spinner, StatusBadge } from "../components/ui";

const blank = { name: "", type: "web", target: "", importance: "medium", exposure: "internet", ssh_user: "", ssh_port: 22,
  ssh_key_path: "", ssh_password_env: "", local: false, use_sudo: false, notify_email: "", skip_check: false, tags: "", authorized: false };

export default function AssetsPage() {
  const [assets, setAssets] = useState<Asset[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [scanning, setScanning] = useState<number | null>(null);
  const [adding, setAdding] = useState(false);
  const [history, setHistory] = useState<Asset | null>(null);

  const load = useCallback(() => api.assets().then(setAssets).catch((e) => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);

  async function scan(a: Asset) {
    setScanning(a.id); setError(null); setNotice(null);
    try {
      const r = await api.scanAsset(a.id);
      if (r.scan.status !== "completed") setError(`${a.name}: ${r.scan.error}`);
      else setNotice(`${a.name}: ${r.scan.passed} passed, ${r.scan.failed} failed, ${r.scan.unable} unable to assess`
        + (r.first_scan_of_address ? " · first scan of this address"
          : ` · compared with old findings: ${r.new_findings.length} new, ${r.verified.length} fixed, ${r.still_open.length} still present, ${r.reopened.length} came back`)
        + (r.email ? ` · e-mail: ${r.email}` : ""));
      load();
    } catch (e) { setError((e as Error).message); } finally { setScanning(null); }
  }

  async function remove(a: Asset) {
    if (!window.confirm(`Remove ${a.name}? Its history is archived and linked again if the same address is added later.`)) return;
    try { await api.deleteAsset(a.id); load(); } catch (e) { setError((e as Error).message); }
  }

  return (
    <>
      <PageHeader title="Assets" subtitle="Only registered, authorized assets are ever assessed"
        actions={<Button onClick={() => setAdding(true)}><Plus className="h-4 w-4" />Add asset</Button>} />
      <div className="mb-4 space-y-3"><ErrorBox error={error} />
        {notice && <div role="status" className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">{notice}</div>}</div>
      <Card>
        {!assets ? <Spinner /> : assets.length === 0 ? (
          <Empty icon={<Server className="h-7 w-7" />} title="No assets yet">Add a website URL or a Linux server you are authorized to assess.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500">
                <th className="py-2 pr-4">Asset</th><th className="pr-4">Importance</th><th className="pr-4">Last scan</th>
                <th className="pr-4">Checks</th><th className="pr-4">Open</th><th className="pr-4">Risk</th><th className="text-right">Actions</th></tr></thead>
              <tbody className="divide-y divide-slate-100">
                {assets.map((a) => (
                  <tr key={a.id} className="align-middle">
                    <td className="py-3 pr-4">
                      <div className="flex items-center gap-3">
                        <span className="rounded-lg bg-brand-50 p-2 text-brand-600">{a.type === "web" ? <Globe className="h-4 w-4" /> : <Terminal className="h-4 w-4" />}</span>
                        <div><div className="font-semibold text-slate-900">{a.name}</div>
                          <div className="text-xs text-slate-500">{a.target}{a.local ? " (this machine)" : a.ssh_user ? ` · ssh ${a.ssh_user}@:${a.ssh_port}` : ""} · {a.exposure}</div></div>
                      </div>
                    </td>
                    <td className="pr-4"><SeverityBadge s={a.importance} /></td>
                    <td className="pr-4 text-slate-600">{a.last_scan ? fmtDate(a.last_scan.started_at) : "never"}</td>
                    <td className="pr-4 text-slate-600">{a.last_scan ? <><span className="text-emerald-700">{a.last_scan.passed}✓</span> <span className="text-red-700">{a.last_scan.failed}✗</span> <span className="text-slate-400">{a.last_scan.unable}?</span></> : "—"}</td>
                    <td className="pr-4"><button className="font-semibold text-brand-600 hover:underline" onClick={() => { window.location.hash = `/findings`; }}>{a.open_findings}</button></td>
                    <td className={`pr-4 font-display font-bold ${a.last_scan ? riskColor(a.last_scan.risk_score) : ""}`}>{a.last_scan?.risk_score ?? "—"}</td>
                    <td className="py-3">
                      <div className="flex justify-end gap-2">
                        <Button onClick={() => scan(a)} busy={scanning === a.id} disabled={scanning !== null}><Play className="h-4 w-4" />Scan</Button>
                        <Button variant="secondary" onClick={() => setHistory(a)}>History</Button>
                        <Button variant="secondary" onClick={() => go("drift", a.id)}>Drift</Button>
                        <Button variant="danger" onClick={() => remove(a)} title={`Delete ${a.name}`}><Trash2 className="h-4 w-4" /><span className="sr-only">Delete</span></Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <AddAsset open={adding} onClose={() => setAdding(false)} onAdded={(msg) => { setAdding(false); setNotice(msg); load(); }} />
      <History asset={history} onClose={() => setHistory(null)} />
    </>
  );
}

function AddAsset({ open, onClose, onAdded }: { open: boolean; onClose: () => void; onAdded: (msg: string) => void }) {
  const [f, setF] = useState({ ...blank });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const set = (k: keyof typeof blank, v: unknown) => { setF((p) => ({ ...p, [k]: v })); if (k === "target" || k === "type") setCheck(null); };
  const [check, setCheck] = useState<AddressCheck | null>(null);
  const [checking, setChecking] = useState(false);
  async function checkNow() {
    setChecking(true); setError(null);
    try { setCheck(await api.checkAddress({ type: f.type, target: f.target, ssh_port: Number(f.ssh_port), local: f.local })); }
    catch (err) { setError((err as Error).message); } finally { setChecking(false); }
  }

  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError(null);
    try {
      const body: Record<string, unknown> = { ...f, ssh_port: Number(f.ssh_port) };
      for (const k of ["ssh_user", "ssh_key_path", "ssh_password_env", "notify_email"]) if (!body[k]) body[k] = null;
      const r = await api.addAsset(body);
      setF({ ...blank }); setCheck(null); onAdded(r.relinked ? `${r.name}: this address was scanned before; its history has been linked again.` : `${r.name} added.`);
    } catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  }

  return (
    <Modal open={open} onClose={onClose} title="Add asset">
      <form onSubmit={submit} className="space-y-4">
        <div className="grid grid-cols-2 gap-3">
          <Field label="Type"><select className={inputCls} value={f.type} onChange={(e) => set("type", e.target.value)}>
            <option value="web">Website</option><option value="linux">Linux server</option></select></Field>
          <Field label="Name" hint="letters, numbers, - . _"><input className={inputCls} required pattern="[A-Za-z0-9._-]+" value={f.name} onChange={(e) => set("name", e.target.value)} placeholder="web-01" /></Field>
        </div>
        <Field label={f.type === "web" ? "Website URL" : "Host or IP"}>
          <input className={inputCls} required value={f.target} onChange={(e) => set("target", e.target.value)} placeholder={f.type === "web" ? "https://example.com" : "192.168.1.10"} /></Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Importance"><select className={inputCls} value={f.importance} onChange={(e) => set("importance", e.target.value)}>
            {["low", "medium", "high", "critical"].map((x) => <option key={x}>{x}</option>)}</select></Field>
          <Field label="Exposure"><select className={inputCls} value={f.exposure} onChange={(e) => set("exposure", e.target.value)}>
            <option value="internet">Internet-facing</option><option value="internal">Internal only</option></select></Field>
        </div>
        {f.type === "linux" && (
          <div className="space-y-3 rounded-xl bg-slate-50 p-4">
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={f.local} onChange={(e) => set("local", e.target.checked)} />
              Assess this machine directly (no SSH)</label>
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={f.use_sudo} onChange={(e) => set("use_sudo", e.target.checked)} />
              Use <code className="rounded bg-white px-1">sudo -n</code> for the read-only checks (needed for /etc/shadow and sudoers)</label>
            {!f.local && <>
              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2"><Field label="SSH user"><input className={inputCls} value={f.ssh_user} onChange={(e) => set("ssh_user", e.target.value)} placeholder="auditor" /></Field></div>
                <Field label="Port"><input className={inputCls} type="number" value={f.ssh_port} onChange={(e) => set("ssh_port", e.target.value)} /></Field>
              </div>
              <Field label="Private key path" hint="Stored as a path only; the key itself is never saved."><input className={inputCls} value={f.ssh_key_path} onChange={(e) => set("ssh_key_path", e.target.value)} placeholder="~/.ssh/id_ed25519" /></Field>
              <Field label="…or password environment variable" hint="Name of an env var holding the password, e.g. LAB_SSH_PW"><input className={inputCls} value={f.ssh_password_env} onChange={(e) => set("ssh_password_env", e.target.value)} /></Field>
            </>}
          </div>
        )}
        <Field label="Client e-mail for automatic reports (optional)" hint="Sent when a scan finds a new or returning problem, or drift.">
          <input className={inputCls} type="email" value={f.notify_email} onChange={(e) => set("notify_email", e.target.value)} placeholder="client@company.com" /></Field>
        <div className="space-y-2 rounded-xl border border-slate-200 p-3">
          <div className="flex items-center justify-between gap-2"><span className="text-sm font-medium text-slate-700">Address check</span>
            <Button variant="secondary" onClick={checkNow} busy={checking} disabled={!f.target}>Check address</Button></div>
          {check ? <ul className="space-y-1 text-sm">{check.checks.map((c) => (
            <li key={c.name} className={c.ok ? "text-emerald-700" : "text-red-700"}>{c.ok ? "✓" : "✗"} <b>{c.name}:</b> {c.detail}</li>))}
            {check.known && <li className="rounded-lg bg-cyan-50 px-2 py-1 text-cyan-900">Scanned before as <b>{check.known.name}</b>: {check.known.scans} scan(s), {check.known.findings} finding(s), last {check.known.last_scan ?? "–"}. {check.known.archived ? "Its history will be linked again." : "It is already registered."}</li>}
          </ul> : <p className="text-xs text-slate-500">The address is checked (format, DNS, reachability) when you add it. You can also check it now.</p>}
          <label className="flex items-center gap-2 text-xs text-slate-600"><input type="checkbox" checked={f.skip_check} onChange={(e) => set("skip_check", e.target.checked)} />
            Add even if it cannot be reached right now (format is still checked)</label>
        </div>
        <label className="flex items-start gap-2 text-sm text-slate-700">
          <input type="checkbox" className="mt-1" checked={f.authorized} onChange={(e) => set("authorized", e.target.checked)} required />
          I am authorized to assess this asset.</label>
        <ErrorBox error={error} />
        <div className="flex justify-end gap-2"><Button variant="secondary" onClick={onClose}>Cancel</Button><Button type="submit" busy={busy}>Add asset</Button></div>
      </form>
    </Modal>
  );
}

function History({ asset, onClose }: { asset: Asset | null; onClose: () => void }) {
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [detail, setDetail] = useState<ScanDetail | null>(null);
  useEffect(() => { setScans(null); setDetail(null); if (asset) api.assetScans(asset.id).then(setScans); }, [asset]);
  return (
    <Drawer open={!!asset} onClose={onClose} title={<h2 className="font-display text-lg font-semibold">{asset?.name} · scan history</h2>}>
      {!scans ? <Spinner /> : detail ? (
        <div className="space-y-5">
          <Button variant="secondary" onClick={() => setDetail(null)}>← All scans</Button>
          <h3 className="font-display font-semibold">Scan #{detail.id} · {fmtDate(detail.started_at)}</h3>
          <table className="w-full text-sm"><tbody className="divide-y divide-slate-100">
            {detail.results.map((r) => (
              <tr key={r.rule_id}><td className="py-2 pr-3"><StatusBadge s={r.status} /></td><td className="pr-3"><SeverityBadge s={r.severity} /></td>
                <td className="pr-3"><div className="font-medium">{r.title}</div><div className="text-xs text-slate-500">{r.rule_id} · {r.status === "unable" ? r.message : `observed ${r.observed}`}</div></td></tr>
            ))}
          </tbody></table>
          <h3 className="font-display font-semibold">Evidence collected</h3>
          {detail.evidence.map((e, i) => (
            <details key={i} className="rounded-lg border border-slate-200">
              <summary className="cursor-pointer px-3 py-2 text-sm font-medium">{e.source} {!e.ok && <span className="text-xs text-slate-500">(no data)</span>}</summary>
              <pre className="max-h-72 overflow-auto bg-black p-3 text-xs text-slate-500">{e.content}</pre>
            </details>
          ))}
        </div>
      ) : (
        <table className="w-full text-sm">
          <thead><tr className="border-b text-left text-xs uppercase text-slate-500"><th className="py-2">Scan</th><th>When</th><th>Kind</th><th>Status</th><th>Pass/Fail/Unable</th><th>Risk</th></tr></thead>
          <tbody className="divide-y divide-slate-100">
            {scans.map((s) => (
              <tr key={s.id} className="cursor-pointer hover:bg-slate-50" onClick={() => api.scan(s.id).then(setDetail)}>
                <td className="py-2 font-semibold text-brand-600">#{s.id}</td><td>{fmtDate(s.started_at)}</td><td>{s.kind}</td>
                <td><StatusBadge s={s.status} /></td><td>{s.passed} / {s.failed} / {s.unable}</td><td className={riskColor(s.risk_score)}>{s.risk_score}</td></tr>
            ))}
          </tbody>
        </table>
      )}
    </Drawer>
  );
}
