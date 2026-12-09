import { ListChecks } from "lucide-react";
import { useEffect, useState } from "react";
import { api, type Control } from "../api";
import { PageHeader } from "../App";
import { Card, Empty, ErrorBox, Spinner, StatusBadge } from "../components/ui";

const FRAMEWORKS = [{ id: "nist", label: "NIST SP 800-53" }, { id: "cis", label: "CIS Benchmarks" }, { id: "owasp", label: "OWASP ASVS" }];

export default function CompliancePage() {
  const [fw, setFw] = useState("nist");
  const [rows, setRows] = useState<Control[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { setRows(null); api.compliance(fw).then(setRows).catch((e) => setError(e.message)); }, [fw]);

  const gaps = rows?.filter((r) => r.state === "gap").length ?? 0;
  return (
    <>
      <PageHeader title="Compliance mapping" subtitle="Latest check results grouped by control. Context for audits, not a certification." />
      <div role="tablist" className="mb-4 inline-flex rounded-xl border border-slate-200 bg-white p-1">
        {FRAMEWORKS.map((f) => (
          <button key={f.id} role="tab" aria-selected={fw === f.id} onClick={() => setFw(f.id)}
            className={`rounded-lg px-4 py-2 text-sm font-medium transition-colors ${fw === f.id ? "bg-brand-600 text-slate-950" : "text-slate-600 hover:bg-slate-50"}`}>{f.label}</button>
        ))}
      </div>
      <ErrorBox error={error} />
      <Card title={rows ? `${rows.length} controls · ${gaps} with gaps` : "Controls"}>
        {!rows ? <Spinner /> : rows.length === 0 ? <Empty icon={<ListChecks className="h-7 w-7" />} title="No results yet">Run a scan to populate the mapping.</Empty> : (
          <div className="overflow-x-auto"><table className="w-full text-sm">
            <thead><tr className="border-b text-left text-xs uppercase text-slate-500"><th className="py-2 pr-3">Control</th><th className="pr-3">Status</th><th className="w-1/3 pr-3">Results</th><th>Rules</th></tr></thead>
            <tbody className="divide-y divide-slate-100">{rows.map((c) => {
              const total = c.pass + c.fail + c.unable || 1;
              return (
                <tr key={c.control}><td className="py-3 pr-3 font-medium">{c.control}</td><td className="pr-3"><StatusBadge s={c.state} /></td>
                  <td className="pr-3"><div className="flex h-2.5 overflow-hidden rounded-full bg-slate-100">
                    <div className="bg-emerald-500" style={{ width: `${(100 * c.pass) / total}%` }} /><div className="bg-red-500" style={{ width: `${(100 * c.fail) / total}%` }} />
                    <div className="bg-slate-300" style={{ width: `${(100 * c.unable) / total}%` }} /></div>
                    <div className="mt-1 text-xs text-slate-500">{c.pass} pass · {c.fail} fail · {c.unable} unable</div></td>
                  <td className="text-xs text-slate-500">{c.rules.join(", ")}</td></tr>);
            })}</tbody></table></div>
        )}
      </Card>
    </>
  );
}
