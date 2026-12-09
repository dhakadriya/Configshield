import { useEffect, useState } from "react";
import { api, type Activity } from "../api";
import { PageHeader } from "../App";
import { Card, ErrorBox, fmtDate, Spinner } from "../components/ui";

export default function ActivityPage() {
  const [rows, setRows] = useState<Activity[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { api.activity().then(setRows).catch((e) => setError(e.message)); }, []);
  return (
    <>
      <PageHeader title="Audit log" subtitle="Every scan, verification, report and sign-in, from the CLI and the dashboard" />
      <ErrorBox error={error} />
      <Card>
        {!rows ? <Spinner /> : (
          <div className="overflow-x-auto"><table className="w-full text-sm">
            <thead><tr className="border-b text-left text-xs uppercase text-slate-500"><th className="py-2 pr-3">When</th><th className="pr-3">Actor</th><th className="pr-3">Action</th><th>Detail</th></tr></thead>
            <tbody className="divide-y divide-slate-100">{rows.map((r, i) => (
              <tr key={i}><td className="whitespace-nowrap py-2 pr-3 text-slate-500">{fmtDate(r.at)}</td><td className="pr-3">{r.actor}</td>
                <td className="pr-3 font-medium">{r.action}</td><td className="text-slate-600">{r.detail}</td></tr>))}</tbody>
          </table></div>
        )}
      </Card>
    </>
  );
}
