import { ArrowLeft, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";
import { api, auth } from "../api";
import { Button, ErrorBox, Field, inputCls } from "../components/ui";
import { Logo } from "./Landing";

export default function Login({ onLogin }: { onLogin: (user: string) => void }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      const r = await api.login(username, password);
      auth.set(r.token);
      onLogin(r.username);
    } catch (err) {
      setError((err as Error).message);
    } finally { setBusy(false); }
  }

  return (
    <div className="relative flex min-h-screen items-center justify-center overflow-hidden p-4">
      <div className="pointer-events-none absolute inset-0"
        style={{ background: "radial-gradient(900px 500px at 70% -10%, rgba(169,130,90,0.14), transparent 60%), radial-gradient(700px 400px at 10% 110%, rgba(169,130,90,0.08), transparent 55%)" }} />
      <a href="#/" className="absolute left-5 top-5 z-10 inline-flex items-center gap-1.5 text-sm text-slate-500 transition-colors hover:text-brand-600">
        <ArrowLeft className="h-4 w-4" />Back to home
      </a>
      <form onSubmit={submit}
        className="anim-scale panel relative w-full max-w-sm rounded-2xl border border-slate-200/60 bg-white/95 p-8 shadow-2xl">
        <div className="mb-7 flex flex-col items-center gap-3.5 text-center">
          <Logo size={40} />
          <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900">Config<span className="text-brand-600">Shield</span></h1>
          <p className="text-sm text-slate-500">Sign in to the local dashboard</p>
        </div>
        <div className="space-y-4">
          <Field label="Username"><input className={inputCls} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required /></Field>
          <Field label="Password"><input className={inputCls} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required autoFocus /></Field>
          <ErrorBox error={error} />
          <Button type="submit" busy={busy} className="w-full">Sign in</Button>
          <p className="flex items-center justify-center gap-1.5 text-center text-xs text-slate-500">
            <ShieldCheck className="h-3.5 w-3.5 text-brand-600" />
            Forgot it? Run <code className="rounded bg-slate-100 px-1 font-mono">configshield user add admin</code>
          </p>
        </div>
      </form>
    </div>
  );
}
