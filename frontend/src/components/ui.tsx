import { AlertCircle, Loader2, X } from "lucide-react";
import { useEffect, type ReactNode } from "react";
import type { Severity } from "../api";

/* Severity colors — muted, dark-theme friendly */
export const SEV: Record<Severity, { bg: string; text: string; dot: string; hex: string; border: string }> = {
  critical: { bg: "bg-red-100", text: "text-red-800", dot: "bg-red-500", hex: "#C4574F", border: "border-red-200" },
  high: { bg: "bg-orange-100", text: "text-orange-700", dot: "bg-orange-500", hex: "#C46A38", border: "border-orange-200" },
  medium: { bg: "bg-amber-100", text: "text-amber-800", dot: "bg-amber-500", hex: "#D4AF5E", border: "border-amber-200" },
  low: { bg: "bg-sky-100", text: "text-sky-700", dot: "bg-sky-400", hex: "#94948D", border: "border-sky-200" },
};

export function SeverityBadge({ s }: { s: Severity | string }) {
  const c = SEV[(s as Severity)] ?? { bg: "bg-slate-100", text: "text-slate-500", dot: "bg-slate-400" };
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border border-white/5 px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide ${c.bg} ${c.text}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${c.dot}`} />{s}
    </span>
  );
}

const STATUS: Record<string, string> = {
  pass: "bg-emerald-100 text-emerald-800", verified: "bg-emerald-100 text-emerald-800",
  fail: "bg-red-100 text-red-800", open: "bg-red-100 text-red-800",
  unable: "bg-sky-100 text-sky-700", "n/a": "bg-sky-100 text-sky-700",
  completed: "bg-emerald-100 text-emerald-800", failed: "bg-red-100 text-red-800", running: "bg-amber-100 text-amber-800",
  worsened: "bg-red-100 text-red-800", improved: "bg-emerald-100 text-emerald-800", neutral: "bg-sky-100 text-sky-700",
  gap: "bg-red-100 text-red-800", ok: "bg-emerald-100 text-emerald-800", unknown: "bg-sky-100 text-sky-700",
  acknowledged: "bg-amber-100 text-amber-800", accepted_risk: "bg-purple-100 text-purple-700", false_positive: "bg-sky-100 text-sky-700",
  critical: "bg-red-100 text-red-800", high: "bg-orange-100 text-orange-700", medium: "bg-amber-100 text-amber-800", low: "bg-sky-100 text-sky-700",
  internet: "bg-red-100 text-red-800", internal: "bg-sky-100 text-sky-700",
};
export function StatusBadge({ s }: { s: string }) {
  return <span className={`inline-flex rounded-md border border-white/5 px-2 py-0.5 text-xs font-semibold uppercase tracking-wide ${STATUS[s] ?? "bg-slate-100 text-slate-500"}`}>{s.replace("_", " ")}</span>;
}

export function Card({ title, action, children, className = "" }: { title?: ReactNode; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`panel rounded-2xl border border-slate-200/70 bg-white/95 shadow-sm transition-shadow duration-300 hover:shadow-xl ${className}`}>
      {title && (
        <header className="flex items-center justify-between gap-3 border-b border-slate-200/60 px-5 py-3.5">
          <h2 className="font-display text-sm font-semibold text-slate-900">{title}</h2>{action}
        </header>
      )}
      <div className="p-5">{children}</div>
    </section>
  );
}

type BtnProps = { children: ReactNode; onClick?: () => void; variant?: "primary" | "secondary" | "danger" | "ghost";
  disabled?: boolean; busy?: boolean; type?: "button" | "submit"; title?: string; className?: string };
export function Button({ children, onClick, variant = "primary", disabled, busy, type = "button", title, className = "" }: BtnProps) {
  const v = {
    primary: "btn-bronze",
    secondary: "bg-slate-100/60 text-slate-800 border border-slate-200/70 hover:bg-slate-100 hover:border-slate-300",
    danger: "bg-red-100/50 text-red-800 border border-red-200/60 hover:bg-red-100",
    ghost: "text-slate-500 hover:bg-slate-100/60",
  }[variant];
  return (
    <button type={type} title={title} onClick={onClick} disabled={disabled || busy}
      className={`inline-flex min-h-9 items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-all duration-200 active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-60 ${v} ${className}`}>
      {busy && <Loader2 className="h-4 w-4 animate-spin" />}{children}
    </button>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return <div className="flex items-center justify-center gap-2 py-16 text-sm text-slate-500"><Loader2 className="h-5 w-5 animate-spin" />{label}…</div>;
}

/* Skeleton loading blocks */
export function Skeleton({ rows = 3, className = "" }: { rows?: number; className?: string }) {
  return (
    <div className={`space-y-3 ${className}`} aria-hidden="true">
      {Array.from({ length: rows }).map((_, i) => <div key={i} className="skeleton h-4" style={{ width: `${92 - i * 9}%` }} />)}
    </div>
  );
}

export function Empty({ icon, title, children }: { icon: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="anim-rise flex flex-col items-center gap-3 py-14 text-center">
      <div className="rounded-2xl border border-brand-200/40 bg-brand-100/40 p-4 text-brand-600">{icon}</div>
      <p className="font-display font-semibold text-slate-900">{title}</p>
      {children && <div className="max-w-md text-sm leading-relaxed text-slate-500">{children}</div>}
    </div>
  );
}

export function ErrorBox({ error }: { error: string | null }) {
  if (!error) return null;
  return (
    <div role="alert" className="anim-scale flex items-start gap-2.5 rounded-lg border border-red-200/60 bg-red-100/50 px-4 py-3 text-sm text-red-800">
      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />{error}
    </div>
  );
}

export function Toast({ message, tone = "success", onClose }: { message: string; tone?: "success" | "info"; onClose?: () => void }) {
  useEffect(() => { if (onClose) { const t = setTimeout(onClose, 7000); return () => clearTimeout(t); } }, [message, onClose]);
  const c = tone === "success"
    ? "border-emerald-200/60 bg-emerald-100/60 text-emerald-800"
    : "border-amber-200/60 bg-amber-100/60 text-amber-800";
  return (
    <div role="status" className={`anim-scale fixed bottom-6 right-6 z-50 flex max-w-md items-start gap-3 rounded-xl border px-4 py-3 text-sm shadow-2xl backdrop-blur ${c}`}>
      <span className="flex-1">{message}</span>
      {onClose && <button aria-label="Dismiss" onClick={onClose} className="opacity-60 hover:opacity-100"><X className="h-4 w-4" /></button>}
    </div>
  );
}

export function Drawer({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode }) {
  useEffect(() => {
    if (open) document.body.style.overflow = "hidden";
    else document.body.style.overflow = "";
    return () => { document.body.style.overflow = ""; };
  }, [open]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-40 flex justify-end">
      <button aria-label="Close panel" className="anim-fade absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={onClose} />
      <aside className="anim-rise relative z-10 flex h-full w-full max-w-3xl flex-col border-l border-slate-200/50 bg-white shadow-2xl"
        style={{ animation: "rise-in 0.4s cubic-bezier(0.22,0.8,0.36,1)" }}>
        <header className="flex items-start justify-between gap-4 border-b border-slate-200/60 px-6 py-4">
          <div className="min-w-0">{title}</div>
          <button aria-label="Close" onClick={onClose} className="rounded-lg p-2 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900"><X className="h-5 w-5" /></button>
        </header>
        <div className="flex-1 overflow-y-auto px-6 py-5" style={{ animation: "rise-in 0.5s cubic-bezier(0.22,0.8,0.36,1) 0.08s both" }}>{children}</div>
      </aside>
    </div>
  );
}

export function Modal({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: string; children: ReactNode }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <button aria-label="Close dialog" className="anim-fade absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={onClose} />
      <div role="dialog" aria-modal="true" className="anim-scale relative z-10 max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-2xl border border-slate-200/60 bg-white shadow-2xl">
        <header className="flex items-center justify-between border-b border-slate-200/60 px-6 py-4">
          <h2 className="font-display text-lg font-semibold text-slate-900">{title}</h2>
          <button aria-label="Close" onClick={onClose} className="rounded-lg p-2 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900"><X className="h-5 w-5" /></button>
        </header>
        <div className="px-6 py-5">{children}</div>
      </div>
    </div>
  );
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block">
      <span className="mb-1 block text-sm font-medium text-slate-700">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-slate-500">{hint}</span>}
    </label>
  );
}
export const selectCls = "rounded-lg border border-slate-200 bg-slate-50 text-slate-900 px-3 py-2 text-sm shadow-sm transition-colors focus:border-brand-400 focus:outline-none focus:ring-2 focus:ring-brand-200/40";
export const inputCls = "w-full rounded-lg border border-slate-200 bg-slate-50 text-slate-900 placeholder:text-slate-500 px-3 py-2 text-sm shadow-sm transition-colors focus:border-brand-400 focus:outline-none focus:ring-2 focus:ring-brand-200/40";

export const fmtDate = (s?: string | null) => (s ? s.replace("T", " ").slice(0, 16) : "—");

export function riskColor(score: number) {
  return score >= 80 ? "text-red-700" : score >= 60 ? "text-orange-700" : score >= 40 ? "text-amber-700" : "text-emerald-700";
}

/* Landing page reveal-on-scroll helper */
export function useReveal() {
  useEffect(() => {
    const els = document.querySelectorAll(".reveal");
    const io = new IntersectionObserver((entries) => entries.forEach((e) => {
      if (e.isIntersecting) { e.target.classList.add("is-visible"); io.unobserve(e.target); }
    }), { threshold: 0.12 });
    els.forEach((el) => io.observe(el));
    return () => io.disconnect();
  });
}
