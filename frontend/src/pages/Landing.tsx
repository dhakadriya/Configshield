import {
  Activity, ArrowRight, BookOpenCheck, FileText, GitCompare, Globe, Layers,
  ListChecks, Menu, Moon, Radar, ScanSearch, Server, ShieldCheck, SlidersHorizontal, Sun, Terminal, X,
} from "lucide-react";
import { useEffect, useState } from "react";
import { useReveal } from "../components/ui";
import { useTheme } from "../theme";

/* ---------------------------------------------------------------- logo */

export function Logo({ size = 36 }: { size?: number }) {
  return (
    <span className="inline-flex items-center justify-center rounded-xl border border-brand-200/60 bg-gradient-to-br from-brand-300 to-brand-500 p-2 shadow-lg shadow-brand-500/10"
      style={{ width: size + 16, height: size + 16 }}>
      <ShieldCheck className="text-black/70" style={{ width: size * 0.55, height: size * 0.55, color: "#E9DDC9" }} />
    </span>
  );
}

/* ---------------------------------------------------------------- hero visual */

const NODES = [
  { x: 20, y: 24, r: 7, d: 0 },
  { x: 46, y: 14, r: 5, d: 1.2 },
  { x: 74, y: 30, r: 9, d: 0.6 },
  { x: 32, y: 58, r: 6, d: 0.9 },
  { x: 62, y: 66, r: 8, d: 0.3 },
  { x: 88, y: 62, r: 5, d: 1.6 },
  { x: 12, y: 74, r: 4, d: 1.1 },
  { x: 52, y: 88, r: 6, d: 0.5 },
];
const LINKS: [number, number][] = [[0, 1], [1, 2], [0, 3], [3, 4], [4, 2], [4, 5], [3, 6], [4, 7], [2, 5]];

function HeroVisual() {
  return (
    <div className="relative" aria-hidden="true">
      <div className="absolute -inset-10 rounded-full bg-brand-500/10 blur-3xl" />
      <svg viewBox="0 0 100 110" className="relative w-full max-w-md drop-shadow-[0_0_25px_rgba(169,130,90,0.25)]">
        <defs>
          <radialGradient id="ng" cx="50%" cy="40%">
            <stop offset="0%" stopColor="#C3A078" stopOpacity="0.14" />
            <stop offset="100%" stopColor="#C3A078" stopOpacity="0" />
          </radialGradient>
        </defs>
        <rect x="2" y="4" width="96" height="102" rx="10" fill="url(#ng)" stroke="#42372E" strokeWidth="0.6" />
        {LINKS.map(([a, b], i) => (
          <line key={i} x1={NODES[a].x} y1={NODES[a].y} x2={NODES[b].x} y2={NODES[b].y}
            stroke="#A9825A" strokeOpacity="0.55" strokeWidth="0.35" className="net-line" style={{ animationDelay: `${0.3 + i * 0.22}s` }} />
        ))}
        {NODES.map((n, i) => (
          <g key={i} style={{ animation: `pulse-node 3.2s ease-in-out ${n.d}s infinite` }}>
            <circle cx={n.x} cy={n.y} r={n.r} fill="#211C18" stroke={i % 3 === 0 ? "#C3A078" : "#8F6C45"} strokeWidth="0.7" />
            <circle cx={n.x} cy={n.y} r="1.4" fill={i % 3 === 0 ? "#C3A078" : "#A9825A"} />
          </g>
        ))}
        {/* floating evidence chips */}
        <g style={{ animation: "drift-a 5s ease-in-out infinite" }}>
          <rect x="10" y="12" rx="2.5" width="30" height="8" fill="#2B2520" stroke="#42372E" strokeWidth="0.4" />
          <text x="12.5" y="17.4" fontSize="3.1" fill="#D4AF5E" fontFamily="monospace">PASS · WEB-TLS-001</text>
        </g>
        <g style={{ animation: "drift-b 6s ease-in-out infinite" }}>
          <rect x="60" y="80" rx="2.5" width="33" height="8" fill="#2B2520" stroke="#42372E" strokeWidth="0.4" />
          <text x="62.5" y="85.4" fontSize="3.1" fill="#C4574F" fontFamily="monospace">FAIL · SSH-014</text>
        </g>
        <g style={{ animation: "drift-a 7s ease-in-out infinite" }}>
          <rect x="66" y="6" rx="2.5" width="26" height="8" fill="#2B2520" stroke="#42372E" strokeWidth="0.4" />
          <text x="68.5" y="11.4" fontSize="3.1" fill="#A6CBB0" fontFamily="monospace">risk 72 · high</text>
        </g>
      </svg>
    </div>
  );
}

/* ---------------------------------------------------------------- data */

const WORKFLOW = [
  { icon: Radar, title: "Infrastructure Discovery", text: "Register authorized websites and Linux hosts, verified by a live address check." },
  { icon: ScanSearch, title: "Evidence Collection", text: "Read-only collectors gather TLS, headers, SSH, sudoers and system configuration facts." },
  { icon: ListChecks, title: "Policy-Based Assessment", text: "Every collected fact is tested against versioned YAML policy rules." },
  { icon: SlidersHorizontal, title: "Risk Prioritization", text: "Severity, exposure, asset importance and evidence confidence produce a weighted score." },
  { icon: GitCompare, title: "Drift Detection", text: "Consecutive scans are compared fact-by-fact to find what changed and when." },
  { icon: BookOpenCheck, title: "Remediation Verification", text: "Re-run the check on fresh evidence to confirm a fix — nothing is marked closed by hand." },
];

const CAPABILITIES = [
  { icon: Terminal, title: "Linux Infrastructure Assessment", text: "SSH or local, read-only checks with optional sudo: SSH daemon settings, sudoers policy, password aging, kernel parameters, update state.", planned: false },
  { icon: Globe, title: "Web Security Configuration", text: "HTTPS enforcement, TLS protocol and cipher strength, certificate validity, security headers and cookie flags.", planned: false },
  { icon: ScanSearch, title: "Evidence-Based Findings", text: "Every result stores the raw evidence it came from — an excerpt you can inspect, not just a verdict.", planned: false },
  { icon: ListChecks, title: "Policy-Based Evaluation", text: "Rules live in readable YAML packs, each with impact, attack path, remediation and compliance references.", planned: false },
  { icon: Activity, title: "Risk Prioritization", text: "A transparent, weighted score (severity × exposure × importance × confidence) — no black-box ranking.", planned: false },
  { icon: GitCompare, title: "Configuration Drift Detection", text: "Fact-level diffs between scans show the before/after and the security effect of each change.", planned: false },
  { icon: BookOpenCheck, title: "Remediation Guidance", text: "Actionable fix commands per finding, plus one-click rescan to verify the fix actually worked.", planned: false },
  { icon: FileText, title: "Security Audit Reporting", text: "PDF, HTML and JSON reports with findings, evidence, drift and compliance mapping — by CLI, API or e-mail.", planned: false },
];

const ARCH = [
  { icon: Terminal, label: "CLI (configshield)", note: "scan · report · user · asset", tier: 0 },
  { icon: Layers, label: "Dashboard UI (FastAPI static)", note: "this web application", tier: 0 },
  { icon: Server, label: "Collectors", note: "web (TLS/headers) · linux (SSH/sudo)", tier: 1 },
  { icon: ListChecks, label: "Policy Engine", note: "YAML rule packs · expected values", tier: 1 },
  { icon: ScanSearch, label: "Evidence Store", note: "raw excerpts per check", tier: 1 },
  { icon: Activity, label: "Risk Analysis", note: "weighted scoring · drift diff", tier: 2 },
  { icon: FileText, label: "Reports & Dashboard", note: "PDF/HTML/JSON · charts", tier: 2 },
];

/* ---------------------------------------------------------------- page */

export default function Landing({ onOpenDashboard, authed }: { onOpenDashboard: () => void; authed: boolean }) {
  useReveal();
  const [open, setOpen] = useState(false);
  const { theme, toggle } = useTheme();
  useEffect(() => () => { window.scrollTo(0, 0); }, []);
  const scrollTo = (id: string) => {
    document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
    setOpen(false);
  };
  const links = [
    ["Home", "top"], ["Platform", "platform"], ["Capabilities", "capabilities"],
    ["Architecture", "architecture"], ["About", "about"],
  ] as const;

  return (
    <div className="landing min-h-screen text-slate-900" id="top" style={{ backgroundColor: "var(--cs-body-bg)" }}>
      {/* ---------------------------------------------------------- nav */}
      <nav className="fixed inset-x-0 top-0 z-40 border-b border-white/5 bg-black/70 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-5">
          <a href="#/" onClick={(e) => { e.preventDefault(); scrollTo("top"); window.history.replaceState(null, "", "#/"); }} className="flex items-center gap-3">
            <Logo size={26} />
            <span className="font-display text-lg font-semibold tracking-tight">Config<span className="text-brand-600">Shield</span></span>
          </a>
          <div className="hidden items-center gap-7 md:flex">
            {links.map(([label, id]) => (
              <button key={label} onClick={() => scrollTo(id)} className="text-sm text-slate-500 transition-colors hover:text-slate-900">{label}</button>
            ))}
            <button onClick={onOpenDashboard}
              className="btn-bronze inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm transition-all active:scale-[0.98]">
              {authed ? "Open Dashboard" : "Sign In"}<ArrowRight className="h-4 w-4" />
            </button>
            <button
              onClick={toggle}
              aria-label={theme === "dark" ? "Switch to Warm Light theme" : "Switch to Dark theme"}
              title={theme === "dark" ? "Switch to Warm Light theme" : "Switch to Dark theme"}
              className="rounded-lg p-2 text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-800"
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
          <button aria-label="Menu" className="rounded-lg p-2 text-slate-500 md:hidden" onClick={() => setOpen(!open)}>
            {open ? <X className="h-6 w-6" /> : <Menu className="h-6 w-6" />}
          </button>
        </div>
        {open && (
          <div className="anim-fade space-y-1 border-t border-white/5 px-5 py-4 md:hidden">
            {links.map(([label, id]) => (
              <button key={label} onClick={() => scrollTo(id)} className="block w-full rounded-lg px-3 py-2.5 text-left text-sm text-slate-500 hover:bg-white/5 hover:text-slate-900">{label}</button>
            ))}
            <button onClick={onOpenDashboard} className="btn-bronze mt-2 w-full rounded-lg px-4 py-2.5 text-sm">{authed ? "Open Dashboard" : "Sign In"}</button>
          </div>
        )}
      </nav>

      {/* ---------------------------------------------------------- hero */}
      <header className="relative overflow-hidden pt-16">
        <div className="pointer-events-none absolute inset-0"
          style={{ background: "radial-gradient(1000px 480px at 75% 0%, rgba(169,130,90,0.13), transparent 60%), radial-gradient(700px 420px at 8% 85%, rgba(169,130,90,0.07), transparent 55%)" }} />
        <div className="mx-auto grid max-w-6xl items-center gap-14 px-5 pb-24 pt-20 md:grid-cols-2 md:pt-28">
          <div className="stagger">
            <p className="mb-4 inline-flex items-center gap-2 rounded-full border border-brand-200/50 bg-brand-100/30 px-3.5 py-1.5 text-xs font-medium tracking-wide text-brand-600">
              <span className="relative flex h-2 w-2"><span className="absolute h-2 w-2 animate-ping rounded-full bg-brand-500 opacity-60" /><span className="h-2 w-2 rounded-full bg-brand-500" /></span>
              Evidence-driven infrastructure security
            </p>
            <h1 className="font-display text-4xl font-semibold leading-[1.12] tracking-tight md:text-6xl">
              Know your infrastructure.<br />
              <span className="bg-gradient-to-r from-brand-700 via-brand-600 to-brand-400 bg-clip-text text-transparent">Before attackers do.</span>
            </h1>
            <p className="mt-6 max-w-lg text-base leading-relaxed text-slate-500 md:text-lg">
              An evidence-driven infrastructure security platform designed to identify misconfigurations,
              assess security risks, detect configuration drift, and help teams verify remediation.
            </p>
            <div className="mt-9 flex flex-wrap gap-3">
              <a href="#/" onClick={(e) => { e.preventDefault(); scrollTo("platform"); }} className="btn-bronze inline-flex items-center gap-2 rounded-lg px-5 py-3 text-sm transition-all hover:-translate-y-0.5">
                Explore the Platform<span className="h-4 w-4"><ArrowRight className="h-4 w-4" /></span>
              </a>
              <button onClick={onOpenDashboard}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-300/60 bg-white/5 px-5 py-3 text-sm font-medium text-slate-800 backdrop-blur transition-all hover:-translate-y-0.5 hover:border-brand-400/60 hover:text-slate-900">
                <ShieldCheck className="h-4 w-4 text-brand-600" />Open Dashboard
              </button>
            </div>
            <dl className="mt-12 grid max-w-md grid-cols-3 gap-4 border-t border-slate-200/40 pt-6 text-sm">
              {[["Policy rules", "41"], ["Frameworks", "NIST · CIS · OWASP"], ["Report formats", "PDF · HTML · JSON"]].map(([k, v]) => (
                <div key={k}><dt className="text-slate-500">{k}</dt><dd className="mt-1 font-display font-semibold text-slate-900">{v}</dd></div>
              ))}
            </dl>
          </div>
          <div className="anim-rise hidden justify-center md:flex" style={{ animationDelay: "0.25s" }}>
            <HeroVisual />
          </div>
        </div>
      </header>

      {/* ---------------------------------------------------------- platform workflow */}
      <section id="platform" className="border-t border-slate-200/30 py-24">
        <div className="mx-auto max-w-6xl px-5">
          <div className="reveal mx-auto max-w-2xl text-center">
            <p className="text-xs font-semibold uppercase tracking-[0.2em] text-brand-600">The platform</p>
            <h2 className="mt-3 font-display text-3xl font-semibold tracking-tight md:text-4xl">From configuration drift to verified security.</h2>
            <p className="mt-4 text-slate-500">One continuous loop: discover, collect, assess, prioritize, compare, verify.</p>
          </div>
          <ol className="mt-14 grid gap-4 sm:grid-cols-2 lg:grid-cols-6 lg:gap-3">
            {WORKFLOW.map((s, i) => (
              <li key={s.title} className="reveal panel group relative rounded-xl border border-slate-200/60 bg-white/95 p-4 transition-all hover:-translate-y-1 hover:border-brand-300/50"
                style={{ transitionDelay: `${i * 60}ms` }}>
                <span className="absolute right-3 top-3 font-mono text-xs text-slate-400">{String(i + 1).padStart(2, "0")}</span>
                <s.icon className="h-6 w-6 text-brand-600 transition-transform duration-300 group-hover:scale-110" />
                <h3 className="mt-3 text-sm font-semibold leading-snug text-slate-900">{s.title}</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-500">{s.text}</p>
                {i < WORKFLOW.length - 1 && (
                  <ArrowRight className="absolute -right-2.5 top-1/2 hidden h-4 w-4 -translate-y-1/2 text-brand-500/50 lg:block" aria-hidden="true" />
                )}
              </li>
            ))}
          </ol>
        </div>
      </section>

      {/* ---------------------------------------------------------- capabilities */}
      <section id="capabilities" className="border-t border-slate-200/30 py-24">
        <div className="mx-auto max-w-6xl px-5">
          <div className="reveal mx-auto max-w-2xl text-center">
            <p className="text-xs font-semibold uppercase tracking-[0.2em] text-brand-600">Capabilities</p>
            <h2 className="mt-3 font-display text-3xl font-semibold tracking-tight md:text-4xl">Everything is backed by evidence.</h2>
            <p className="mt-4 text-slate-500">All capabilities below are implemented in this repository and available today.</p>
          </div>
          <div className="mt-14 grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
            {CAPABILITIES.map((c) => (
              <article key={c.title} className="reveal panel group rounded-2xl border border-slate-200/60 bg-white/95 p-5 transition-all duration-300 hover:-translate-y-1 hover:border-brand-300/50 hover:shadow-xl">
                <div className="inline-flex rounded-xl border border-brand-200/50 bg-brand-100/40 p-2.5 text-brand-600 transition-transform duration-300 group-hover:scale-110">
                  <c.icon className="h-5 w-5" />
                </div>
                <h3 className="mt-4 font-display text-base font-semibold text-slate-900">{c.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-500">{c.text}</p>
                <span className="mt-4 inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />Available now
                </span>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* ---------------------------------------------------------- architecture */}
      <section id="architecture" className="border-t border-slate-200/30 py-24">
        <div className="mx-auto max-w-6xl px-5">
          <div className="reveal mx-auto max-w-2xl text-center">
            <p className="text-xs font-semibold uppercase tracking-[0.2em] text-brand-600">Architecture</p>
            <h2 className="mt-3 font-display text-3xl font-semibold tracking-tight md:text-4xl">How ConfigShield works.</h2>
            <p className="mt-4 text-slate-500">The actual components of this repository — no invented integrations.</p>
          </div>
          <div className="mt-14 grid gap-6 lg:grid-cols-[1fr_auto_1fr] lg:items-center">
            <div className="space-y-3">
              {[...ARCH].filter((a) => a.tier === 0).map((a) => <ArchCard key={a.label} {...a} />)}
            </div>
            <div className="mx-auto flex max-w-xs items-center justify-center text-brand-500 lg:mx-0" aria-hidden="true">
              <svg viewBox="0 0 60 40" className="w-24 rotate-90 lg:rotate-0 lg:w-32">
                <path d="M2 20 H58" stroke="#A9825A" strokeWidth="1.2" className="net-line" />
                <path d="M50 14 L58 20 L50 26" fill="none" stroke="#A9825A" strokeWidth="1.2" />
              </svg>
            </div>
            <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-1">
              {[...ARCH].filter((a) => a.tier === 1).map((a) => <ArchCard key={a.label} {...a} />)}
            </div>
          </div>
          <div className="mx-auto mt-6 max-w-3xl">
            {[...ARCH].filter((a) => a.tier === 2).map((a) => (
              <div key={a.label} className="reveal flex items-center justify-center">
                <ArchCard {...a} className="w-full" />
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ---------------------------------------------------------- about */}
      <section id="about" className="border-t border-slate-200/30 py-24">
        <div className="mx-auto grid max-w-6xl gap-10 px-5 md:grid-cols-2">
          <div className="reveal">
            <p className="text-xs font-semibold uppercase tracking-[0.2em] text-brand-600">About</p>
            <h2 className="mt-3 font-display text-3xl font-semibold tracking-tight">Built for defenders who need proof.</h2>
            <p className="mt-4 leading-relaxed text-slate-500">
              ConfigShield is a local-first security assessment platform. It scans only assets you explicitly
              register and attest you are authorized to assess, stores the evidence behind every finding,
              and never claims a problem is fixed until a fresh scan proves it.
            </p>
            <ul className="mt-6 space-y-2.5 text-sm text-slate-500">
              {["Read-only collection — no configuration is modified by scanning",
                "Every finding links a rule, observed value, expected value and evidence excerpt",
                "CLI and dashboard share one engine, one database, one audit log",
                "Authorization is attested per asset before any assessment runs"].map((t) => (
                <li key={t} className="flex gap-2.5"><ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-brand-600" />{t}</li>
              ))}
            </ul>
          </div>
          <div className="reveal panel rounded-2xl border border-slate-200/60 bg-white/95 p-6">
            <h3 className="font-display font-semibold text-slate-900">Run it locally</h3>
            <p className="mt-1.5 text-sm text-slate-500">The dashboard ships with the Python package.</p>
            <pre className="mt-4 overflow-x-auto rounded-xl border border-slate-200/60 bg-black/80 p-4 font-mono text-xs leading-relaxed text-slate-500"><code>pip install -e .
configshield user add admin
configshield dashboard   # serves this UI</code></pre>
            <p className="mt-3 font-mono text-xs text-slate-500">configshield scan · configshield report --format pdf</p>
          </div>
        </div>
      </section>

      {/* ---------------------------------------------------------- CTA */}
      <section className="relative overflow-hidden border-t border-slate-200/30 py-24">
        <div className="pointer-events-none absolute inset-0" style={{ background: "radial-gradient(640px 300px at 50% 55%, rgba(169,130,90,0.16), transparent 70%)" }} />
        <div className="reveal relative mx-auto max-w-3xl px-5 text-center">
          <h2 className="font-display text-3xl font-semibold tracking-tight md:text-5xl">Build visibility.<br />Reduce configuration risk.</h2>
          <p className="mx-auto mt-5 max-w-xl text-slate-500">
            Register an asset, run the first assessment, and watch every finding carry its own evidence.
          </p>
          <button onClick={onOpenDashboard}
            className="btn-bronze mt-9 inline-flex items-center gap-2 rounded-xl px-7 py-3.5 text-base transition-all hover:-translate-y-0.5">
            Explore ConfigShield<ArrowRight className="h-5 w-5" />
          </button>
        </div>
      </section>

      {/* ---------------------------------------------------------- footer */}
      <footer className="border-t border-slate-200/30 bg-[#1B1916] py-12">
        <div className="mx-auto grid max-w-6xl gap-8 px-5 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <div className="flex items-center gap-2.5"><Logo size={20} />
              <span className="font-display font-semibold">Config<span className="text-brand-600">Shield</span></span></div>
            <p className="mt-3 max-w-xs text-sm leading-relaxed text-slate-500">
              Evidence-driven infrastructure security assessment for websites and Linux servers.
            </p>
          </div>
          <div>
            <h3 className="text-sm font-semibold text-slate-800">Platform</h3>
            <ul className="mt-3 space-y-2 text-sm text-slate-500">
              {links.slice(1).map(([l, id]) => <li key={l}><button onClick={() => scrollTo(id)} className="transition-colors hover:text-slate-900">{l}</button></li>)}
            </ul>
          </div>
          <div>
            <h3 className="text-sm font-semibold text-slate-800">Resources</h3>
            <ul className="mt-3 space-y-2 text-sm text-slate-500">
              <li><a href="#/compliance" className="transition-colors hover:text-slate-900">Compliance mapping</a></li>
              <li><a href="#/policies" className="transition-colors hover:text-slate-900">Policy catalogue</a></li>
              <li><a href="#/activity" className="transition-colors hover:text-slate-900">Audit log</a></li>
            </ul>
          </div>
          <div>
            <h3 className="text-sm font-semibold text-slate-800">Status</h3>
            <ul className="mt-3 space-y-2 text-sm text-slate-500">
              <li>Local deployment</li><li>Read-only collectors</li><li>Self-hosted data</li>
            </ul>
          </div>
        </div>
        <div className="mx-auto mt-10 flex max-w-6xl flex-wrap items-center justify-between gap-3 border-t border-slate-200/30 px-5 pt-6 text-xs text-slate-500">
          <span>© {new Date().getFullYear()} ConfigShield · Security assessment platform</span>
          <span className="font-mono">only assess what you are authorized to assess</span>
        </div>
      </footer>
    </div>
  );
}

function ArchCard({ icon: Icon, label, note, className = "" }: { icon: typeof Server; label: string; note: string; className?: string }) {
  return (
    <div className={`panel flex items-center gap-3.5 rounded-xl border border-slate-200/60 bg-white/95 px-4 py-3.5 transition-all hover:border-brand-300/50 ${className}`}>
      <span className="inline-flex rounded-lg border border-brand-200/50 bg-brand-100/40 p-2 text-brand-600"><Icon className="h-4.5 w-4.5" style={{ width: 18, height: 18 }} /></span>
      <span><span className="block text-sm font-semibold text-slate-900">{label}</span><span className="block text-xs text-slate-500">{note}</span></span>
    </div>
  );
}
