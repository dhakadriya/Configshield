import {
  Activity, ChevronRight, FileText, GitCompare, LayoutDashboard, ListChecks,
  LogOut, Menu, Moon, PanelLeftClose, PanelLeftOpen, Server, ShieldAlert,
  ShieldCheck, Sliders, Sun,
} from "lucide-react";
import { useEffect, useState, type ComponentType } from "react";
import { api, auth, setUnauthorizedHandler } from "./api";
import { useTheme } from "./theme";
import ActivityPage from "./pages/Activity";
import AssetsPage from "./pages/Assets";
import CompliancePage from "./pages/Compliance";
import DriftPage from "./pages/Drift";
import FindingsPage from "./pages/Findings";
import Landing, { Logo } from "./pages/Landing";
import Login from "./pages/Login";
import Overview from "./pages/Overview";
import PoliciesPage from "./pages/Policies";
import ReportsPage from "./pages/Reports";

type IconType = ComponentType<{ className?: string; style?: React.CSSProperties }>;
interface NavItem { id: string; label: string; icon: IconType; group: string; desc: string }

const NAV: NavItem[] = [
  { id: "overview", label: "Dashboard", icon: LayoutDashboard, group: "Overview", desc: "Security posture at a glance" },
  { id: "assets", label: "Scan Infrastructure", icon: Server, group: "Security Assessment", desc: "Registered assets and assessment runs" },
  { id: "findings", label: "Findings", icon: ShieldAlert, group: "Security Assessment", desc: "Evidence-backed misconfigurations" },
  { id: "compliance", label: "Compliance", icon: ListChecks, group: "Security Assessment", desc: "NIST · CIS · OWASP control mapping" },
  { id: "drift", label: "Drift Detection", icon: GitCompare, group: "Configuration Management", desc: "What changed between scans" },
  { id: "policies", label: "Security Policies", icon: Sliders, group: "Configuration Management", desc: "The YAML rule catalogue" },
  { id: "reports", label: "Audit Reports", icon: FileText, group: "Reports", desc: "PDF, HTML and JSON exports" },
  { id: "activity", label: "Scan History & Audit", icon: Activity, group: "Reports", desc: "Every action, from CLI and UI" },
];
type Page = (typeof NAV)[number]["id"];

const GROUPS = [...new Set(NAV.map((n) => n.group))];
const PAGE_META: Record<string, { title: string; subtitle: string }> = {
  overview: { title: "Dashboard", subtitle: "Latest assessment results across every registered asset" },
  assets: { title: "Scan Infrastructure", subtitle: "Only registered, authorized assets are ever assessed" },
  findings: { title: "Findings", subtitle: "Every finding is backed by collected evidence and a policy reference" },
  compliance: { title: "Compliance", subtitle: "Latest check results grouped by control. Context for audits, not a certification." },
  drift: { title: "Drift Detection", subtitle: "What changed between two scans, and whether it made things better or worse" },
  policies: { title: "Security Policies", subtitle: "Every rule loaded from the YAML policy packs" },
  reports: { title: "Audit Reports", subtitle: "Evidence-backed assessment reports with remediation, drift and compliance mapping" },
  activity: { title: "Scan History & Audit", subtitle: "Every scan, verification, report and sign-in" },
};

function readHash(): { page: Page | "landing"; param?: string } {
  const [p, param] = window.location.hash.replace(/^#\/?/, "").split("/");
  if (!p || p === "home" || p === "landing") return { page: "landing" };
  return { page: (NAV.some((n) => n.id === p) ? p : "overview") as Page, param };
}
export function go(page: Page, param?: string | number) {
  window.location.hash = `/${page}${param !== undefined ? `/${param}` : ""}`;
}

export default function App() {
  const [user, setUser] = useState<string | null>(null);
  const [version, setVersion] = useState("");
  const [checking, setChecking] = useState(!!auth.token);
  const [route, setRoute] = useState(readHash());
  const [collapsed, setCollapsed] = useState(false);
  const [mobileNav, setMobileNav] = useState(false);
  const { theme, toggle } = useTheme();

  useEffect(() => {
    setUnauthorizedHandler(() => setUser(null));
    const onHash = () => { setRoute(readHash()); setMobileNav(false); };
    window.addEventListener("hashchange", onHash);
    if (auth.token) {
      api.me().then((m) => { setUser(m.username); setVersion(m.version); }).catch(() => auth.set(null)).finally(() => setChecking(false));
    }
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  if (checking) return null;

  if (route.page === "landing")
    return <Landing authed={!!user} onOpenDashboard={() => { window.location.hash = "/overview"; }} />;
  if (!user) return <Login onLogin={(u) => { setUser(u); api.me().then((m) => setVersion(m.version)); }} />;

  const pages: Record<Page, JSX.Element> = {
    overview: <Overview />, assets: <AssetsPage />, findings: <FindingsPage openId={route.param ? Number(route.param) : undefined} />,
    drift: <DriftPage assetId={route.param ? Number(route.param) : undefined} />, policies: <PoliciesPage />,
    compliance: <CompliancePage />, reports: <ReportsPage />, activity: <ActivityPage />,
  };
  const page = (route.page === "landing" ? "overview" : route.page) as Page;
  const meta = PAGE_META[page];
  const group = NAV.find((n) => n.id === page)?.group ?? "";

  return (
    <div className="flex min-h-screen" style={{ backgroundColor: "var(--cs-body-bg)" }}>
      {/* -------------------------------------------------- sidebar (desktop) */}
      <nav aria-label="Main"
        className={`sticky top-0 hidden h-screen shrink-0 flex-col border-r border-slate-200/40 sidebar-bg transition-[width] duration-300 ease-in-out md:flex ${collapsed ? "w-[76px]" : "w-64"}`}>
        <div className="flex h-16 items-center gap-3 border-b border-slate-200/40 px-4">
          <a href="#/overview" aria-label="ConfigShield dashboard" className="shrink-0"><Logo size={22} /></a>
          {!collapsed && (
            <div className="min-w-0 anim-fade">
              <div className="font-display text-base font-semibold leading-none text-slate-900">Config<span className="text-brand-600">Shield</span></div>
              <div className="mt-1 truncate font-mono text-[10px] text-slate-500">{version ? `v${version}` : "dashboard"}</div>
            </div>
          )}
        </div>
        <div className="flex-1 overflow-y-auto px-3 py-4">
          {GROUPS.map((g) => (
            <div key={g} className="mb-5">
              {!collapsed && <p className="mb-1.5 px-3 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-400">{g}</p>}
              <ul className="space-y-0.5">
                {NAV.filter((n) => n.group === g).map(({ id, label, icon: Icon }) => {
                  const active = page === id;
                  return (
                    <li key={id}>
                      <a href={`#/${id}`} aria-current={active ? "page" : undefined} title={collapsed ? label : undefined}
                        className={`group relative flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-all duration-200
                          ${active ? "bg-brand-100/60 text-slate-900" : "text-slate-500 hover:bg-white/5 hover:text-slate-900"}
                          ${collapsed ? "justify-center" : ""}`}>
                        {active && <span className="absolute left-0 top-1/2 h-5 w-[3px] -translate-y-1/2 rounded-r-full bg-brand-600" />}
                        <Icon className={`h-[18px] w-[18px] shrink-0 transition-colors ${active ? "text-brand-600" : "text-slate-400 group-hover:text-slate-700"}`} />
                        {!collapsed && <span className="truncate">{label}</span>}
                      </a>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </div>
        <div className="border-t border-slate-200/40 p-3">
          <button onClick={() => setCollapsed(!collapsed)}
            className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-800 ${collapsed ? "justify-center" : ""}`}>
            {collapsed ? <PanelLeftOpen className="h-4 w-4" /> : <><PanelLeftClose className="h-4 w-4" />Collapse</>}
          </button>
        </div>
      </nav>

      {/* -------------------------------------------------- sidebar (mobile) */}
      {mobileNav && (
        <div className="fixed inset-0 z-50 md:hidden">
          <button aria-label="Close navigation" className="anim-fade absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={() => setMobileNav(false)} />
          <nav className="anim-rise absolute inset-y-0 left-0 flex w-72 max-w-[85%] flex-col border-r border-slate-200/40 sidebar-bg shadow-2xl">
            <div className="flex h-16 items-center gap-3 border-b border-slate-200/40 px-4">
              <Logo size={22} />
              <div className="font-display text-base font-semibold text-slate-900">Config<span className="text-brand-600">Shield</span></div>
            </div>
            <div className="flex-1 overflow-y-auto px-3 py-4">
              {GROUPS.map((g) => (
                <div key={g} className="mb-5">
                  <p className="mb-1.5 px-3 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-400">{g}</p>
                  <ul className="space-y-0.5">
                    {NAV.filter((n) => n.group === g).map(({ id, label, icon: Icon }) => (
                      <li key={id}>
                        <a href={`#/${id}`} aria-current={page === id ? "page" : undefined}
                          className={`flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors
                            ${page === id ? "bg-brand-100/60 text-slate-900" : "text-slate-500 hover:bg-white/5 hover:text-slate-900"}`}>
                          <Icon className="h-[18px] w-[18px] shrink-0" />{label}
                        </a>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          </nav>
        </div>
      )}

      {/* -------------------------------------------------- main column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* top bar */}
        <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b border-slate-200/40 topbar-bg px-4 backdrop-blur-xl md:px-6">
          <button aria-label="Open navigation" className="rounded-lg p-2 text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-800 md:hidden" onClick={() => setMobileNav(true)}>
            <Menu className="h-5 w-5" />
          </button>
          <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-2 text-sm">
            <ShieldCheck className="h-4 w-4 shrink-0 text-brand-600" />
            <span className="text-slate-500">{group}</span>
            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-400" />
            <span className="truncate font-medium text-slate-800">{meta?.title}</span>
          </nav>
          <div className="ml-auto flex items-center gap-2">
            <span className="hidden rounded-full border border-slate-200/50 px-3 py-1 font-mono text-[11px] text-slate-500 sm:block">{version ? `v${version}` : ""}</span>
            {/* Theme toggle */}
            <button
              onClick={toggle}
              aria-label={theme === "dark" ? "Switch to Warm Light theme" : "Switch to Dark theme"}
              title={theme === "dark" ? "Switch to Warm Light theme" : "Switch to Dark theme"}
              className="rounded-lg p-2 text-slate-500 transition-colors hover:bg-slate-100/60 hover:text-slate-800"
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            <div className="flex items-center gap-2.5 rounded-xl border border-slate-200/40 bg-white/40 px-3 py-1.5">
              <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-brand-300 to-brand-500 text-xs font-bold text-black/70">{user?.[0]?.toUpperCase()}</span>
              <div className="hidden sm:block">
                <div className="text-xs font-semibold leading-tight text-slate-800">{user}</div>
                <div className="text-[10px] leading-tight text-slate-500">local operator</div>
              </div>
              <button onClick={() => { auth.set(null); setUser(null); window.location.hash = "/"; }} aria-label="Sign out" title="Sign out"
                className="rounded-lg p-1.5 text-slate-500 transition-colors hover:bg-slate-100/70 hover:text-red-700"><LogOut className="h-4 w-4" /></button>
            </div>
          </div>
        </header>

        {/* workspace */}
        <main className="min-w-0 flex-1 px-4 py-6 md:px-8 md:py-8" key={page}>
          <div className="anim-rise mx-auto max-w-7xl">
            <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
              <div>
                <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900">{meta?.title}</h1>
                {meta?.subtitle && <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-slate-500">{meta.subtitle}</p>}
              </div>
              <a href="#/" className="inline-flex items-center gap-1.5 text-xs text-slate-500 transition-colors hover:text-brand-600">
                ← Landing page
              </a>
            </div>
            {pages[page]}
          </div>
        </main>
      </div>
    </div>
  );
}

/* The shell renders page titles — pages use this for their action rows */
export function PageHeader({ actions }: { title?: string; subtitle?: string; actions?: React.ReactNode }) {
  if (!actions) return null;
  return <div className="mb-6 flex flex-wrap justify-end gap-2">{actions}</div>;
}
