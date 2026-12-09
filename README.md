# ConfigShield

**Evidence-driven infrastructure configuration risk & drift management.**

ConfigShield checks websites and Linux servers for security misconfigurations, such as SSH root login,
missing security headers, weak TLS, world-writable files and exposed `.git` folders. Every finding comes with
the evidence that proves it, a transparent risk score, CIS/NIST/OWASP references and a fix. ConfigShield also
tracks how a configuration drifts between scans and confirms each fix by rescanning.

It is a single Python package with two front ends that share one engine and one database:

* **`configshield` CLI**: scan, triage, verify and report from the terminal
* **`configshield dashboard`**: a built-in web dashboard (React) served locally by the same package

> Final-year major project · Department of CSIT, Acropolis Institute of Technology and Research, Indore
> Team: Riya Dhakad (0827CY231059), Kshitij Chitranshi (0827CY231036), Vaibhav Mishra (0827CY231074) · Guide: Prof. Nidhi Nigam

### What "evidence-driven" means

Every result is backed by proof collected from the target itself: the exact command or request that was run,
what it returned, the value found and the value expected. A check is TRUE (pass) or FALSE (fail) only from that
evidence, never from a guess; if the evidence cannot be collected, the check is **Unable to assess**, never passed.
The proof is shown next to every result in the CLI, the dashboard and the reports.

---

## Features

| | |
|---|---|
| **Asset registration** | Only explicitly registered (authorized) websites and Linux hosts are ever assessed |
| **Address check** | Wrong IP/web addresses are refused when an asset is added (format, DNS, reachability, SSH/HTTP response) |
| **History by address** | Scans and findings are linked to the address; removed assets are archived, and re-adding the same IP/URL reuses the old findings |
| **Misconfiguration tracking** | Status per finding (open, acknowledged, accepted risk, false positive, verified) and a timeline of every change |
| **Detailed CLI report** | `report NAME -f cli`: TRUE/FALSE for every check, with proof, risk and fix |
| **E-mail to client** | PDF report + summary by Gmail/SMTP, on request or automatically when something new or worse is found |
| **Website assessment** | HTTPS, HTTP→HTTPS redirect, TLS 1.0/1.1, certificate trust & expiry, 6 security headers, cookie flags, version disclosure, exposed `.git` / `.env` / `server-status` |
| **Linux assessment** | SSH daemon settings, UID-0 accounts, empty passwords, passwordless sudo, permissions on critical files, world-writable files, firewall, insecure services & packages, anonymous FTP, password policy, auditd, ASLR, IP forwarding |
| **Policy-based detection** | 41 YAML rules; add your own without touching code |
| **Evidence collection** | Raw command output / HTTP responses stored with every scan |
| **Pass / Fail / Unable to assess** | Missing permissions are reported honestly, never guessed |
| **Risk scoring** | `0.40·severity + 0.25·exposure + 0.20·asset importance + 0.15·evidence confidence`, with each factor shown |
| **Configuration drift** | Snapshot diff between any two scans, with each change marked worsened / improved |
| **Remediation verification** | `verify` re-collects evidence for one finding; regressions reopen it automatically |
| **Compliance mapping** | NIST SP 800-53, CIS Benchmark topics, OWASP ASVS |
| **AI-assisted explanation** | Optional LLM explains verified findings; built-in explanations work offline |
| **Reports** | PDF, HTML and JSON |
| **Dashboard** | Overview, assets, findings, drift timeline, compliance, reports, audit log; JWT login |
| **Audit log** | Every scan, verification, report and sign-in |

---

## Quick start

Requires Python 3.10+.

```bash
# from the project folder
pip install .                       # or: pip install -e ".[dev]" for development

configshield init                   # creates ~/.configshield, the database and the dashboard admin
```

### 1. Register assets you are authorized to assess

```bash
configshield asset add web https://example.com --importance high
configshield asset add linux 192.168.1.10 --user auditor --key ~/.ssh/id_ed25519 --sudo
configshield asset add linux localhost --local --exposure internal     # this machine, no SSH
configshield asset list
```

### 2. Scan

```bash
configshield scan --all
configshield findings                       # open findings, highest risk first
configshield finding 12                     # evidence, risk breakdown, mapping, fix
configshield explain 12                     # plain-language explanation
```

### 3. Fix, then verify

```bash
configshield verify 12                      # VERIFIED / STILL FAILING / unable to assess
```

### 4. Drift, compliance, reports

```bash
configshield drift web-01                   # last two scans (or --from 3 --to 9)
configshield compliance --framework nist
configshield report web-01 --format pdf     # or html / json, or --all
```

### 5. Dashboard

```bash
configshield dashboard                      # http://localhost:8080
```

---

## Try it without real servers: the test lab

**No Docker (fastest).** These are two local HTTPS sites:

```bash
python lab/labsite.py vulnerable --port 8443 --tls &
python lab/labsite.py hardened   --port 9443 --tls &
configshield asset add web https://127.0.0.1:8443 --name shop-web -y
configshield asset add web https://127.0.0.1:9443 --name portal-web -y
configshield scan --all
```

**With Docker.** This gives you vulnerable and hardened Ubuntu servers and nginx sites, all bound to 127.0.0.1:

```bash
docker compose -f lab/docker-compose.yml up -d --build
export LAB_PW=auditor123
configshield asset add linux 127.0.0.1 --name lin-vuln --port 2222 --user auditor --password-env LAB_PW --sudo -y
configshield asset add linux 127.0.0.1 --name lin-hard --port 2223 --user auditor --password-env LAB_PW --sudo -y
configshield asset add web http://127.0.0.1:8081  --name web-vuln -y
configshield asset add web https://localhost:8443 --name web-hard -y
configshield scan --all
```

**Prove all 41 rules.** `python lab/evaluate.py` scans five lab targets (vulnerable, HTTP-only and hardened
websites; vulnerable and hardened Linux hosts) and writes `lab/evaluation.json`: 98 checks, 53 true positives,
42 true negatives, 3 correct *unable to assess*, 0 false positives/negatives, and every rule seen both failing and passing.

To demonstrate drift and verification, change something inside a container (for example
`docker compose -f lab/docker-compose.yml exec linux-hardened sed -i 's/PermitRootLogin no/PermitRootLogin yes/' /etc/ssh/sshd_config.d/00-hardening.conf`),
run `configshield scan lin-hard` and then `configshield drift lin-hard`. Revert the change and run
`configshield verify <id>`.

> Containers have no systemd, so the firewall and auditd checks report as failed or unable to assess
> inside them. That is expected in the lab.

---

## Command reference

| Command | Purpose |
|---|---|
| `init` | Create config, database and dashboard admin (`--database-url` for PostgreSQL) |
| `asset add [--notify EMAIL] [--skip-check]` | Check the address, then register the asset (relinks old history of the same address) |
| `asset list [--archived]` | List assets |
| `asset remove NAME [--purge]` | Archive (default) or permanently delete |
| `asset notify NAME EMAIL\|--off` | Client e-mail for automatic reports |
| `scan NAME… / --all` | Collect → evaluate → score → snapshot → update findings |
| `findings [--asset] [--severity] [--status] [--json]` | List findings |
| `finding ID` | Full detail with evidence and tracking timeline |
| `status ID STATUS [--note]` | `acknowledged`, `accepted_risk`, `false_positive` or `open` |
| `track ASSET [--all]` | Misconfiguration tracking table |
| `explain ID [--refresh]` | AI or built-in explanation |
| `verify ID` | Re-check one finding after a fix |
| `drift ASSET [--from] [--to] [--json]` | Configuration changes between scans |
| `history ASSET` | Scan history |
| `compliance [--framework nist\|cis\|owasp]` | Results grouped by control |
| `report [ASSET\|--all] -f pdf\|html\|json\|cli [--email TO]` | Reports; `-f cli` is the detailed TRUE/FALSE report; `--email` sends the PDF |
| `email setup / test TO` | Configure Gmail/SMTP and send a test e-mail |
| `db` | Where data is stored, row counts, history per address |
| `policy list / show / validate / commands` | Rules, custom rule validation, Linux command allow-list |
| `user add NAME` | Dashboard users / password reset |
| `logs` | Audit log |
| `dashboard [--host] [--port]` | Start the web dashboard |

---

## How it works

```
Target ──► Collector ──► Facts + Evidence ──► Policy engine ──► Pass / Fail / Unable
 (web / linux)   (read-only)                      (YAML rules)          │
                                                                        ▼
        Dashboard ◄── FastAPI ◄── Database ◄── Findings + Risk score + Snapshot
           CLI  ◄──────────────────────┘          │               │
                                                  ▼               ▼
                                         AI explanation      Drift engine
                                         (optional)          Verification
```

```
configshield/
├── cli.py                 Typer + Rich command line
├── collectors/web.py      HTTP, TLS, certificate, cookies, sensitive paths
├── collectors/linux.py    allow-listed read-only commands over SSH (Paramiko) or locally
├── policies/rules/*.yaml  the rule packs
├── engine.py              deterministic evaluation (the only place verdicts are made)
├── risk.py                transparent weighted risk score
├── scanner.py             scan orchestration, finding lifecycle, verification
├── drift.py               snapshot comparison
├── explain.py             built-in or LLM explanations
├── reports.py + templates/report.html   HTML / PDF / JSON
├── models.py              SQLAlchemy models (SQLite default, PostgreSQL supported)
├── auth.py                PBKDF2 password hashes, JWT
├── api/app.py             REST API + serves the dashboard
└── dashboard/static/      built React app (source in frontend/)
```

### Risk score

| Factor | Weight | Values |
|---|---|---|
| Severity | 0.40 | critical 100 · high 75 · medium 50 · low 25 |
| Exposure | 0.25 | internet 100 · internal 55 (× 0.6 for local-only weaknesses) |
| Asset importance | 0.20 | critical 100 · high 75 · medium 50 · low 25 |
| Evidence confidence | 0.15 | rule confidence × 100 |

Levels: ≥ 80 critical · ≥ 60 high · ≥ 40 medium · else low.

### Writing a rule

```yaml
- id: LNX-SSH-001
  title: SSH root login must be disabled
  asset_type: linux                 # web | linux
  category: SSH server
  fact: linux.sshd.permitrootlogin  # produced by the collector
  operator: equals                  # equals, not_equals, in, not_in, present, absent, empty,
  expected: "no"                    # gte, lte, regex, not_regex, mode_at_most
  severity: high                    # critical | high | medium | low
  scope: network                    # network | local
  confidence: 1.0
  impact: ...
  attack: ...
  remediation: ...
  fix_commands: ["..."]
  references: {cis: "...", nist: "AC-6(2), AC-17"}
```

Put your own rules in a folder, check them with `configshield policy validate my-rules/`, and add the folder to
`extra_policy_dirs` in `~/.configshield/config.yaml`. A rule with the same `id` overrides the built-in one.

---

## Safety by design

* **Authorization first.** Only registered assets are scanned, and registering one requires explicit confirmation.
* **Read-only.** Linux checks run only the commands listed by `configshield policy commands`. No user
  input is ever placed inside a command, and nothing on the target is changed.
* **No stored secrets.** Only an SSH key *path* or the *name* of an environment variable is saved.
* **Honest results.** If evidence can't be collected (for example `/etc/shadow` without sudo), the check is
  *Unable to assess*, not Pass.
* **AI explains, never decides.** The LLM gets only the verified finding (no hostnames, IPs or raw
  evidence), and its output is escaped before display.
* **Local dashboard.** It binds to 127.0.0.1 by default and requires a JWT login.

---

## Configuration

`~/.configshield/config.yaml` (or `$CONFIGSHIELD_HOME/config.yaml`):

```yaml
database_url: ""                       # empty = SQLite; or postgresql+psycopg://user:pw@host/db
jwt_secret: <generated>
extra_policy_dirs: []
llm:
  provider: none                       # none | openai-compatible
  base_url: https://api.openai.com/v1  # also works with Groq, OpenRouter, or Ollama (http://localhost:11434/v1)
  model: gpt-4o-mini
  api_key_env: CONFIGSHIELD_LLM_API_KEY  # the key is read from this environment variable
```

**E-mail (Gmail):** create an app password (Google account → Security → 2-Step Verification → App passwords), then

```bash
configshield email setup --user you@gmail.com
export CONFIGSHIELD_SMTP_PASSWORD="xxxx xxxx xxxx xxxx"     # Windows: setx CONFIGSHIELD_SMTP_PASSWORD "..."
configshield email test client@example.com
```

The password is only read from the environment variable, never stored.

**Lab extras:** `CONFIGSHIELD_HTTP_PORT` overrides the port used for the HTTP→HTTPS redirect check, and
`SSL_CERT_FILE` can point at the lab CA so the hardened lab site has a trusted certificate.

**PostgreSQL:** run `pip install ".[postgres]"`, then `configshield init --database-url postgresql+psycopg://…`,
or use `docker compose up -d --build`, which starts ConfigShield and PostgreSQL together.

---

## Development

```bash
pip install -e ".[dev]"
pytest                                  # 48 tests: engine, Linux parsing, live HTTPS lab sites, drift, verify, API, addresses, tracking, e-mail

cd frontend
npm install
npm run dev                             # dashboard dev server, proxies /api to configshield dashboard on :8080
npm run build                           # writes the production build into configshield/dashboard/static
```

Tech stack: Python · Typer · Rich · SQLAlchemy · Paramiko · Requests · FastAPI · PyJWT · Jinja2 · xhtml2pdf ·
React · TypeScript · Tailwind CSS · Recharts · SQLite / PostgreSQL · Docker.

## Limitations and future scope

The current scope covers websites and Linux hosts. The architecture is modular, so a new collector plus a
YAML rule pack adds a new platform. Planned extensions include Windows, AWS/Azure/GCP, Kubernetes, Docker,
Terraform, databases and CI/CD checks, along with scheduled scans and email/Slack alerts. Compliance mappings
give context for audits; they do not certify compliance.
