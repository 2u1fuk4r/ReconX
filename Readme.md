# ReconX v10

Reconnaissance and attack-surface assessment for authorized bug-bounty and penetration-testing engagements.

One command takes a domain to a report: subdomains, live hosts, URL corpus, parameters, technology, ports, security posture (headers, cookies, TLS, SPF/DMARC) and passive threat intelligence. Active tests (OWASP ZAP active scan with automatic login, XSS, templates, JS analysis, API discovery, open redirect, CORS, takeover, cloud buckets) run from the report's Scan Center against the same session. Every stage is checkpointed and resumable.

<p align="center"><img src="docs/screens/v10-summary.png" alt="Executive summary" width="100%"></p>

## Authorized use only

Run ReconX only against targets you are explicitly authorized to test: a bug-bounty program scope or written permission for a penetration test. Starting a scan is your statement that you have that authorization. Use `--exclude` to keep out-of-scope assets out of every stage.

## What v10 adds

| Area | Change |
|---|---|
| Scope | `--scope` / `--exclude` rules (host, `*.domain`, `host/path`, CIDR, `re:` regex). Out-of-scope hosts and URLs are dropped before any stage touches them; the rules are saved in the session, so `--resume` and Scan Center runs keep them. |
| Security posture (stage 16) | HSTS, CSP, clickjacking protection, nosniff, referrer policy, version disclosure, cookie flags, HTTP-to-HTTPS redirect, TLS certificate trust and expiry, TLS 1.0/1.1, SPF and DMARC. |
| Threat intelligence (stage 17) | Shodan InternetDB (ports, CVEs, tags), Team Cymru ASN, AlienVault OTX, urlscan.io history, RDAP registration and expiry; VirusTotal and URLhaus with a key. |
| ZAP active scan (stage 18) | OWASP ZAP headless through its Automation Framework: spider, passive and active rules (SQL injection, XSS, path traversal, command injection, SSRF and more) over the ReconX corpus, limited to the session scope. With credentials, ZAP finds the login form, signs in through headless Firefox and scans the pages behind it. Alerts land in Findings with CWE, OWASP category and ZAP's solution text. |
| Report | Formal light theme (dark optional), executive summary, CWE and OWASP Top 10 classification and remediation on every finding, triage (status and analyst note per finding), print/PDF layout with detailed findings, no external fonts. |
| Exports | `findings.json`, `findings.csv` and `report.md` in every session; the report's Export menu produces the same files with triage applied. |
| CLI | `--report` rebuilds a session's report without scanning; `--fail-on SEVERITY` sets exit code 3 for CI; `--version`. |
| Accuracy | Plain words and identifiers next to key-like names are no longer reported as JS secrets; unclassified secret candidates are informational instead of LOW. |

## Report

The report opens on the dashboard. **Executive Summary** is the cover page of the printed report: scope, scan window, risk rating, key findings, recommended actions, coverage and methodology. **Findings** holds every issue in one list, filterable by severity, type, triage status and text.

<p align="center"><img src="docs/screens/v10-findings.png" alt="Findings with the detail panel" width="100%"></p>

Selecting a finding opens the detail panel: location, proof of concept, classification, evidence, remediation and triage. Status (Open, Confirmed, False positive, Risk accepted, Fixed) and notes are stored per session in the browser and go into the exports and the printed report; false positives are left out of the Markdown export and the PDF.

<p align="center"><img src="docs/screens/v10-posture.png" alt="Security posture" width="100%"></p>

**Print / Save as PDF** prints the executive summary followed by one card per finding. The other sections (site map, threat map, hosts, URLs, parameters, JS, API, technology, scan results, AI analysis) are working views for the tester.

## Pipeline

| # | Stage | Tools / action | Runs |
|---|---|---|---|
| 1 | Initial reconnaissance | whois, whatweb, wafw00f, nmap, HTTP probe | recon |
| 2 | Subdomain enumeration | subfinder, assetfinder, findomain, crt.sh | recon |
| 3 | Host validation | httpx (status, title, tech, IP, CDN), dnsx | recon |
| 4 | URL discovery | gau, katana, dead-URL pruning | recon |
| 5 | URL categorisation | reflection, XSS targets, parameters | recon |
| 6 | XSS testing | dalfox, headless alert confirmation, blind XSS | Scan Center |
| 7 | Template scan | nuclei templates and DAST pass | Scan Center |
| 8 | Authenticated crawl | katana behind a login session | recon, with credentials |
| 9 | Parameter discovery | arjun | recon |
| 10 | JS analysis | endpoints and graded secrets | Scan Center |
| 11 | Technology priority | risk-ranked technology per host | recon |
| 12 | Extra checks | CORS, subdomain takeover, cloud buckets | Scan Center |
| 13 | API discovery | GraphQL, Swagger, OpenAPI | Scan Center |
| 14 | Network | naabu, nmap service detection | recon |
| 15 | Open redirect | canary-verified redirects | Scan Center |
| 16 | Security posture | headers, cookies, TLS, SPF/DMARC | recon |
| 17 | Threat intelligence | InternetDB, Cymru, OTX, urlscan, RDAP, VirusTotal, URLhaus | recon |
| 18 | ZAP active scan | OWASP ZAP spider, passive and active rules, browser login | Scan Center |

## Installation

```bash
git clone https://github.com/2u1fuk4r/ReconX
cd ReconX
sudo bash install.sh
python3 -m pip install --break-system-packages -r requirements.txt
python3 reconX.py --doctor
```

`--doctor` lists every external tool, Python package, API key and path, the stage each missing item affects, and exits 1 when something critical is missing. It also writes a default `config.yaml` (git-ignored; it holds API keys).

Optional: OWASP ZAP for stage 18 (`sudo apt install zaproxy firefox-esr`; `install.sh` tries this). ReconX finds `zaproxy` on PATH or `/usr/share/zaproxy/zap.sh`; set `zap.path` otherwise.

Optional: headless XSS confirmation needs Selenium and a system Chromium (`pip install selenium`, `apt install chromium chromium-driver`).

## Usage

```bash
# Full recon pass, no prompts
python3 reconX.py -d example.com --auto

# Keep assets out of scope (repeatable; a value that is a file is read as a rule file)
python3 reconX.py -d example.com --auto --exclude '*.corp.example.com' --exclude example.com/logout

# Add in-scope assets beyond the target and its subdomains
python3 reconX.py -d example.com --scope scope.txt

# Time budget, then resume
python3 reconX.py -d example.com --auto --max-time 90
python3 reconX.py -d example.com --auto --resume

# Single URL or URL list
python3 reconX.py --single https://app.example.com/
python3 reconX.py -U targets.txt

# Specific stages
python3 reconX.py -d example.com -s 16 17

# Rebuild the report and exports of the latest session, fail the CI job on high or critical
python3 reconX.py --report -d example.com --fail-on high

# Authenticated scanning
python3 reconX.py -d example.com --login-url https://example.com/login \
  --login-user me@example.com --login-pass 'secret' --login-success-indicator Logout
python3 reconX.py -d example.com --cookie 'session=abc; csrf=xyz'
python3 reconX.py -d example.com -r captured_login.txt
```

Exit codes: `0` success, `1` `--doctor` found a critical gap, `2` usage or session error, `3` the `--fail-on` threshold was reached.

### ZAP active scan and authenticated testing

```bash
# Unauthenticated
python3 reconX.py --session-dir output/example.com_20260101_120000 --stage18

# ZAP finds the login form itself (crawled login URLs first, then /login, /signin, /wp-login.php ...)
python3 reconX.py --session-dir output/example.com_20260101_120000 --stage18 \
  --login-user me@example.com --login-pass 'secret'

# Login page known, or a session cookie instead of a login
python3 reconX.py -d example.com -s 18 --login-url https://example.com/account/login --login-user me --login-pass 'secret'
python3 reconX.py -d example.com -s 18 --cookie 'session=abc'
```

Without credentials on the command line, an interactive run asks for them before the scan (the password is not echoed). In the report, the ZAP card in Scan Center has a Credentials form for the same purpose.

ZAP opens the login page in headless Firefox, identifies the username and password fields, submits them, then detects the session token and a logged-in check on its own. The ZAP section reports whether sign-in worked and which of those steps succeeded; if it failed, the results cover only the unauthenticated surface.

Credentials reach ZAP only as environment variables of that run. They are not written to the plan, the session directory or the report, ZAP's temporary home (which holds the login request) is deleted afterwards, and the ZAP reports kept in `18_zap/` are masked. `checkpoints/state.json` stores the command line with `--login-pass` and `--cookie` values masked.

The active scan sends attack payloads and submits forms, so it can change data in the application. Run it only against targets you are authorized to test, preferably a test environment. Logout paths are excluded so the session stays valid. Header, cookie-flag and banner alerts are switched off in ZAP because stage 16 reports them. Low-confidence alerts are listed one severity lower, and alerts ZAP marks as false positives are dropped.

### Scope rules

```
example.com             this host only
*.example.com           example.com and every subdomain
example.com/logout      this host, paths starting with /logout
10.0.0.0/8              an IP or CIDR range
re:/wp-admin/           a regular expression on the full URL
```

The target and its subdomains are always in scope. Rules come from `config.yaml` (`scope.include`, `scope.exclude`) plus `--scope` / `--exclude`. Removed hosts are listed in `checkpoints/out_of_scope.txt`.

## Configuration

`config.yaml` is created on first run with every option at its default. The sections added in v10:

```yaml
api_keys:
  virustotal: ""     # env RECONX_VT_KEY
  otx: ""            # env RECONX_OTX_KEY      (optional)
  urlscan: ""        # env RECONX_URLSCAN_KEY  (optional)
  abusech: ""        # env RECONX_ABUSECH_KEY  (URLhaus)

scope:
  include: []
  exclude: []

posture:
  max_hosts: 60      # origins checked; 0 = all
  workers: 8
  legacy_tls: true   # probe TLS 1.0 / 1.1
  email: true        # SPF / DMARC

cti:
  enabled: true      # sends the domain and its public IPs to the sources above
  max_ips: 40

zap:
  path: ""           # empty = zaproxy on PATH or /usr/share/zaproxy/zap.sh
  max_minutes: 60    # active-scan time cap
  spider_minutes: 5
  ajax_spider: false # headless Firefox crawl for JavaScript-heavy applications
  strength: medium   # low | medium | high | insane
  threads_per_host: 4
  delay_ms: 0
  max_seed_urls: 300 # ReconX URLs handed to ZAP
```

Stage 17 sends the target domain and its public IP addresses to third-party intelligence services. Set `cti.enabled: false` where the engagement rules do not allow that.

On networks where public DNS is blocked but HTTPS works, ReconX starts the bundled DoH proxy (`reconx_dns.py`) automatically; disable with `RECONX_NO_DNS_FIX=1`.

## AI analysis

The report's AI Analysis panel sends a redacted summary of the session to Claude and returns ranked leads to verify. Nothing is sent until you press the button, and no key is stored in the report.

- Claude subscription: install Claude Code and run `claude auth login`.
- Anthropic API: `export ANTHROPIC_API_KEY=...` or `api_keys.anthropic` in `config.yaml`.

A finished scan opens the report through the local bridge. To reopen a session with the bridge later:

```bash
python3 reconx_ai.py serve output/example.com_20260101_120000
```

## Output

```
output/<target>_<timestamp>/
├── 01_recon/ … 15_open_redirect/   per-stage results
├── 16_posture/posture.json         headers, cookies, TLS, e-mail DNS
├── 17_cti/cti.json                 threat-intelligence lookups
├── 18_zap/                         ZAP plan, seed URLs, reports (credentials masked)
├── checkpoints/state.json          resume state
├── scope.json                      scope rules used by this session
├── report.html                     interactive report
├── report.md                       Markdown report
├── findings.json / findings.csv    machine-readable findings
├── SUMMARY.json                    stage summaries
└── DIFF.json                       delta against the previous scan
```

## Interrupting and resuming

Ctrl+C opens a menu: skip the stage, skip only the running tool, or stop, checkpoint and write the report. Without a terminal, SIGINT/SIGTERM stops and checkpoints. `--resume` skips stages recorded as done, reloads their results and continues; partial and failed stages run again.

A stage-by-stage lab run of the previous release is in [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md).

## License

MIT

## Author

Zulfukar Karabulut, security researcher and penetration tester (eWPTX, eCPPT, eCIR) · [linkedin.com/in/2u1fuk4r](https://linkedin.com/in/2u1fuk4r)
