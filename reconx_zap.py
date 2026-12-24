"""OWASP ZAP active scan for ReconX (stage 18).

ZAP runs headless through its Automation Framework: ReconX writes a plan,
starts `zap.sh -cmd -autorun plan.yaml` and reads the JSON report back.

    plan     context from the ReconX scope (include/exclude regexes, logout
             paths excluded), the ReconX URL corpus as seed, spider, optional
             AJAX spider, passive scan, active scan, reports
    login    browser-based authentication (ZAP authhelper): ZAP opens the
             login page in headless Firefox, finds the username and password
             fields itself, submits, and detects session handling and the
             logged-in check automatically
    secrets  credentials and cookies reach ZAP only through environment
             variables referenced from the plan (${RECONX_ZAP_USER} ...);
             they are never written to the plan or the session directory

Header, cookie-flag and server-banner alerts are switched off in ZAP because
stage 16 owns those checks; ZAP reports them per page, which would bury the
active-scan results under duplicates.
"""
import json
import os
import re
import shutil
import socket
from pathlib import Path
from urllib.parse import urljoin, urlparse

ZAP_PATHS = ("/usr/share/zaproxy/zap.sh", "/opt/zaproxy/zap.sh", "/usr/local/zaproxy/zap.sh",
             "/opt/ZAP/zap.sh", "/Applications/ZAP.app/Contents/Java/zap.sh")

ENV_USER, ENV_PASS, ENV_COOKIE = "RECONX_ZAP_USER", "RECONX_ZAP_PASS", "RECONX_ZAP_COOKIE"

# Passive rules owned by stage 16 (security posture): CSP missing, anti-
# clickjacking, nosniff, HSTS, Server and X-Powered-By banners, cookie flags.
POSTURE_OWNED = (10038, 10020, 10021, 10035, 10036, 10037, 10010, 10011, 10054)

# authhelper diagnostics (login request, session token, verification URL):
# they describe how ZAP logged in, not a weakness, and echo the username.
AUTH_DIAGNOSTICS = ("10111", "10112", "10113")

LOGOUT_RX = r".*(?:log-?out|sign-?out|log-?off|exit\.php|/session/destroy).*"

LOGIN_PATHS = ("/login", "/signin", "/sign-in", "/user/login", "/users/sign_in", "/account/login",
               "/auth/login", "/admin/login", "/wp-login.php", "/login.php", "/admin")
LOGIN_HINT = re.compile(r"log-?in|sign-?in|auth|account|session|admin", re.I)
PASSWORD_INPUT = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.I)

_SEV = {3: "high", 2: "medium", 1: "low", 0: "info"}
_DOWN = {"high": "medium", "medium": "low", "low": "info", "info": "info"}
_CONF = {0: "false positive", 1: "low", 2: "medium", 3: "high", 4: "confirmed"}


def find_zap(configured: str = "") -> str:
    """Path of zap.sh / zaproxy, or "" when ZAP is not installed."""
    for cand in (configured, os.environ.get("RECONX_ZAP", "")):
        cand = os.path.expanduser(str(cand or "").strip())
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    for name in ("zaproxy", "zap.sh"):
        hit = shutil.which(name)
        if hit:
            return hit
    for cand in ZAP_PATHS:
        if os.path.isfile(cand):
            return cand
    return ""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def find_login_page(candidates, origins, http_get, max_probe: int = 15) -> tuple:
    """First URL that serves a password field: crawled login-looking URLs
    first, then common login paths on each origin. -> (url, probed)."""
    order, seen = [], set()
    for u in list(candidates or ()):
        u = u.split("#", 1)[0]
        if u and LOGIN_HINT.search(urlparse(u).path) and u not in seen:
            seen.add(u)
            order.append(u)
    for o in origins or ():
        base = o.rstrip("/") + "/"
        for path in LOGIN_PATHS:
            u = urljoin(base, path.lstrip("/"))
            if u not in seen:
                seen.add(u)
                order.append(u)
    probed = 0
    for u in order[:max_probe]:
        probed += 1
        try:
            r = http_get(u)
        except Exception:
            continue
        if r is None or getattr(r, "status_code", 0) >= 400:
            continue
        if PASSWORD_INPUT.search(getattr(r, "text", "") or ""):
            return str(getattr(r, "url", "") or u), probed
    return "", probed


def build_plan(start_urls, include, exclude, report_dir, seed_file="", login_url="",
               use_cookie=False, cookie_url_rx="", spider_minutes=5, ajax=False,
               max_minutes=60, strength="medium", threads=4, delay_ms=0) -> dict:
    """The Automation Framework plan as a dict (written as JSON, which ZAP
    reads as YAML). Credentials appear only as ${ENV} references."""
    authed = bool(login_url)
    context = {"name": "reconx", "urls": list(start_urls),
               "includePaths": list(include), "excludePaths": list(exclude) + [LOGOUT_RX]}
    if authed:
        context["authentication"] = {
            "method": "browser",
            "parameters": {"loginPageUrl": login_url, "loginPageWait": 5,
                           "browserId": "firefox-headless", "steps": []},
            "verification": {"method": "autodetect"}}
        context["sessionManagement"] = {"method": "autodetect"}
        context["users"] = [{"name": "reconx-user", "credentials": {
            "username": "${%s}" % ENV_USER, "password": "${%s}" % ENV_PASS}}]
    user = {"user": "reconx-user"} if authed else {}
    jobs = [{"type": "passiveScan-config", "parameters": {"maxAlertsPerRule": 10, "scanOnlyInScope": True},
             "rules": [{"id": i, "threshold": "off"} for i in POSTURE_OWNED]}]
    if use_cookie:
        jobs.append({"type": "replacer", "rules": [{
            "description": "ReconX session cookie", "url": cookie_url_rx, "matchType": "req_header",
            "matchString": "Cookie", "matchRegex": False,
            "replacementString": "${%s}" % ENV_COOKIE, "tokenProcessing": False}]})
    if seed_file:
        jobs.append({"type": "import", "parameters": {"type": "url", "fileName": seed_file}})
    jobs.append({"type": "spider", "parameters": {"context": "reconx", **user, "url": start_urls[0],
                                                  "maxDuration": int(spider_minutes)}})
    if ajax:
        jobs.append({"type": "spiderAjax", "parameters": {
            "context": "reconx", **user, "url": start_urls[0], "maxDuration": int(spider_minutes),
            "browserId": "firefox-headless"}})
    jobs.append({"type": "passiveScan-wait", "parameters": {"maxDuration": 5}})
    jobs.append({"type": "activeScan", "parameters": {
        "context": "reconx", **user, "maxScanDurationInMins": int(max_minutes),
        "maxRuleDurationInMins": max(5, int(max_minutes) // 6), "threadPerHost": int(threads),
        "delayInMs": int(delay_ms)},
        "policyDefinition": {"defaultStrength": strength, "defaultThreshold": "medium"}})
    jobs.append({"type": "report", "parameters": {
        "template": "traditional-json", "reportDir": str(report_dir), "reportFile": "zap_report.json"}})
    if authed:
        login_origin = "{0.scheme}://{0.netloc}".format(urlparse(login_url))
        jobs.append({"type": "report", "parameters": {
            "template": "auth-report-json", "reportDir": str(report_dir), "reportFile": "zap_auth.json"},
            "sites": [login_origin], "sections": ["summary", "statistics"]})
    return {"env": {"contexts": [context],
                    "parameters": {"failOnError": False, "failOnWarning": False, "progressToStdout": True}},
            "jobs": jobs}


def command(zap_path: str, plan_path: str, home: str, port: int) -> list:
    """-silent stops update checks and other unsolicited outbound calls."""
    return [zap_path, "-cmd", "-silent", "-dir", home, "-port", str(port), "-autorun", plan_path]


def _text(html_fragment: str) -> str:
    t = re.sub(r"<\s*br\s*/?>|</p>", "\n", html_fragment or "", flags=re.I)
    t = re.sub(r"<[^>]+>", "", t)
    for a, b in (("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"'), ("&#39;", "'"), ("&amp;", "&")):
        t = t.replace(a, b)
    return re.sub(r"\n{3,}", "\n\n", t).strip()


def _int(v, default=0) -> int:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def parse_report(path) -> list:
    """traditional-json -> one record per (rule, parameter). False positives
    are dropped; low-confidence alerts drop one severity level."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return []
    groups = {}
    for site in data.get("site") or []:
        for a in site.get("alerts") or []:
            conf = _int(a.get("confidence"), 2)
            if conf == 0 or str(a.get("pluginid")) in AUTH_DIAGNOSTICS:
                continue
            sev = _SEV.get(_int(a.get("riskcode")), "info")
            if conf == 1:
                sev = _DOWN[sev]
            for inst in a.get("instances") or [{}]:
                param = inst.get("param") or ""
                key = (str(a.get("pluginid")), param, a.get("name") or a.get("alert") or "")
                g = groups.get(key)
                if g is None:
                    g = groups[key] = {
                        "plugin_id": str(a.get("pluginid") or ""), "name": key[2], "severity": sev,
                        "confidence": _CONF.get(conf, "medium"), "param": param,
                        "cwe": _int(a.get("cweid"), -1), "wasc": _int(a.get("wascid"), -1),
                        "description": _text(a.get("desc")), "solution": _text(a.get("solution")),
                        "reference": _text(a.get("reference")), "other": _text(a.get("otherinfo")),
                        "instances": []}
                if len(g["instances"]) < 25:
                    g["instances"].append({k: (inst.get(k) or "")[:2000] for k in
                                           ("uri", "method", "param", "attack", "evidence", "otherinfo")})
                g["count"] = g.get("count", 0) + 1
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return sorted(groups.values(), key=lambda g: (order[g["severity"]], g["name"], g["param"]))


def redact_file(path, secrets) -> None:
    """Mask credential values in a report ZAP wrote (plain and URL-encoded)."""
    from urllib.parse import quote, quote_plus
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for sec in secrets:
        if sec and len(sec) >= 3:
            for form in {sec, quote(sec, safe=""), quote_plus(sec), json.dumps(sec)[1:-1]}:
                text = text.replace(form, "***")
    p.write_text(text, encoding="utf-8")


def parse_auth_report(path) -> dict:
    """auth-report-json summary -> {"ok": bool|None, "checks": {key: bool}}."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {"ok": None, "checks": {}}
    checks = {}
    for item in data.get("summaryItems") or data.get("summary") or []:
        if isinstance(item, dict) and item.get("key"):
            checks[item["key"].replace("auth.summary.", "")] = bool(item.get("passed"))
    return {"ok": checks.get("auth"), "checks": checks}


def self_test() -> int:
    bad = []
    plan = build_plan(["https://a.example/"], ["https?://a\\.example.*"], [], "/tmp/r",
                      seed_file="/tmp/s.txt", login_url="https://a.example/login",
                      use_cookie=True, cookie_url_rx="https?://a\\.example.*", ajax=True)
    blob = json.dumps(plan)
    if "${RECONX_ZAP_PASS}" not in blob or "${RECONX_ZAP_COOKIE}" not in blob:
        bad.append("credentials not referenced through env vars")
    kinds = [j["type"] for j in plan["jobs"]]
    if kinds != ["passiveScan-config", "replacer", "import", "spider", "spiderAjax",
                 "passiveScan-wait", "activeScan", "report", "report"]:
        bad.append(f"job order {kinds}")
    if not re.fullmatch(LOGOUT_RX, "https://a.example/account/logout?x=1"):
        bad.append("logout regex")
    if "authentication" in json.dumps(build_plan(["https://a/"], [], [], "/tmp")):
        bad.append("authentication block without credentials")

    class R:
        def __init__(self, url, code, text):
            self.url, self.status_code, self.text = url, code, text
    pages = {"https://a.example/account/signin": R("https://a.example/account/signin", 200,
                                                   '<form><input name=u><input type="password" name=p></form>')}
    got, _ = find_login_page(["https://a.example/about", "https://a.example/account/signin"],
                             ["https://a.example"], lambda u: pages.get(u, R(u, 404, "")))
    if got != "https://a.example/account/signin":
        bad.append(f"login page {got!r}")

    sample = {"site": [{"alerts": [
        {"pluginid": "40018", "name": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89",
         "desc": "<p>SQL injection may be possible.</p>", "solution": "<p>Use prepared statements.</p>",
         "instances": [{"uri": "https://a/item?id=1", "method": "GET", "param": "id", "attack": "1'"},
                       {"uri": "https://a/list?id=2", "method": "GET", "param": "id", "attack": "2'"}]},
        {"pluginid": "10202", "name": "Absence of Anti-CSRF Tokens", "riskcode": "2", "confidence": "1",
         "cweid": "352", "instances": [{"uri": "https://a/login", "method": "GET"}]},
        {"pluginid": "10111", "name": "Authentication Request Identified", "riskcode": "0",
         "confidence": "2", "instances": [{"otherinfo": "userValue=alice"}]},
        {"pluginid": "10000", "name": "Noise", "riskcode": "3", "confidence": "0", "instances": [{}]}]}]}
    tmp = Path(os.environ.get("TMPDIR", "/tmp")) / f"reconx_zap_selftest_{os.getpid()}.json"
    tmp.write_text(json.dumps(sample), encoding="utf-8")
    try:
        res = parse_report(tmp)
    finally:
        tmp.unlink(missing_ok=True)
    if [(r["name"], r["severity"], r.get("count")) for r in res] != [
            ("SQL Injection", "high", 2), ("Absence of Anti-CSRF Tokens", "low", 1)]:
        bad.append(f"parse {[(r['name'], r['severity'], r.get('count')) for r in res]}")
    if res and res[0]["description"] != "SQL injection may be possible.":
        bad.append("html stripped")
    for b in bad:
        print("FAIL", b)
    print("zap self-test:", "OK" if not bad else f"{len(bad)} failure(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(self_test())
