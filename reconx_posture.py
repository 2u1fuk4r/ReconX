"""Passive security-posture checks for ReconX (stage 16).

Three groups, each a plain read of what the target already serves:

  headers  one GET per live origin: HSTS, CSP, clickjacking protection,
           nosniff, referrer policy, version disclosure, cookie flags and
           whether plain HTTP is redirected to HTTPS
  tls      one handshake per HTTPS host: certificate validity and expiry,
           and whether TLS 1.0 / 1.1 are still accepted
  email    DNS only: SPF and DMARC for the apex domain

Nothing is sent that a browser would not send. Each issue carries an id from
CHECKS, so the report can group the same weakness across hosts and show one
remediation for it.
"""

from __future__ import annotations

import re
import socket
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlparse

# id: (severity, title, CWE, OWASP Top 10:2021, remediation)
CHECKS = {
    "hsts_missing": ("low", "Strict-Transport-Security header missing", "CWE-319",
                     "A05 Security Misconfiguration",
                     "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS "
                     "response, then consider HSTS preload."),
    "hsts_weak": ("info", "HSTS max-age shorter than 180 days", "CWE-319",
                  "A05 Security Misconfiguration",
                  "Raise max-age to at least 15552000 (180 days); 31536000 is the common value."),
    "csp_missing": ("low", "Content-Security-Policy header missing", "CWE-693",
                    "A05 Security Misconfiguration",
                    "Define a Content-Security-Policy that limits script sources (start with "
                    "default-src 'self'; object-src 'none'; base-uri 'self') and tighten it per page."),
    "csp_weak": ("info", "Content-Security-Policy allows inline or wildcard scripts", "CWE-693",
                 "A05 Security Misconfiguration",
                 "Remove 'unsafe-inline', 'unsafe-eval' and * from script-src; use nonces or hashes "
                 "for the inline scripts the page needs."),
    "clickjacking": ("low", "No clickjacking protection (X-Frame-Options / frame-ancestors)", "CWE-1021",
                     "A05 Security Misconfiguration",
                     "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY / "
                     "SAMEORIGIN for older browsers)."),
    "nosniff_missing": ("info", "X-Content-Type-Options: nosniff missing", "CWE-693",
                        "A05 Security Misconfiguration",
                        "Send X-Content-Type-Options: nosniff on every response."),
    "referrer_missing": ("info", "Referrer-Policy header missing", "CWE-200",
                         "A05 Security Misconfiguration",
                         "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter)."),
    "version_disclosure": ("info", "Server software version disclosed in headers", "CWE-200",
                           "A05 Security Misconfiguration",
                           "Remove version numbers from Server, X-Powered-By, X-AspNet-Version and "
                           "X-AspNetMvc-Version headers."),
    "http_no_redirect": ("low", "Plain HTTP served without redirect to HTTPS", "CWE-319",
                         "A02 Cryptographic Failures",
                         "Answer every http:// request with a 301 to the https:// URL, and enable HSTS."),
    "https_unavailable": ("low", "Host is reachable over plain HTTP only", "CWE-319",
                          "A02 Cryptographic Failures",
                          "Serve the host over HTTPS with a valid certificate and redirect HTTP to it."),
    "cookie_secure": ("low", "Cookie set over HTTPS without the Secure flag", "CWE-614",
                      "A05 Security Misconfiguration",
                      "Add the Secure attribute to every cookie set by an HTTPS site."),
    "cookie_httponly": ("low", "Session-like cookie without the HttpOnly flag", "CWE-1004",
                        "A05 Security Misconfiguration",
                        "Add HttpOnly to session and authentication cookies so scripts cannot read them."),
    "cookie_samesite": ("info", "Cookie without a SameSite attribute", "CWE-1275",
                        "A01 Broken Access Control",
                        "Set SameSite=Lax (or Strict) on cookies; use SameSite=None only with Secure "
                        "and only where a cross-site flow needs it."),
    "tls_invalid_cert": ("medium", "TLS certificate is not trusted", "CWE-295",
                         "A02 Cryptographic Failures",
                         "Install a certificate from a public CA that covers the host name, with the "
                         "full intermediate chain, and renew it before it expires."),
    "tls_expiring": ("low", "TLS certificate expires within 30 days", "CWE-298",
                     "A02 Cryptographic Failures",
                     "Renew the certificate now and automate renewal (ACME / certbot or the CA's API)."),
    "tls_legacy": ("low", "Legacy TLS protocol accepted (TLS 1.0 / 1.1)", "CWE-327",
                   "A02 Cryptographic Failures",
                   "Disable TLS 1.0 and TLS 1.1 on the server; keep TLS 1.2 and TLS 1.3."),
    "spf_missing": ("low", "No SPF record", "CWE-290", "A05 Security Misconfiguration",
                    "Publish a TXT record v=spf1 listing the senders the domain uses and ending in -all "
                    "(v=spf1 -all for a domain that sends no mail)."),
    "spf_permissive": ("medium", "SPF record allows any sender (+all / ?all)", "CWE-290",
                       "A05 Security Misconfiguration",
                       "Replace +all or ?all with -all (or ~all while monitoring)."),
    "spf_multiple": ("low", "More than one SPF record (SPF permerror)", "CWE-290",
                     "A05 Security Misconfiguration",
                     "Merge the SPF records into one v=spf1 TXT record."),
    "dmarc_missing": ("low", "No DMARC record", "CWE-290", "A05 Security Misconfiguration",
                      "Publish _dmarc TXT v=DMARC1; p=none; rua=mailto:... to monitor, then move to "
                      "p=quarantine or p=reject."),
    "dmarc_none": ("info", "DMARC policy is p=none (monitor only)", "CWE-290",
                   "A05 Security Misconfiguration",
                   "After reviewing the aggregate reports, move the policy to p=quarantine or p=reject."),
}

_SESSION_COOKIE = re.compile(r"(?i)sess|sid|auth|token|jwt|login|remember|csrf|xsrf|aspxauth|"
                             r"phpsessid|jsessionid|connect\.sid|laravel|wordpress_logged_in")
_VERSIONED = re.compile(r"\d+(\.\d+)+")


def _issue(cid: str, target: str, evidence: str = "") -> dict:
    return {"id": cid, "target": target, "evidence": evidence}


# ── headers ──────────────────────────────────────────────────────────────────
def _set_cookie_values(resp) -> list:
    raw = getattr(resp, "raw", None)
    hdrs = getattr(raw, "headers", None)
    for getter in ("getlist", "get_all"):
        fn = getattr(hdrs, getter, None)
        if fn:
            try:
                vals = fn("Set-Cookie")
                if vals:
                    return list(vals)
            except Exception:
                pass
    one = (getattr(resp, "headers", {}) or {}).get("Set-Cookie")
    return [one] if one else []


def _cookie_issues(values: list, target: str, https: bool) -> list:
    out = []
    for v in values:
        name = v.split("=", 1)[0].strip()
        attrs = {a.strip().split("=", 1)[0].lower() for a in v.split(";")[1:]}
        if not name:
            continue
        if https and "secure" not in attrs:
            out.append(_issue("cookie_secure", target, name))
        if _SESSION_COOKIE.search(name) and "httponly" not in attrs:
            out.append(_issue("cookie_httponly", target, name))
        if "samesite" not in attrs:
            out.append(_issue("cookie_samesite", target, name))
    return out


def check_headers(url: str, http_get) -> dict:
    """One origin. http_get(url, allow_redirects) -> requests-like response."""
    p = urlparse(url)
    origin = f"{p.scheme}://{p.netloc}"
    rec = {"url": origin, "final_url": "", "status": 0, "headers": {}, "issues": [], "error": ""}
    try:
        r = http_get(origin + "/", True)
    except Exception as e:
        rec["error"] = str(e)[:200]
        return rec
    if r is None:
        rec["error"] = "no HTTP client"
        return rec
    rec["status"] = int(getattr(r, "status_code", 0) or 0)
    rec["final_url"] = str(getattr(r, "url", "") or origin)
    h = {str(k).lower(): str(v) for k, v in (getattr(r, "headers", {}) or {}).items()}
    keep = ("strict-transport-security", "content-security-policy", "x-frame-options",
            "x-content-type-options", "referrer-policy", "permissions-policy", "server",
            "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
    rec["headers"] = {k: h[k][:300] for k in keep if k in h}
    final_https = rec["final_url"].lower().startswith("https://")
    host = urlparse(rec["final_url"]).netloc or p.netloc
    target = host
    if rec["status"] >= 400 or rec["status"] == 0:
        rec["skipped"] = f"HTTP {rec['status']} — headers of an error page are not judged"
        return rec

    issues = rec["issues"]
    html = "html" in h.get("content-type", "") or not h.get("content-type")
    if final_https:
        hsts = h.get("strict-transport-security", "")
        if not hsts:
            issues.append(_issue("hsts_missing", target))
        else:
            m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
            if m and int(m.group(1)) < 15552000:
                issues.append(_issue("hsts_weak", target, hsts))
    csp = h.get("content-security-policy", "")
    if html:
        if not csp:
            issues.append(_issue("csp_missing", target))
        else:
            script = re.search(r"(?:^|;)\s*script-src([^;]*)", csp, re.I)
            src = script.group(1) if script else (re.search(r"(?:^|;)\s*default-src([^;]*)", csp, re.I) or [None, ""])[1]
            if src and re.search(r"'unsafe-inline'|'unsafe-eval'|(^|\s)\*(\s|$)", src) and "nonce-" not in src \
                    and "'strict-dynamic'" not in src:
                issues.append(_issue("csp_weak", target, f"script-src{src}".strip()[:160]))
        if not h.get("x-frame-options") and "frame-ancestors" not in csp.lower():
            issues.append(_issue("clickjacking", target))
    if h.get("x-content-type-options", "").lower().strip() != "nosniff":
        issues.append(_issue("nosniff_missing", target))
    if html and not h.get("referrer-policy"):
        issues.append(_issue("referrer_missing", target))
    leaks = [f"{k}: {h[k]}" for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
             if k in h and _VERSIONED.search(h[k])]
    if leaks:
        issues.append(_issue("version_disclosure", target, "; ".join(leaks)[:200]))
    issues.extend(_cookie_issues(_set_cookie_values(r), target, final_https))

    if p.scheme == "http" and not final_https:
        # Does the same host answer on HTTPS? If yes, HTTP should redirect.
        try:
            rs = http_get(f"https://{p.hostname}/", False)
            https_ok = rs is not None and int(getattr(rs, "status_code", 0) or 0) > 0
        except Exception:
            https_ok = False
        issues.append(_issue("http_no_redirect" if https_ok else "https_unavailable", target))
    return rec


# ── TLS ──────────────────────────────────────────────────────────────────────
def _cert_details(der: bytes) -> dict:
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
    except Exception:
        return {}
    try:
        c = x509.load_der_x509_certificate(der)
        na = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=timezone.utc)
        nb = getattr(c, "not_valid_before_utc", None) or c.not_valid_before.replace(tzinfo=timezone.utc)

        def cn(name):
            v = name.get_attributes_for_oid(NameOID.COMMON_NAME)
            return v[0].value if v else name.rfc4514_string()
        try:
            from cryptography.x509 import DNSName, SubjectAlternativeName
            san = c.extensions.get_extension_for_class(SubjectAlternativeName).value.get_values_for_type(DNSName)
        except Exception:
            san = []
        return {"subject": cn(c.subject), "issuer": cn(c.issuer), "not_before": nb.isoformat(),
                "not_after": na.isoformat(),
                "days_left": (na - datetime.now(timezone.utc)).days,
                "san": list(san)[:20]}
    except Exception:
        return {}


def _handshake(host: str, port: int, timeout: float, verify: bool, version=None):
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if version is not None:
        ctx.minimum_version = ctx.maximum_version = version
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            return s.getpeercert(binary_form=True), s.version()


def _protocol_accepted(host: str, port: int, version, timeout: float):
    """True / False, or None when this machine's OpenSSL cannot offer it."""
    try:
        _handshake(host, port, timeout, False, version)
        return True
    except ssl.SSLError as e:
        msg = f"{getattr(e, 'reason', '')} {e}".upper()
        if "NO_PROTOCOLS_AVAILABLE" in msg or "NO PROTOCOLS AVAILABLE" in msg:
            return None
        return False
    except (OSError, ValueError):
        return False


def check_tls(host: str, port: int = 443, timeout: float = 8.0, legacy: bool = True) -> dict:
    rec = {"host": host, "port": port, "trusted": False, "error": "", "protocol": "",
           "legacy": {}, "issues": []}
    target = host if port == 443 else f"{host}:{port}"
    der = None
    try:
        der, rec["protocol"] = _handshake(host, port, timeout, True)
        rec["trusted"] = True
    except ssl.SSLCertVerificationError as e:
        rec["error"] = (getattr(e, "verify_message", "") or str(e))[:200]
    except (OSError, ssl.SSLError, ValueError) as e:
        rec["error"] = str(e)[:200]
        rec["unreachable"] = True
        return rec
    if der is None:
        try:
            der, rec["protocol"] = _handshake(host, port, timeout, False)
        except (OSError, ssl.SSLError, ValueError):
            pass
    rec.update(_cert_details(der) if der else {})
    if not rec["trusted"]:
        rec["issues"].append(_issue("tls_invalid_cert", target, rec["error"]))
    days = rec.get("days_left")
    if isinstance(days, int) and 0 <= days <= 30 and rec["trusted"]:
        rec["issues"].append(_issue("tls_expiring", target, f"{days} days left ({rec.get('not_after', '')[:10]})"))
    if legacy:
        for label, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
            rec["legacy"][label] = _protocol_accepted(host, port, ver, timeout)
        on = [k for k, v in rec["legacy"].items() if v]
        if on:
            rec["issues"].append(_issue("tls_legacy", target, ", ".join(on)))
    return rec


# ── e-mail DNS ───────────────────────────────────────────────────────────────
def _dns(name: str, rtype: str) -> list:
    try:
        import dns.resolver
        ans = dns.resolver.resolve(name, rtype, lifetime=8)
        if rtype == "TXT":
            return [b"".join(r.strings).decode("utf-8", "replace") for r in ans]
        return [r.to_text().rstrip(".") for r in ans]
    except ImportError:
        pass
    except Exception:
        return []
    try:
        out = subprocess.run(["dig", "+short", rtype, name], capture_output=True, text=True, timeout=10)
    except Exception:
        return []
    vals = []
    for ln in out.stdout.splitlines():
        ln = ln.strip()
        if ln:
            vals.append("".join(re.findall(r'"([^"]*)"', ln)) if rtype == "TXT" else ln.rstrip("."))
    return vals


def check_email(domain: str, resolve=_dns) -> dict:
    rec = {"domain": domain, "mx": resolve(domain, "MX"), "spf": [], "dmarc": "", "issues": []}
    spf = [t for t in resolve(domain, "TXT") if t.lower().startswith("v=spf1")]
    rec["spf"] = spf
    dmarc = [t for t in resolve(f"_dmarc.{domain}", "TXT") if t.lower().startswith("v=dmarc1")]
    rec["dmarc"] = dmarc[0] if dmarc else ""
    if not spf:
        rec["issues"].append(_issue("spf_missing", domain, "MX present" if rec["mx"] else "no MX"))
    elif len(spf) > 1:
        rec["issues"].append(_issue("spf_multiple", domain, " | ".join(spf)[:200]))
    elif re.search(r"(^|\s)[+?]all\b", spf[0], re.I):
        rec["issues"].append(_issue("spf_permissive", domain, spf[0][:200]))
    if not dmarc:
        rec["issues"].append(_issue("dmarc_missing", domain))
    else:
        m = re.search(r"\bp\s*=\s*(\w+)", dmarc[0], re.I)
        if m and m.group(1).lower() == "none":
            rec["issues"].append(_issue("dmarc_none", domain, dmarc[0][:200]))
    return rec


# ── runner ───────────────────────────────────────────────────────────────────
def _origins(urls, max_hosts: int) -> list:
    seen, out = set(), []
    for u in urls:
        u = (u or "").strip()
        if not u:
            continue
        if "://" not in u:
            u = "https://" + u
        p = urlparse(u)
        if not p.hostname:
            continue
        key = f"{p.scheme}://{p.netloc}".lower()
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out[:max_hosts] if max_hosts else out


def run(urls, domain: str, http_get, *, max_hosts: int = 50, workers: int = 8,
        legacy_tls: bool = True, email: bool = True, progress=None, should_stop=None) -> dict:
    origins = _origins(urls, max_hosts)
    tls_targets = []
    for o in origins:
        p = urlparse(o)
        if p.scheme == "https":
            t = (p.hostname, p.port or 443)
            if t not in tls_targets:
                tls_targets.append(t)
    jobs = [("headers", o) for o in origins] + [("tls", t) for t in tls_targets]
    result = {"headers": [], "tls": [], "email": {}, "checked": {"origins": len(origins),
                                                               "tls_hosts": len(tls_targets)}}

    def work(job):
        if should_stop and should_stop():
            return job, None
        kind, arg = job
        if kind == "headers":
            return job, check_headers(arg, http_get)
        return job, check_tls(arg[0], arg[1], legacy=legacy_tls)

    done = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        for (kind, arg), rec in ex.map(work, jobs):
            done += 1
            if progress:
                progress(done, len(jobs), arg if isinstance(arg, str) else f"{arg[0]}:{arg[1]}")
            if rec is not None:
                result[kind].append(rec)
    if email and domain and not (should_stop and should_stop()):
        result["email"] = check_email(domain)
    result["issues"] = summarize(result)
    return result


def summarize(result: dict) -> list:
    """Group every per-target issue by check id, most severe first."""
    groups = {}
    recs = list(result.get("headers") or []) + list(result.get("tls") or [])
    if result.get("email"):
        recs.append(result["email"])
    for rec in recs:
        for it in rec.get("issues") or []:
            cid = it.get("id")
            if cid not in CHECKS:
                continue
            g = groups.setdefault(cid, {"id": cid, "targets": [], "evidence": []})
            if it.get("target") and it["target"] not in g["targets"]:
                g["targets"].append(it["target"])
            if it.get("evidence") and len(g["evidence"]) < 12:
                g["evidence"].append(f"{it.get('target')}: {it['evidence']}")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out = []
    for cid, g in groups.items():
        sev, title, cwe, owasp, fix = CHECKS[cid]
        out.append({**g, "severity": sev, "title": title, "cwe": cwe, "owasp": owasp, "remediation": fix})
    out.sort(key=lambda g: (order.get(g["severity"], 9), -len(g["targets"]), g["id"]))
    return out


def self_test() -> int:
    class R:
        def __init__(self, url, status, headers, cookies=()):
            self.url, self.status_code, self.headers = url, status, headers
            self.raw = type("raw", (), {"headers": type("h", (), {"getlist": lambda s, n: list(cookies)})()})()

    def get_bad(url, redirects):
        return R(url, 200, {"Content-Type": "text/html", "Server": "Apache/2.4.41"},
                 ["PHPSESSID=x; path=/", "theme=d; Secure; HttpOnly; SameSite=Lax"])

    def get_good(url, redirects):
        return R(url, 200, {"Content-Type": "text/html",
                            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                            "Server": "nginx"},
                 ["sid=1; Secure; HttpOnly; SameSite=Strict"])

    bad = {i["id"] for i in check_headers("https://a.test", get_bad)["issues"]}
    good = {i["id"] for i in check_headers("https://b.test", get_good)["issues"]}
    want_bad = {"hsts_missing", "csp_missing", "clickjacking", "nosniff_missing", "referrer_missing",
                "version_disclosure", "cookie_secure", "cookie_httponly", "cookie_samesite"}
    fails = []
    if bad != want_bad:
        fails.append(f"bad host: got {sorted(bad)}")
    if good:
        fails.append(f"good host: got {sorted(good)}")

    zones = {("x.test", "TXT"): ["v=spf1 +all"], ("_dmarc.x.test", "TXT"): ["v=DMARC1; p=none"],
             ("y.test", "TXT"): ["google-site-verification=1"]}
    em_x = {i["id"] for i in check_email("x.test", lambda n, t: zones.get((n, t), []))["issues"]}
    em_y = {i["id"] for i in check_email("y.test", lambda n, t: zones.get((n, t), []))["issues"]}
    if em_x != {"spf_permissive", "dmarc_none"}:
        fails.append(f"email x: {sorted(em_x)}")
    if em_y != {"spf_missing", "dmarc_missing"}:
        fails.append(f"email y: {sorted(em_y)}")
    grouped = summarize({"headers": [{"issues": [_issue("csp_missing", "a"), _issue("csp_missing", "b")]}]})
    if len(grouped) != 1 or grouped[0]["targets"] != ["a", "b"]:
        fails.append("summarize grouping")
    for f in fails:
        print("FAIL", f)
    print("posture self-test:", "OK" if not fails else f"{len(fails)} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(self_test())
