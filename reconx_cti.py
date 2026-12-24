"""Target threat intelligence for ReconX (stage 17).

Passive lookups about the target in public intelligence sources. Nothing here
touches the target itself; the domain and its IPs are sent to the services
below, so leave the stage off (cti.enabled: false) when that is not allowed.

  Shodan InternetDB   per IP: open ports, CPEs, tags, known CVEs     no key
  Team Cymru (DNS)    per IP: ASN, prefix, country, AS name          no key
  AlienVault OTX      domain + IP: threat pulses                     key optional
  urlscan.io          domain: public scan history                    key optional
  VirusTotal          domain: engine verdicts, reputation            key required
  URLhaus (abuse.ch)  domain: malware URLs hosted on it              key required
  RDAP                domain: registrar, creation and expiry dates   no key

Each source is independent: one failing (rate limit, no key, timeout) is
recorded in `sources` and the rest still run.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

try:
    import requests
except ImportError:  # the pipeline already depends on requests; stay importable
    requests = None

UA = {"User-Agent": "ReconX-CTI/10", "Accept": "application/json"}

# Services that should not face the internet. port -> label
RISKY_PORTS = {
    21: "FTP", 23: "Telnet", 69: "TFTP", 111: "RPCbind", 135: "MS-RPC", 139: "NetBIOS",
    445: "SMB", 512: "rexec", 513: "rlogin", 514: "rsh", 873: "rsync", 1433: "MSSQL",
    1521: "Oracle DB", 2049: "NFS", 2375: "Docker API", 2379: "etcd", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5601: "Kibana", 5900: "VNC", 5984: "CouchDB",
    6379: "Redis", 7001: "WebLogic", 8086: "InfluxDB", 9042: "Cassandra", 9200: "Elasticsearch",
    10250: "Kubelet", 11211: "Memcached", 27017: "MongoDB", 50070: "Hadoop NameNode",
}

# id: (severity, title, CWE, OWASP Top 10:2021, remediation)
CHECKS = {
    "urlhaus_listed": ("high", "Malware URLs hosted on the target (URLhaus)", "CWE-506", "",
                       "Treat the listed hosts as compromised: take the files down, find the entry point "
                       "and rotate credentials, then request delisting from URLhaus."),
    "ip_compromised": ("high", "Target IP tagged as compromised or malicious (Shodan)", "CWE-506", "",
                       "Investigate the host for compromise (unexpected services, processes, outbound "
                       "traffic) and rebuild it from a known-good image if confirmed."),
    "vt_malicious": ("medium", "Domain flagged as malicious by VirusTotal engines", "", "",
                     "Check which engines flag the domain and why (hosted malware, phishing pages, "
                     "spam), clean the content and request re-analysis."),
    "exposed_service": ("medium", "Database or remote-administration service exposed to the internet",
                        "CWE-668", "A05 Security Misconfiguration",
                        "Close the port at the firewall or bind the service to an internal interface; "
                        "put administration behind a VPN or bastion host."),
    "domain_expiring": ("medium", "Domain registration expires within 30 days", "", "",
                        "Renew the domain and enable auto-renew and registrar lock; an expired domain "
                        "can be re-registered by anyone."),
    "passive_cve": ("low", "Known CVEs matched to exposed software (passive, unverified)", "CWE-1104",
                    "A06 Vulnerable and Outdated Components",
                    "Confirm the running versions on each host and patch or upgrade the affected "
                    "software; Shodan matches CVEs to banners, so each one needs verification."),
    "eol_software": ("low", "End-of-life software exposed (Shodan tag)", "CWE-1104",
                     "A06 Vulnerable and Outdated Components",
                     "Upgrade the operating system or product to a supported release."),
    "otx_pulses": ("info", "Target referenced in AlienVault OTX threat pulses", "", "",
                   "Read the pulses: they may list the domain as an indicator, a victim or just a "
                   "mention. Act on any that tie it to active malware or phishing."),
}


def _get(url, headers=None, timeout=15, params=None):
    if requests is None:
        raise RuntimeError("requests not installed")
    r = requests.get(url, headers={**UA, **(headers or {})}, timeout=timeout, params=params)
    return r


def _public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved
                or a.is_multicast or a.is_unspecified)


# ── per-IP sources ───────────────────────────────────────────────────────────
def internetdb(ip: str) -> dict:
    r = _get(f"https://internetdb.shodan.io/{ip}")
    if r.status_code == 404:
        return {"ports": [], "cpes": [], "hostnames": [], "tags": [], "vulns": []}
    r.raise_for_status()
    d = r.json()
    return {k: d.get(k) or [] for k in ("ports", "cpes", "hostnames", "tags", "vulns")}


def _txt(name: str) -> list:
    try:
        import dns.resolver
        return [b"".join(x.strings).decode("utf-8", "replace")
                for x in dns.resolver.resolve(name, "TXT", lifetime=8)]
    except ImportError:
        pass
    except Exception:
        return []
    try:
        out = subprocess.run(["dig", "+short", "TXT", name], capture_output=True, text=True, timeout=10)
        return [ln.strip().strip('"') for ln in out.stdout.splitlines() if ln.strip()]
    except Exception:
        return []


def cymru_asn(ip: str) -> dict:
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        q = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    else:
        nibbles = a.exploded.replace(":", "")
        q = ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"
    rows = _txt(q)
    if not rows:
        return {}
    parts = [p.strip() for p in rows[0].split("|")]
    asn = parts[0].split()[0] if parts and parts[0] else ""
    rec = {"asn": asn, "prefix": parts[1] if len(parts) > 1 else "",
           "country": parts[2] if len(parts) > 2 else ""}
    if asn:
        names = _txt(f"AS{asn}.asn.cymru.com")
        if names:
            rec["as_name"] = names[0].split("|")[-1].strip()
    return rec


def otx_indicator(kind: str, value: str, key: str = "") -> dict:
    r = _get(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{value}/general",
             headers={"X-OTX-API-KEY": key} if key else None)
    r.raise_for_status()
    d = r.json()
    pi = d.get("pulse_info") or {}
    pulses = [{"name": p.get("name", ""), "created": (p.get("created") or "")[:10],
               "tags": (p.get("tags") or [])[:6],
               "malware": [m.get("display_name") or m.get("id") for m in p.get("malware_families") or []
                           if isinstance(m, dict)][:4],
               "adversary": p.get("adversary") or ""}
              for p in (pi.get("pulses") or [])[:10]]
    return {"pulse_count": int(pi.get("count") or 0), "pulses": pulses,
            "whitelisted": bool(d.get("validation"))}


# ── per-domain sources ───────────────────────────────────────────────────────
def urlscan(domain: str, key: str = "") -> dict:
    r = _get("https://urlscan.io/api/v1/search/", params={"q": f"page.apexDomain:{domain}", "size": 50},
             headers={"API-Key": key} if key else None)
    r.raise_for_status()
    d = r.json()
    rows = []
    for it in d.get("results") or []:
        task, page = it.get("task") or {}, it.get("page") or {}
        rows.append({"time": (task.get("time") or "")[:19].replace("T", " "),
                     "url": page.get("url") or task.get("url") or "",
                     "ip": page.get("ip") or "", "server": page.get("server") or "",
                     "asn": page.get("asnname") or "", "status": page.get("status") or "",
                     "result": it.get("result") or ""})
    return {"total": int(d.get("total") or len(rows)), "recent": rows[:25]}


def virustotal(domain: str, key: str) -> dict:
    r = _get(f"https://www.virustotal.com/api/v3/domains/{domain}", headers={"x-apikey": key})
    r.raise_for_status()
    a = ((r.json() or {}).get("data") or {}).get("attributes") or {}
    stats = a.get("last_analysis_stats") or {}
    flagged = sorted(n for n, v in (a.get("last_analysis_results") or {}).items()
                     if isinstance(v, dict) and v.get("category") in ("malicious", "suspicious"))
    return {"malicious": int(stats.get("malicious") or 0), "suspicious": int(stats.get("suspicious") or 0),
            "harmless": int(stats.get("harmless") or 0), "undetected": int(stats.get("undetected") or 0),
            "reputation": a.get("reputation", 0), "categories": sorted(set((a.get("categories") or {}).values())),
            "flagged_by": flagged[:15]}


def urlhaus(domain: str, key: str) -> dict:
    if requests is None:
        raise RuntimeError("requests not installed")
    r = requests.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": domain},
                      headers={**UA, "Auth-Key": key}, timeout=15)
    r.raise_for_status()
    d = r.json()
    if d.get("query_status") not in ("ok", "no_results"):
        raise RuntimeError(str(d.get("query_status")))
    urls = [{"url": u.get("url", ""), "status": u.get("url_status", ""), "threat": u.get("threat", ""),
             "added": (u.get("date_added") or "")[:10], "tags": u.get("tags") or []}
            for u in d.get("urls") or []]
    return {"url_count": int(d.get("url_count") or len(urls)), "urls": urls[:20]}


def rdap_domain(domain: str) -> dict:
    r = _get(f"https://rdap.org/domain/{domain}", timeout=20)
    if r.status_code == 404:
        return {"available": False}
    r.raise_for_status()
    d = r.json()
    ev = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in d.get("events") or []}
    registrar = ""
    for ent in d.get("entities") or []:
        if "registrar" in (ent.get("roles") or []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = item[3]
    rec = {"available": True, "registrar": registrar, "created": ev.get("registration", ""),
           "updated": ev.get("last changed", ""), "expires": ev.get("expiration", ""),
           "status": d.get("status") or [],
           "nameservers": [n.get("ldhName", "").lower() for n in d.get("nameservers") or []][:8]}
    if rec["expires"]:
        try:
            exp = datetime.fromisoformat(rec["expires"]).replace(tzinfo=timezone.utc)
            rec["days_left"] = (exp - datetime.now(timezone.utc)).days
        except ValueError:
            pass
    return rec


# ── runner ───────────────────────────────────────────────────────────────────
def _try(sources: dict, name: str, fn, *a):
    try:
        out = fn(*a)
        sources.setdefault(name, "ok")
        return out
    except Exception as e:
        msg = str(e)
        if requests is not None and isinstance(e, requests.HTTPError) and e.response is not None:
            msg = f"HTTP {e.response.status_code}"
        if sources.get(name) != "ok":
            sources[name] = f"error: {msg[:120]}"
        return None


def run(domain: str, ip_hosts: dict, *, keys: dict = None, observed_ports: dict = None,
        max_ips: int = 40, workers: int = 6, progress=None, should_stop=None) -> dict:
    """ip_hosts: {ip: [hostnames]} for the live estate. observed_ports: {ip_or_host: [ports]}
    from the port scan, merged with what InternetDB reports."""
    keys = keys or {}
    sources = {}
    ips = [ip for ip in ip_hosts if _public_ip(ip)][:max_ips if max_ips else None]
    skipped_private = sum(1 for ip in ip_hosts if not _public_ip(ip))

    def per_ip(ip):
        if should_stop and should_stop():
            return ip, None
        rec = {"ip": ip, "hosts": sorted(ip_hosts.get(ip) or [])[:10]}
        rec["shodan"] = _try(sources, "shodan_internetdb", internetdb, ip) or {}
        rec["asn"] = _try(sources, "team_cymru", cymru_asn, ip) or {}
        rec["otx"] = _try(sources, "otx", otx_indicator, "IPv4" if ":" not in ip else "IPv6", ip,
                          keys.get("otx", "")) or {}
        return ip, rec

    ip_recs = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        for i, (ip, rec) in enumerate(ex.map(per_ip, ips), 1):
            if progress:
                progress(i, len(ips), ip)
            if rec:
                ip_recs.append(rec)

    dom = {"domain": domain}
    if domain and not (should_stop and should_stop()):
        dom["rdap"] = _try(sources, "rdap", rdap_domain, domain) or {}
        dom["otx"] = _try(sources, "otx", otx_indicator, "domain", domain, keys.get("otx", "")) or {}
        dom["urlscan"] = _try(sources, "urlscan", urlscan, domain, keys.get("urlscan", "")) or {}
        if keys.get("virustotal"):
            dom["virustotal"] = _try(sources, "virustotal", virustotal, domain, keys["virustotal"]) or {}
        else:
            sources["virustotal"] = "skipped: no api_keys.virustotal"
        if keys.get("abusech"):
            dom["urlhaus"] = _try(sources, "urlhaus", urlhaus, domain, keys["abusech"]) or {}
        else:
            sources["urlhaus"] = "skipped: no api_keys.abusech"

    result = {"domain": dom, "ips": sorted(ip_recs, key=lambda r: r["ip"]), "sources": sources,
              "checked": {"ips": len(ips), "private_skipped": skipped_private,
                          "ips_total": len(ip_hosts)}}
    result["issues"] = summarize(result, observed_ports or {})
    return result


def summarize(result: dict, observed_ports: dict = None) -> list:
    groups = {}

    def add(cid, target, evidence=""):
        g = groups.setdefault(cid, {"id": cid, "targets": [], "evidence": []})
        if target and target not in g["targets"]:
            g["targets"].append(target)
        if evidence and len(g["evidence"]) < 15:
            g["evidence"].append(f"{target}: {evidence}")

    ports_by_target = {}
    for t, ports in (observed_ports or {}).items():
        try:
            ipaddress.ip_address(t)
            if not _public_ip(t):
                continue        # a private address is not internet exposure
        except ValueError:
            pass                # a host name: keep it
        ports_by_target.setdefault(t, set()).update(int(p) for p in ports if str(p).isdigit())
    for rec in result.get("ips") or []:
        ip = rec["ip"]
        label = f"{ip} ({', '.join(rec['hosts'][:2])})" if rec.get("hosts") else ip
        sh = rec.get("shodan") or {}
        ports_by_target.setdefault(label, set()).update(int(p) for p in sh.get("ports") or [])
        vulns = sorted(sh.get("vulns") or [])
        if vulns:
            add("passive_cve", label, f"{len(vulns)} CVE: " + ", ".join(vulns[:8]) +
                (" …" if len(vulns) > 8 else ""))
        tags = {t.lower() for t in sh.get("tags") or []}
        if tags & {"compromised", "malware", "c2", "doublepulsar"}:
            add("ip_compromised", label, ", ".join(sorted(tags)))
        if tags & {"eol-os", "eol-product"}:
            add("eol_software", label, ", ".join(sorted(tags & {"eol-os", "eol-product"})))
    for target, ports in ports_by_target.items():
        risky = sorted(p for p in ports if p in RISKY_PORTS)
        if risky:
            add("exposed_service", target, ", ".join(f"{p}/{RISKY_PORTS[p]}" for p in risky))

    dom = result.get("domain") or {}
    name = dom.get("domain") or ""
    vt = dom.get("virustotal") or {}
    if vt.get("malicious", 0) >= 1:
        add("vt_malicious", name, f"{vt['malicious']} malicious, {vt.get('suspicious', 0)} suspicious"
            + (f" ({', '.join(vt.get('flagged_by')[:5])})" if vt.get("flagged_by") else ""))
    uh = dom.get("urlhaus") or {}
    online = [u for u in uh.get("urls") or [] if u.get("status") == "online"]
    if uh.get("url_count"):
        add("urlhaus_listed", name, f"{uh['url_count']} URL(s), {len(online)} online")
    rd = dom.get("rdap") or {}
    if isinstance(rd.get("days_left"), int) and rd["days_left"] <= 30:
        add("domain_expiring", name, f"expires {rd.get('expires')} ({rd['days_left']} days)")
    # OTX marks well-known benign indicators as whitelisted; pulses that only
    # mention such an indicator say nothing about the target.
    for target, otx in [(name, dom.get("otx") or {})] + [(r["ip"], r.get("otx") or {})
                                                         for r in result.get("ips") or []]:
        n = int(otx.get("pulse_count") or 0)
        if n and not otx.get("whitelisted"):
            add("otx_pulses", target, f"{n} pulse(s)")

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out = []
    for cid, g in groups.items():
        sev, title, cwe, owasp, fix = CHECKS[cid]
        out.append({**g, "severity": sev, "title": title, "cwe": cwe, "owasp": owasp, "remediation": fix})
    out.sort(key=lambda g: (order[g["severity"]], -len(g["targets"]), g["id"]))
    return out


def self_test() -> int:
    fake = {
        "domain": {"domain": "x.test", "virustotal": {"malicious": 2, "suspicious": 0, "flagged_by": ["A", "B"]},
                   "rdap": {"expires": "2027-01-01", "days_left": 9}, "otx": {"pulse_count": 0},
                   "urlhaus": {"url_count": 0, "urls": []}},
        "ips": [{"ip": "1.2.3.4", "hosts": ["a.x.test"],
                 "shodan": {"ports": [443, 6379], "vulns": ["CVE-2021-1"], "tags": ["eol-product"]},
                 "otx": {"pulse_count": 3}}],
    }
    ids = {g["id"] for g in summarize(fake, {"b.x.test": [22, 3389]})}
    want = {"vt_malicious", "domain_expiring", "passive_cve", "eol_software", "exposed_service", "otx_pulses"}
    fails = [] if ids == want else [f"got {sorted(ids)}"]
    exp = next(g for g in summarize(fake, {"b.x.test": [22, 3389]}) if g["id"] == "exposed_service")
    if len(exp["targets"]) != 2:
        fails.append(f"exposed targets {exp['targets']}")
    if _public_ip("10.0.0.1") or not _public_ip("8.8.8.8"):
        fails.append("public ip filter")
    for f in fails:
        print("FAIL", f)
    print("cti self-test:", "OK" if not fails else f"{len(fails)} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] != "--self-test":
        print(json.dumps(run(sys.argv[1], {ip: [] for ip in sys.argv[2:]}), indent=2)[:6000])
    else:
        raise SystemExit(self_test())
