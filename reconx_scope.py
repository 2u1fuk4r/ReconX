"""Engagement scope for ReconX.

A host or URL is in scope when it matches a root or an include rule and no
exclude rule. The scan target (and any -u / login URL host) is a root: it
covers itself and every subdomain, which is how ReconX always behaved.

Rule syntax, one per line in a file or one per --scope / --exclude value:

    example.com            this host only
    *.example.com          example.com and every subdomain
    example.com/logout     this host, paths starting with /logout
    10.0.0.0/8             an IP or CIDR range
    re:^https?://[^/]+/admin   a regular expression on the full URL

Blank lines and lines starting with # are ignored. A value that names an
existing file is read as a rule file.
"""

from __future__ import annotations

import ipaddress
import os
import re
from urllib.parse import urlparse


def _norm_host(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


def _host_of(value: str) -> str:
    v = (value or "").strip()
    if not v:
        return ""
    if "://" not in v:
        v = "http://" + v
    try:
        return _norm_host(urlparse(v).hostname or "")
    except ValueError:
        return ""


class _Rule:
    __slots__ = ("raw", "kind", "host", "path", "net", "regex")

    def __init__(self, raw: str):
        self.raw = raw
        self.host = self.path = ""
        self.net = self.regex = None
        if raw.startswith("re:"):
            self.kind = "regex"
            self.regex = re.compile(raw[3:])
            return
        try:
            self.net = ipaddress.ip_network(raw, strict=False)
            self.kind = "net"
            return
        except ValueError:
            pass
        body = raw.split("://", 1)[-1]
        host, _, path = body.partition("/")
        host = host.split(":", 1)[0]
        if host.startswith("*."):
            self.kind = "wildcard"
            host = host[2:]
        else:
            self.kind = "host"
        self.host = _norm_host(host)
        self.path = ("/" + path) if path else ""
        if not self.host:
            raise ValueError(f"no host in scope rule: {raw!r}")

    def matches(self, host: str, url: str = "") -> bool:
        if self.kind == "regex":
            return bool(self.regex.search(url or host))
        if self.kind == "net":
            try:
                return ipaddress.ip_address(host) in self.net
            except ValueError:
                return False
        if self.kind == "wildcard":
            hit = host == self.host or host.endswith("." + self.host)
        else:
            hit = host == self.host
        if not hit or not self.path:
            return hit
        try:
            path = urlparse(url).path or "/" if url else "/"
        except ValueError:
            return False
        return path.startswith(self.path)


def _expand(items) -> list:
    """Patterns and rule files -> list of rule strings."""
    out = []
    for item in items or ():
        item = str(item or "").strip()
        if not item:
            continue
        if os.path.isfile(item):
            with open(item, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        else:
            lines = [item]
        for ln in lines:
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                out.append(ln)
    return out


class Scope:
    def __init__(self, roots=(), include=(), exclude=()):
        self.roots = sorted({h for h in (_host_of(r) for r in roots or ()) if h})
        self.include = [_Rule(r) for r in _expand(include)]
        self.exclude = [_Rule(r) for r in _expand(exclude)]

    def _allowed(self, host: str, url: str) -> bool:
        if not host:
            return False
        inside = (any(host == r or host.endswith("." + r) for r in self.roots)
                  or any(rule.matches(host, url) for rule in self.include))
        return inside and not any(rule.matches(host, url) for rule in self.exclude)

    def host_in_scope(self, host: str) -> bool:
        host = _host_of(host)
        return self._allowed(host, "")

    def url_in_scope(self, url: str) -> bool:
        return self._allowed(_host_of(url), url or "")

    def filter_hosts(self, lines) -> tuple:
        """(kept, dropped) for a list of host or URL lines."""
        kept, dropped = [], []
        for ln in lines:
            ok = self.url_in_scope(ln) if "://" in ln else self.host_in_scope(ln)
            (kept if ok else dropped).append(ln)
        return kept, dropped

    @property
    def restricted(self) -> bool:
        return bool(self.include or self.exclude)

    def zap_regexes(self) -> tuple:
        """(include, exclude, untranslated) as ZAP context regexes. ZAP matches
        a context regex against the whole URL, so every pattern spans it. A
        CIDR wider than one address has no practical regex form; it is
        returned in untranslated and the caller filters those URLs itself."""
        def host_rx(host, wildcard):
            sub = r"(?:[^/?#]*\.)?" if wildcard else ""
            return r"https?://" + sub + re.escape(host) + r"(?::\d+)?(?:[/?#].*)?"

        def rule_rx(rule):
            if rule.kind == "regex":
                return ".*(?:" + rule.regex.pattern + ").*"
            if rule.kind == "net":
                if rule.net.num_addresses == 1:
                    return host_rx(str(rule.net.network_address), False)
                return None
            if rule.path:
                return (r"https?://" + (r"(?:[^/?#]*\.)?" if rule.kind == "wildcard" else "")
                        + re.escape(rule.host) + r"(?::\d+)?" + re.escape(rule.path) + ".*")
            return host_rx(rule.host, rule.kind == "wildcard")

        include = [host_rx(r, True) for r in self.roots]
        exclude, untranslated = [], []
        for rules, out in ((self.include, include), (self.exclude, exclude)):
            for rule in rules:
                rx = rule_rx(rule)
                if rx is None:
                    untranslated.append(rule.raw)
                else:
                    out.append(rx)
        return include, exclude, untranslated

    def describe(self) -> dict:
        return {"roots": self.roots,
                "include": [r.raw for r in self.include],
                "exclude": [r.raw for r in self.exclude]}


def self_test() -> int:
    s = Scope(roots=["example.com"],
              include=["partner.io", "*.cdn.net", "10.1.0.0/16"],
              exclude=["admin.example.com", "*.dev.example.com",
                       "example.com/logout", "re:/wp-admin/"])
    cases = [
        ("https://example.com/", True), ("https://a.example.com/x", True),
        ("https://admin.example.com/", False), ("https://x.dev.example.com/", False),
        ("https://dev.example.com/", False), ("https://example.com/logout?x=1", False),
        ("https://example.com/logoutnow", False), ("https://www.example.com/logout", True),
        ("https://a.example.com/wp-admin/x", False), ("https://partner.io/", True),
        ("https://www.partner.io/", False), ("https://img.cdn.net/a.js", True),
        ("http://10.1.2.3:8080/", True), ("http://10.2.0.1/", False),
        ("https://example.org/", False), ("https://notexample.com/", False),
    ]
    bad = [(u, want) for u, want in cases if s.url_in_scope(u) != want]
    for u, want in bad:
        print(f"FAIL {u}: expected {want}")
    inc, exc, untranslated = s.zap_regexes()
    for u, want in cases:
        host = _host_of(u)
        if any(r.kind == "net" and r.raw in untranslated and r.matches(host, u)
               for r in s.include + s.exclude):
            continue    # CIDR rules are filtered by ReconX, not by the ZAP context
        got = (any(re.fullmatch(rx, u) for rx in inc)
               and not any(re.fullmatch(rx, u) for rx in exc))
        if got != want:
            print(f"FAIL zap_regexes {u}: expected {want}")
            bad.append((u, want))
    if s.host_in_scope("admin.example.com") or not s.host_in_scope("api.example.com"):
        print("FAIL host_in_scope")
        bad.append(("host", None))
    print("scope self-test:", "OK" if not bad else f"{len(bad)} failure(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(self_test())
