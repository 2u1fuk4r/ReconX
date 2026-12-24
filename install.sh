#!/usr/bin/env bash
# =============================================================================
#  ReconX — Single-command installer for Kali / Debian-based distros
#  Run:   bash install.sh
#  Detects already-installed tools and skips them (or re-tags them).
#  Installs only what is missing. Safe to re-run anytime (idempotent).
# =============================================================================
set -u

R='\033[31m'; G='\033[32m'; Y='\033[33m'; C='\033[36m'; B='\033[1m'; N='\033[0m'
ok(){   printf "${G}${B}[ OK ]${N} %s\n" "$1"; }
skip(){ printf "${Y}${B}[HAS ]${N} %s — already installed, skipping\n" "$1"; }
warn(){ printf "${R}${B}[WARN]${N} %s\n" "$1"; }
info(){ printf "${C}${B}[INFO]${N} %s\n" "$1"; }

cd "$(dirname "$0")"

# --------------------------------------------------------------------------
need(){ # need <cmd> <install-cmds...>
  local cmd="$1"; shift
  if command -v "$cmd" >/dev/null 2>&1; then
    skip "$cmd"
    return 0
  fi
  info "Installing: $cmd"
  "$@" || warn "$cmd failed to install — continuing"
}

pipx_need(){ # pipx_need <executable> <pip-package>
  local cmd="$1"
  if command -v "$cmd" >/dev/null 2>&1; then
    skip "$cmd"; return 0
  fi
  info "Installing (pip): $2"
  python3 -m pip install --break-system-packages "$2" >/dev/null 2>&1 \
    || pip install "$2" >/dev/null 2>&1 \
    || warn "$2 failed to install"
}

go_need(){ # go_need <executable> <go-import>
  local cmd="$1"
  if command -v "$cmd" >/dev/null 2>&1; then
    skip "$cmd"; return 0
  fi
  info "Installing (go): $2"
  ( export PATH="$PATH:$(go env GOPATH 2>/dev/null)/bin"
    go install "$2"@latest >/dev/null 2>&1 ) \
    || warn "$2 (go) failed to install"
}

# --------------------------------------------------------------------------
info "Starting ReconX install — updating package lists..."
sudo apt-get update -y >/dev/null 2>&1
sudo apt-get install -y git curl wget unzip python3-pip python3-venv \
    nmap whatweb golang-go tor >/dev/null 2>&1

# OWASP ZAP (stage 18 active scan) + Firefox for its automatic browser login.
# Large (~500 MB with Java); failure here does not stop the install.
if ! command -v zaproxy >/dev/null 2>&1 && [ ! -x /usr/share/zaproxy/zap.sh ]; then
  info "Installing (apt): zaproxy"
  sudo apt-get install -y zaproxy firefox-esr >/dev/null 2>&1 \
    || warn "zaproxy could not be installed — stage 18 will be skipped (sudo apt install zaproxy)"
fi

# Python bagimliliklari
python3 -m pip install --break-system-packages pyyaml curl-cffi stem anthropic dnspython cryptography 2>/dev/null \
  || python3 -m pip install pyyaml stem >/dev/null 2>&1

# Tor — engellenme ALGILANDIGINDA otomatik IP/devre rotasyonu icin (bkz.
# config.yaml: settings.auto_tor). ReconX kendi izole SOCKS/Control portlarini
# (.tor_data/) kullanarak KENDI Tor surecini baslatir — buradaki sistem
# paketi/binary'yi calistirmaz, sadece PATH'te bulunmasini saglar. Eksikse
# rotasyon ozelligi sessizce devre disi kalir, tarama normal calismaya devam eder.
if ! command -v tor >/dev/null 2>&1; then
  warn "tor failed to install — the Ctrl+C menu and every other feature still work, "
  warn "only automatic IP rotation (settings.auto_tor) stays disabled"
else
  skip "tor"
fi

# Nuclei templates (cfg: "nuclei_templates" bos kalirsa otomatik)
export PATH="$PATH:$(go env GOPATH 2>/dev/null)/bin:${HOME}/go/bin"

# --------------------------------------------------------------------------
# Go tabanli araclar
echo
info "== Go tools =="
go_need httpx        "github.com/projectdiscovery/httpx/cmd/httpx"
go_need subfinder    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder"
go_need nuclei       "github.com/projectdiscovery/nuclei/v3/cmd/nuclei"
go_need katana       "github.com/projectdiscovery/katana/cmd/katana"
go_need dnsx         "github.com/projectdiscovery/dnsx/cmd/dnsx"
go_need naabu        "github.com/projectdiscovery/naabu/v2/cmd/naabu"
go_need gau          "github.com/lc/gau/v2/cmd/gau"
go_need dalfox       "github.com/hahwul/dalfox/v2"
go_need findomain    "github.com/Findomain/Findomain"
go_need assetfinder  "github.com/tomnomnom/assetfinder"

# trufflehog — "go install .../v3@latest" currently FAILS (exit 1): the
# module's own go.mod carries replace directives, which `go install pkg@ver`
# refuses to honor (a Go toolchain restriction, not a ReconX bug — verified
# directly against the real v3.97.4 module). apt's build is unaffected and
# is what Kali itself ships, so it's the primary path; go install is kept
# only as a last-resort fallback for non-Kali Debian systems without the
# apt package (may still fail for the reason above).
if ! command -v trufflehog >/dev/null 2>&1; then
  info "Installing: trufflehog"
  sudo apt-get install -y trufflehog >/dev/null 2>&1 \
    || ( export PATH="$PATH:$(go env GOPATH 2>/dev/null)/bin"
         go install github.com/trufflesecurity/trufflehog/v3@latest >/dev/null 2>&1 ) \
    || warn "trufflehog failed to install"
else
  skip "trufflehog"
fi

# --------------------------------------------------------------------------
# Python / pip araclari
echo
info "== Python tools =="
pipx_need theHarvester "theHarvester"
pipx_need wafw00f      "wafw00f"
pipx_need arjun        "arjun"

# interactsh-client — blind XSS OOB callback (Stage 6). Opsiyonel ama onerilir.
go_need interactsh-client "github.com/projectdiscovery/interactsh/cmd/interactsh-client"

# --------------------------------------------------------------------------
# Nuclei template guncellemesi
if command -v nuclei >/dev/null 2>&1; then
  echo
  info "Updating nuclei templates..."
  nuclei -update-templates -silent >/dev/null 2>&1 \
    && ok "Nuclei templates updated" \
    || warn "nuclei template update failed (run nuclei -update-templates later)"
fi

# --------------------------------------------------------------------------
echo
info "Install finished. Tool summary:"
for c in httpx subfinder nuclei katana gau dnsx dalfox trufflehog \
         findomain assetfinder wafw00f arjun \
         nmap whatweb interactsh-client tor; do
  if command -v "$c" >/dev/null 2>&1; then ok "$c"; else warn "$c — MISSING"; fi
done

echo
info "Optional — headless XSS 'alert' verification screenshots (Selenium):"
echo "  python3 -m pip install --break-system-packages selenium"
echo "  sudo apt install -y chromium chromium-driver"

echo
info "Example usage:"
echo "  python3 reconX.py -d example.com"
echo "  python3 reconX.py -u https://example.com  (single URL)"
echo "  python3 reconX.py -d example.com --auto   (fully automatic, every stage)"
echo "  python3 reconX.py --doctor               (environment check)"
echo "  python3 reconX.py --help                 (all options)"
