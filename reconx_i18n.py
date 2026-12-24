"""Turkish translation of the report UI.

The report is built in English. This module carries the English -> Turkish
dictionary and a small runtime that swaps the visible text when the reader
picks TR in the top bar; picking EN restores the original text. Scan data
(hosts, URLs, payloads, scanner output, AI-written prose) is left as it is,
and so are technical terms (XSS, CORS, WAF, CSP, HSTS, PoC, payload, endpoint).

Lookup order for one text node or attribute (whitespace-trimmed):
  1. exact key in TR
  2. the same text with every number replaced by {n}; the numbers are put
     back in order ("28 subdomains" -> "{n} subdomains" -> "28 alt alan adı")
  3. TR_RE regular expressions, for text that embeds a host name or a list
  4. a leading symbol / emoji prefix is kept and the rest is looked up again
"""

TR = {
    # ── Sidebar, top bar, page chrome ──────────────────────────────────────
    "Toggle menu": "Menüyü aç/kapat",
    "Recon": "Keşif",
    "Overview": "Genel Bakış",
    "Dashboard": "Kontrol Paneli",
    "Executive Summary": "Yönetici Özeti",
    "Findings": "Bulgular",
    "Site Map": "Site Haritası",
    "Threat Map": "Tehdit Haritası",
    "Reconnaissance": "Keşif",
    "Subdomains": "Alt Alan Adları",
    "Alive Hosts": "Aktif Host'lar",
    "Discovery": "Yüzey Keşfi",
    "All URLs": "Tüm URL'ler",
    "Proxy": "Proxy",
    "Parameters": "Parametreler",
    "Categorised": "Kategorize",
    "API Discovery": "API Keşfi",
    "Tech Priority": "Teknoloji Önceliği",
    "Scans": "Taramalar",
    "Scan Center": "Tarama Merkezi",
    "Templates": "Şablonlar",
    "Open Redirect": "Open Redirect",
    "JS Secrets": "JS Gizli Anahtarları",
    "Extra Checks": "Ek Kontroller",
    "Exposure": "Maruziyet",
    "Security Posture": "Güvenlik Duruşu",
    "Threat Intel": "Tehdit İstihbaratı",
    "Analysis": "Analiz",
    "AI Analysis": "AI Analizi",
    "or": "veya",
    "to search": "ile ara",
    "SCAN COMPLETE": "TARAMA TAMAMLANDI",
    "STOPPED EARLY": "ERKEN DURDURULDU",
    "Search": "Ara",
    "Report theme": "Rapor teması",
    "Report language": "Rapor dili",
    "Light": "Açık",
    "Dark": "Koyu",
    "Export": "Dışa Aktar",
    "Save as HTML": "HTML olarak kaydet",
    "Full interactive report · offline": "Tam etkileşimli rapor · çevrimdışı",
    "Findings JSON": "Bulgular JSON",
    "With triage status and notes": "Triyaj durumu ve notlarla birlikte",
    "Findings CSV": "Bulgular CSV",
    "Spreadsheet / ticket import": "Tablo / ticket sistemine aktarım",
    "Markdown report": "Markdown raporu",
    "Summary and findings, false positives left out": "Özet ve bulgular, yanlış pozitifler hariç",
    "Print / Save as PDF": "Yazdır / PDF olarak kaydet",
    "Executive summary and detailed findings": "Yönetici özeti ve ayrıntılı bulgular",
    "Copy file path": "Dosya yolunu kopyala",
    "Share local file location": "Yerel dosya konumunu paylaş",
    "Confidential · prepared for the authorized assessment of this target only.":
        "Gizli · yalnızca bu hedefin yetkili değerlendirmesi için hazırlanmıştır.",
    "Live output": "Canlı çıktı",
    "Hide": "Gizle",
    "Stop scan": "Taramayı durdur",
    "scan": "tarama",
    "elapsed": "geçen süre",
    "Finding detail": "Bulgu ayrıntısı",
    "Close": "Kapat",
    "Type a command or search… (ESC to close)": "Komut yazın veya arayın… (kapatmak için ESC)",

    # ── Severity, status, common words ─────────────────────────────────────
    "Critical": "Kritik", "High": "Yüksek", "Medium": "Orta", "Low": "Düşük", "Info": "Bilgi",
    "CRITICAL": "KRİTİK", "HIGH": "YÜKSEK", "MEDIUM": "ORTA", "LOW": "DÜŞÜK", "INFO": "BİLGİ",
    "NONE": "YOK",
    "critical": "kritik", "high": "yüksek", "medium": "orta", "low": "düşük",
    "CRITICAL {n}": "KRİTİK {n}", "HIGH {n}": "YÜKSEK {n}", "MEDIUM {n}": "ORTA {n}",
    "LOW {n}": "DÜŞÜK {n}", "INFO {n}": "BİLGİ {n}",
    "{n} critical": "{n} kritik", "{n} high": "{n} yüksek", "{n} medium": "{n} orta",
    "{n} low": "{n} düşük", "{n} info": "{n} bilgi",
    "Severity": "Önem", "Finding": "Bulgu", "Where": "Konum", "Status": "Durum",
    "status": "durum", "Open": "Açık", "Confirmed": "Doğrulandı", "False positive": "Yanlış pozitif",
    "Risk accepted": "Risk kabul edildi", "Fixed": "Düzeltildi", "Complete": "Tamamlandı",
    "Summary": "Özet", "Target": "Hedef", "Targets": "Hedefler", "Host": "Host", "Hosts": "Host'lar",
    "Port": "Port", "Ports": "Portlar", "Type": "Tür", "Kind": "Tür", "Value": "Değer",
    "Name": "Ad", "Title": "Başlık", "Size": "Boyut", "Count": "Adet", "Sample": "Örnek",
    "Score": "Puan", "Risk": "Risk", "risk": "risk", "Source": "Kaynak", "Sources": "Kaynaklar",
    "Description": "Açıklama", "Detail": "Ayrıntı", "Evidence": "Kanıt", "Example": "Örnek",
    "Example URL": "Örnek URL", "Location": "Konum", "Remediation": "Düzeltme",
    "References": "Referanslar", "Classification": "Sınıflandırma", "Confidence": "Güven",
    "Duration": "Süre", "Stage": "Aşama", "Activity": "Etkinlik", "Work": "İşlem",
    "Timestamp": "Zaman damgası", "Time (UTC)": "Zaman (UTC)", "Hits": "Eşleşme",
    "Files": "Dosyalar", "Snippet": "Kod parçası", "Rule": "Kural", "Signal": "Sinyal",
    "Service": "Servis", "Protocol": "Protokol", "Provider": "Sağlayıcı", "Instances": "Örnekler",
    "Present": "Var", "Missing": "Eksik", "On": "Açık", "Off": "Kapalı", "Clean": "Temiz",
    "Vulnerable": "Zafiyetli", "Trusted": "Güvenilir", "Untrusted": "Güvenilmez",
    "Unauthenticated": "Kimlik doğrulamasız", "Attack": "Saldırı", "Alert": "Uyarı",
    "Other info": "Diğer bilgiler", "Other": "Diğer", "In-house": "Kurum içi",
    "All": "Tümü", "All types": "Tüm türler", "All statuses": "Tüm durumlar",
    "none": "yok", "ok": "tamam", "copy": "kopyala", "link": "bağlantı",
    "not recorded": "kaydedilmedi", "Not recorded": "Kaydedilmedi", "not found": "bulunamadı",
    "not scanned yet": "henüz taranmadı", "Not started": "Başlamadı", "incomplete": "eksik",
    "interrupted": "kesildi", "analysing": "analiz ediliyor", "hypothesis": "hipotez",
    "Copy": "Kopyala", "Copy all": "Tümünü kopyala", "Copy URLs": "URL'leri kopyala",
    "Copy this line": "Bu satırı kopyala", "Copy full value": "Tam değeri kopyala",
    "Copy PoC": "PoC'yi kopyala", "Export .txt": ".txt dışa aktar", "Export CSV": "CSV dışa aktar",
    "Open in browser": "Tarayıcıda aç", "Recheck": "Yeniden kontrol et",
    "Run": "Çalıştır", "Re-run": "Yeniden çalıştır", "Stop": "Durdur", "Reset": "Sıfırla",
    "Ask": "Sor", "Labels": "Etiketler", "Sort": "Sırala",
    "View details →": "Ayrıntıları gör →", "View all {n} findings →": "{n} bulgunun tümünü gör →",
    "{n} rows": "{n} satır", "{n} more": "{n} daha", "{n} more — scroll to load": "{n} daha — yüklemek için kaydırın",
    "{n} targets": "{n} hedef", "{n} target": "{n} hedef", "1 target": "1 hedef",
    "{n} hosts": "{n} host", "{n} files": "{n} dosya", "Filter...": "Filtrele...",
    "Filter URLs...": "URL filtrele...", "Filter hosts...": "Host filtrele...",
    "Filter subdomains...": "Alt alan adı filtrele...", "Filter probes...": "Probe filtrele...",
    "Filter findings…": "Bulgu filtrele…", "Search node...": "Düğüm ara...",
    "No data recorded": "Kayıtlı veri yok", "None detected": "Tespit edilmedi",
    "Not identified": "Belirlenemedi", "No findings recorded.": "Kayıtlı bulgu yok.",

    # ── Dashboard ──────────────────────────────────────────────────────────
    "{n} subdomains · {n} alive hosts · {n} URLs collected":
        "{n} alt alan adı · {n} aktif host · {n} URL toplandı",
    "Overall risk": "Genel risk",
    "Highest severity across {n} findings": "{n} bulgu içindeki en yüksek önem",
    "Highest severity across {n} finding": "{n} bulgu içindeki en yüksek önem",
    "No rated findings.": "Derecelendirilmiş bulgu yok.",
    "Tech priority lists {n} host(s) to look at — not counted as findings.":
        "Teknoloji önceliği incelenecek {n} host listeliyor — bulgu olarak sayılmaz.",
    "Delta vs previous scan (baseline:": "Önceki taramaya göre fark (referans:",
    "Delta vs previous scan:": "Önceki taramaya göre fark:",
    "+{n} new": "+{n} yeni", "-{n} gone": "-{n} kaybolan",
    "Scan conditions:": "Tarama koşulları:",
    "of host probes answered {n}/{n} (WAF or rate limiting) · request-rate multiplier":
        "oranında host sorgusu {n}/{n} döndü (WAF veya hız sınırlama) · istek hızı çarpanı",
    "This scan did not finish every stage (": "Bu tarama tüm aşamaları tamamlamadı (",
    ") — stages fully completed:": ") — tamamen biten aşamalar:",
    ". Anything missing below may simply not have been scanned yet; resume with":
        ". Aşağıda eksik görünen her şey henüz taranmamış olabilir; devam etmek için:",
    "{n} URLs collapsed as the same shape (?id={n} and ?id={n})":
        "{n} URL aynı yapıda olduğu için birleştirildi (?id={n} ve ?id={n})",
    "{n} XSS URLs did not finish — they are not clean":
        "{n} XSS URL'si tamamlanmadı — bunlar temiz sayılmaz",
    "{n} URLs collapsed as the same shape (?id={n} and ?id={n}) · {n} XSS URLs did not finish — they are not clean":
        "{n} URL aynı yapıda olduğu için birleştirildi (?id={n} ve ?id={n}) · {n} XSS URL'si tamamlanmadı — bunlar temiz sayılmaz",
    "Look here first": "Önce buraya bakın",
    "{n} of {n} rated": "{n} / {n} derecelendirildi",
    "No findings yet — URLs, hosts and technology are not findings":
        "Henüz bulgu yok — URL, host ve teknoloji bilgileri bulgu değildir",
    "No findings yet. Run the scans in the Scan Center, then reload this report.":
        "Henüz bulgu yok. Tarama Merkezi'nden taramaları çalıştırın, ardından bu raporu yenileyin.",
    "Alive hosts": "Aktif host'lar", "Live hosts": "Aktif host'lar", "URLs": "URL'ler",
    "Live URLs": "Canlı URL'ler", "Param URLs": "Parametreli URL'ler", "Reflection": "Yansıma",
    "Sensitive": "Hassas", "API endpoints": "API endpoint'leri", "Admin / login": "Admin / giriş",
    "High-risk tech": "Yüksek riskli teknoloji", "Pipeline": "İşlem hattı",
    "Subs": "Alt alanlar", "Alive": "Aktif", "Params": "Parametreler", "Tech": "Teknoloji",
    "Posture": "Duruş", "Intel": "İstihbarat", "URL categories": "URL kategorileri",
    "WAF / CDN": "WAF / CDN", "No WAF detected": "WAF tespit edilmedi",
    "WAF / CDN detected": "WAF / CDN tespit edildi",

    # ── Executive summary ──────────────────────────────────────────────────
    "Print / PDF": "Yazdır / PDF",
    "Security Assessment Report": "Güvenlik Değerlendirme Raporu",
    "Report generated": "Rapor oluşturulma", "Scan window": "Tarama aralığı",
    "Scan status": "Tarama durumu", "Public IPs": "Genel IP'ler", "Open ports": "Açık portlar",
    "Key findings": "Temel bulgular", "Recommended actions": "Önerilen aksiyonlar",
    "Coverage and limitations": "Kapsam ve sınırlamalar",
    "Every finding is informational; none carries a risk rating.":
        "Tüm bulgular bilgi amaçlıdır; hiçbiri risk derecesi taşımıyor.",
    "The stages that ran recorded no findings. That is not evidence the target is free of vulnerabilities; see Coverage and limitations.":
        "Çalışan aşamalar bulgu kaydetmedi. Bu, hedefin zafiyetsiz olduğunun kanıtı değildir; Kapsam ve sınırlamalar bölümüne bakın.",
    "The scan stopped before every planned stage finished, so results are incomplete.":
        "Tarama planlanan tüm aşamalar bitmeden durdu; sonuçlar eksiktir.",
    "Automated testing finds a subset of issues; business-logic, authorization and chained attacks need manual review. Every finding should be confirmed before it is reported.":
        "Otomatik testler sorunların yalnızca bir kısmını bulur; iş mantığı, yetkilendirme ve zincirleme saldırılar manuel inceleme gerektirir. Her bulgu raporlanmadan önce doğrulanmalıdır.",
    "No remediation actions required by the findings recorded.":
        "Kaydedilen bulgular herhangi bir düzeltme aksiyonu gerektirmiyor.",
    "Scope": "Kapsam", "Roots": "Kökler", "Include": "Dahil", "Exclude": "Hariç",
    "Methodology": "Metodoloji", "Scope rules": "Kapsam kuralları",
    "Detailed findings": "Ayrıntılı bulgular",

    # ── Findings list / drawer ─────────────────────────────────────────────
    "Every issue from the scans, posture checks and threat intelligence in one list. Select a row for detail, remediation and triage; status and notes stay in this browser and go into the exports.":
        "Taramalar, duruş kontrolleri ve tehdit istihbaratından gelen tüm sorunlar tek listede. Ayrıntı, düzeltme ve triyaj için bir satır seçin; durum ve notlar bu tarayıcıda saklanır ve dışa aktarımlara eklenir.",
    "Posture ({n})": "Duruş ({n})",
    "Hide false positives": "Yanlış pozitifleri gizle",
    "No finding matches this filter.": "Bu filtreye uyan bulgu yok.",
    "Analyst note (kept in this browser, included in exports)":
        "Analist notu (bu tarayıcıda saklanır, dışa aktarımlara eklenir)",
    "Analyst note:": "Analist notu:",
    "PoC URL": "PoC URL", "Proof of concept": "Kavram kanıtı (PoC)",
    "Triage": "Triyaj", "Details": "Ayrıntılar", "File": "Dosya",
    "Template": "Şablon", "Open redirect": "Open redirect", "JS secret": "JS gizli anahtarı",
    "Takeover": "Takeover", "Cloud bucket": "Bulut bucket", "Threat intel": "Tehdit istihbaratı",

    # ── Site map ───────────────────────────────────────────────────────────
    "title": "başlık", "server": "sunucu", "technology": "teknoloji", "ports": "portlar",
    "findings": "bulgular", "hosts": "host'lar",
    "Registration": "Kayıt", "Registrar": "Kayıt kuruluşu", "Organization": "Kuruluş",
    "Published": "Yayınlanma", "Expires": "Bitiş", "Infrastructure": "Altyapı",
    "Address": "Adres", "DNS provider": "DNS sağlayıcı", "Name servers": "Ad sunucuları",
    "Edge server": "Uç sunucu", "Technology": "Teknoloji", "Contacts on the site": "Sitedeki iletişim bilgileri",
    "Email": "E-posta", "Phone": "Telefon", "Edge protection by host": "Host bazında uç koruma",
    "Probe data not available": "Probe verisi yok", "Technology scan not performed": "Teknoloji taraması yapılmadı",

    # ── Threat map ─────────────────────────────────────────────────────────
    "node size = risk · ⛉ = WAF": "düğüm boyutu = risk · ⛉ = WAF",
    "Alive only": "Yalnızca aktif",
    "{n} subdomains · {n} alive · {n} nodes · drag, scroll, hover a host for IP, WAF, technology and ports":
        "{n} alt alan adı · {n} aktif · {n} düğüm · sürükleyin, kaydırın; IP, WAF, teknoloji ve portlar için bir host'un üzerine gelin",
    "Threat Map needs d3.js. vendor/d3-7.9.0.min.js was missing when this report was built, and the CDN copy could not be loaded.":
        "Tehdit Haritası d3.js gerektirir. Rapor oluşturulurken vendor/d3-7.9.0.min.js yoktu ve CDN kopyası yüklenemedi.",
    "Everything else in this report works offline.": "Bu rapordaki diğer her şey çevrimdışı çalışır.",

    # ── Recon / subdomains / alive ─────────────────────────────────────────
    "HTTP Probe": "HTTP Probe", "Service detection": "Servis tespiti",
    "Technology fingerprint": "Teknoloji parmak izi", "WAF detection": "WAF tespiti",
    "Server": "Sunucu", "Collected output": "Toplanan çıktı",
    "{n} unique subdomains discovered": "{n} benzersiz alt alan adı bulundu",
    "Discovery sources": "Keşif kaynakları",
    "{n} responsive hosts": "{n} yanıt veren host",
    "HTTP status": "HTTP durumu",

    # ── URL discovery ──────────────────────────────────────────────────────
    "URL Discovery": "URL Keşfi",
    "{n} unique URLs · {n} sources · {n} live": "{n} benzersiz URL · {n} kaynak · {n} canlı",
    "{n} unique URLs · {n} sources": "{n} benzersiz URL · {n} kaynak",
    "All is the unique in-scope set (each URL once).": "Tümü, kapsamdaki benzersiz kümedir (her URL bir kez).",
    "A source tab lists only URLs from that pass that are also in All, so a source cannot be larger than All.":
        "Bir kaynak sekmesi yalnızca o geçişten gelen ve Tümü içinde de bulunan URL'leri listeler; bu yüzden bir kaynak Tümü'nden büyük olamaz.",
    "Historical URL discovery": "Geçmiş URL keşfi", "Deep URL discovery": "Derin URL keşfi",
    "Archive URL discovery": "Arşiv URL keşfi", "Crawl URL discovery": "Crawl URL keşfi",
    "Spider URL discovery": "Spider URL keşfi", "Common crawl": "Common Crawl",
    "Indexed URL discovery": "İndekslenmiş URL keşfi", "Threat-intel URL discovery": "Tehdit istihbaratı URL keşfi",
    "removed {n}%, and live URLs are spread through the list — dead archive URLs, not a prefix-only probe.":
        "%{n} kaldırıldı ve canlı URL'ler listeye yayılmış durumda — bunlar ölü arşiv URL'leri, yalnızca baştaki kısmı yanıtlayan bir probe değil.",
    "removed {n}% and the live URLs all sit in the first part of the list — the probe was rate-limited, not a dead corpus":
        "%{n} kaldırıldı ve canlı URL'lerin tamamı listenin ilk kısmında — probe hız sınırlamasına takıldı, havuz ölü değil",
    "⚠ Dead-URL pruning was": "⚠ Ölü URL ayıklama", "discarded": "yok sayıldı",
    "tab is the full unpruned list, so it may include dead/{n} URLs. Lower":
        "sekmesi ayıklanmamış tam listedir, bu yüzden ölü/{n} URL'ler içerebilir. Bu durum tekrarlarsa",
    "or set": "değerini düşürün veya", "if this repeats.": "ayarlayın.",
    "✓ Dead-URL pruning: {n} URLs collected →": "✓ Ölü URL ayıklama: {n} URL toplandı →",
    "{n} removed": "{n} kaldırıldı",
    "(filtered: {n} or unreachable) → {n} live. The": "(filtrelendi: {n} veya erişilemez) → {n} canlı.",
    "Live": "Canlı", "tab is that shorter list.": "sekmesi bu kısa listedir.",
    "stays the unique set from every source.": "ise tüm kaynaklardan gelen benzersiz küme olarak kalır.",
    "(settings.prune_dead_urls in config.yaml)": "(config.yaml içinde settings.prune_dead_urls)",
    "⚠ Dead-URL pruning was enabled but did not run (HTTP probing was unavailable) — All may include dead/{n} URLs.":
        "⚠ Ölü URL ayıklama etkindi ama çalışmadı (HTTP probing kullanılamadı) — Tümü ölü/{n} URL'ler içerebilir.",
    "Dead-URL pruning is disabled (tools.prune_dead_urls: false in config.yaml) — All may include dead/{n} URLs.":
        "Ölü URL ayıklama kapalı (config.yaml içinde tools.prune_dead_urls: false) — Tümü ölü/{n} URL'ler içerebilir.",
    "All ({n})": "Tümü ({n})", "Live ({n})": "Canlı ({n})",
    "Historical URLs ({n})": "Geçmiş URL'ler ({n})", "Deep URL discovery ({n})": "Derin URL keşfi ({n})",
    "Archive URLs ({n})": "Arşiv URL'leri ({n})", "Crawl URLs ({n})": "Crawl URL'leri ({n})",
    "Spider URLs ({n})": "Spider URL'leri ({n})", "Common crawl URLs ({n})": "Common Crawl URL'leri ({n})",
    "Indexed URLs ({n})": "İndekslenmiş URL'ler ({n})", "Threat-intel URLs ({n})": "Tehdit istihbaratı URL'leri ({n})",
    "Common crawl URLs": "Common Crawl URL'leri", "Indexed URLs": "İndekslenmiş URL'ler",
    "Threat-intel URLs": "Tehdit istihbaratı URL'leri",
    "Show the scanner text output ({n} lines)": "Tarayıcının metin çıktısını göster ({n} satır)",

    # ── Proxy ──────────────────────────────────────────────────────────────
    "{n} live URLs · click one for the request and response":
        "{n} canlı URL · istek ve yanıt için birine tıklayın",
    "Request": "İstek", "Response": "Yanıt", "Raw Request": "Ham istek",
    "Select a URL on the left.": "Soldan bir URL seçin.",
    "Open this report through the local bridge to load the response.":
        "Yanıtı yüklemek için bu raporu yerel köprü üzerinden açın.",
    "waiting for the server…": "sunucu bekleniyor…", "request failed": "istek başarısız",
    "(empty response)": "(boş yanıt)",

    # ── Parameters / categorised ───────────────────────────────────────────
    "{n} unique params across {n} URLs": "{n} URL genelinde {n} benzersiz parametre",
    "common injection target ·": "yaygın enjeksiyon hedefi ·",
    "filter/search params ·": "filtre/arama parametreleri ·", "general params": "genel parametreler",
    "Parameter": "Parametre", "Occurrences": "Geçiş sayısı",
    "Categorised URLs": "Kategorize URL'ler",
    "URL pattern analysis · {n} total URLs": "URL desen analizi · toplam {n} URL",
    "┆ after separator = vulnerability patterns": "┆ ayraçtan sonrası = zafiyet desenleri",
    "SQLi": "SQLi", "Admin": "Admin", "Login": "Giriş", "Forms": "Formlar", "Auth": "Kimlik doğrulama",
    "Upload": "Yükleme", "Debug": "Debug",
    "Reflected, DOM and stored candidates. One URL per parameter.":
        "Reflected, DOM ve stored adaylar. Parametre başına bir URL.",
    "Redirect parameters, one URL each. These are not sent to the XSS scan.":
        "Yönlendirme parametreleri, her biri için bir URL. Bunlar XSS taramasına gönderilmez.",
    "One URL per parameter that looks like a query, or a URL that already shows a SQL error.":
        "Sorgu gibi görünen her parametre için bir URL veya zaten SQL hatası gösteren bir URL.",
    "All URLs with query strings": "Sorgu dizesi içeren tüm URL'ler",
    ".env · .git · backups · credentials": ".env · .git · yedekler · kimlik bilgileri",
    "Admin/dashboard/management panels": "Admin/kontrol paneli/yönetim panelleri",
    "Authentication & SSO endpoints": "Kimlik doğrulama ve SSO endpoint'leri",
    "REST · GraphQL · RPC · webhooks": "REST · GraphQL · RPC · webhook'lar",
    "PHP · ASP · JSP form handlers": "PHP · ASP · JSP form işleyicileri",
    "Uncategorised": "Kategorisiz", "No categorised URLs yet": "Henüz kategorize URL yok",
    "IDOR — id/uid/order_id numeric/hash params": "IDOR — id/uid/order_id sayısal/hash parametreleri",
    "Local File Inclusion — file/path/template params": "Local File Inclusion — file/path/template parametreleri",
    "Remote Code Execution — cmd/exec/system params": "Remote Code Execution — cmd/exec/system parametreleri",
    "SSRF — url/host/endpoint params": "SSRF — url/host/endpoint parametreleri",
    "Server-Side Template Injection candidates": "Server-Side Template Injection adayları",
    "XML/XXE potential endpoints": "Olası XML/XXE endpoint'leri",
    "Token/API key/JWT param URLs": "Token/API anahtarı/JWT parametreli URL'ler",
    "JSONP callback param URLs": "JSONP callback parametreli URL'ler",
    "Debug/Swagger/Actuator/phpinfo pages": "Debug/Swagger/Actuator/phpinfo sayfaları",
    "File upload endpoints": "Dosya yükleme endpoint'leri",
    "WebSocket/Realtime endpoints": "WebSocket/gerçek zamanlı endpoint'ler",
    "GraphQL endpoints": "GraphQL endpoint'leri", "Injection points": "Enjeksiyon noktaları",
    "Versioned API": "Sürümlü API",

    # ── Scan center ────────────────────────────────────────────────────────
    "On-demand active scans · one click each": "İsteğe bağlı aktif taramalar · her biri tek tıkla",
    "Recon collects subdomains, URLs, technology, ports, security posture and threat intelligence, then writes this report.":
        "Keşif; alt alan adlarını, URL'leri, teknolojiyi, portları, güvenlik duruşunu ve tehdit istihbaratını toplar, ardından bu raporu yazar.",
    "The other cards are the slow tests — JS analysis, API discovery, XSS, template scan, open redirect, CORS, takeover and cloud buckets — run one at a time against that corpus.":
        "Diğer kartlar yavaş testlerdir — JS analizi, API keşfi, XSS, şablon taraması, open redirect, CORS, takeover ve bulut bucket'ları — bu havuza karşı tek tek çalıştırılır.",
    "Each writes back into this report; the page reloads when a scan finishes.":
        "Her biri sonuçlarını bu rapora yazar; tarama bitince sayfa yeniden yüklenir.",
    "Requires the report to be open through the local bridge (":
        "Raporun yerel köprü üzerinden açılmış olması gerekir (",
    ", started automatically after recon). Opened as a plain file, the Run buttons are inert.":
        ", keşiften sonra otomatik başlar). Düz dosya olarak açıldığında Çalıştır düğmeleri çalışmaz.",
    "JS Analysis": "JS Analizi",
    "Download every in-scope JavaScript file and extract endpoints and secrets. No recon-time cap.":
        "Kapsamdaki tüm JavaScript dosyalarını indirir, endpoint'leri ve gizli anahtarları çıkarır. Keşif süresi sınırı yoktur.",
    "{n} secret candidate(s) · {n}s": "{n} gizli anahtar adayı · {n}sn",
    "{n} secret candidate(s) · {n}m": "{n} gizli anahtar adayı · {n}dk",
    "GraphQL, Swagger and OpenAPI against the URL corpus collected in recon.":
        "Keşifte toplanan URL havuzu üzerinde GraphQL, Swagger ve OpenAPI.",
    "Completed — no findings": "Tamamlandı — bulgu yok",
    "Completed — no findings · {n}s": "Tamamlandı — bulgu yok · {n}sn",
    "Completed — no findings · {n}m": "Tamamlandı — bulgu yok · {n}dk",
    "Completed — no findings · {n}h {n}m": "Tamamlandı — bulgu yok · {n}sa {n}dk",
    "Completed — no findings · {n}m (interrupted — may be incomplete)":
        "Tamamlandı — bulgu yok · {n}dk (kesildi — eksik olabilir)",
    "Completed — no findings · {n}s (interrupted — may be incomplete)":
        "Tamamlandı — bulgu yok · {n}sn (kesildi — eksik olabilir)",
    "(interrupted — may be incomplete)": "(kesildi — eksik olabilir)",
    "XSS Testing": "XSS Testi",
    "Reflected / stored XSS on the high-value URLs, with headless alert proof.":
        "Yüksek değerli URL'lerde reflected / stored XSS, headless alert kanıtıyla.",
    "Template Scan": "Şablon Taraması",
    "CVE and injection templates over the full live-URL corpus.":
        "Tüm canlı URL havuzu üzerinde CVE ve enjeksiyon şablonları.",
    "Redirect parameters checked with a canary host. Confirmed only when Location leaves the site.":
        "Yönlendirme parametreleri canary host ile kontrol edilir. Yalnızca Location siteden çıktığında doğrulanır.",
    "Network / Port": "Ağ / Port",
    "Runs during recon: port discovery, then service detection. Re-run here for a fresh pass.":
        "Keşif sırasında çalışır: önce port keşfi, sonra servis tespiti. Yeni bir geçiş için buradan yeniden çalıştırın.",
    "{n} open port(s) · {n}m": "{n} açık port · {n}dk", "{n} open port(s) · {n}s": "{n} açık port · {n}sn",
    "Service / Version": "Servis / Sürüm",
    "Cross-origin resource-sharing misconfiguration on the alive hosts.":
        "Aktif host'larda cross-origin resource sharing (CORS) yanlış yapılandırması.",
    "Not scanned yet — press Run.": "Henüz taranmadı — Çalıştır'a basın.",
    "Subdomain Takeover": "Subdomain Takeover",
    "Dangling-CNAME takeover check across the discovered subdomains.":
        "Bulunan alt alan adlarında sahipsiz CNAME (dangling) takeover kontrolü.",
    "Cloud Bucket": "Bulut Bucket",
    "cloud_enum tries the target name on AWS S{n}, Azure and Google Cloud. Open listings are recorded. Nothing is uploaded.":
        "cloud_enum hedef adını AWS S{n}, Azure ve Google Cloud üzerinde dener. Açık listelemeler kaydedilir. Hiçbir şey yüklenmez.",
    "Runs during recon: security headers, cookie flags, TLS certificate and protocols, SPF and DMARC.":
        "Keşif sırasında çalışır: güvenlik başlıkları, çerez bayrakları, TLS sertifikası ve protokolleri, SPF ve DMARC.",
    "{n} finding(s) · {n}s": "{n} bulgu · {n}sn", "{n} finding(s) · {n}m": "{n} bulgu · {n}dk",
    "Threat Intelligence": "Tehdit İstihbaratı",
    "Runs during recon: Shodan InternetDB, ASN, OTX, urlscan.io, RDAP; VirusTotal and URLhaus with a key.":
        "Keşif sırasında çalışır: Shodan InternetDB, ASN, OTX, urlscan.io, RDAP; anahtar varsa VirusTotal ve URLhaus.",
    "Completed — no findings · {n}s ": "Tamamlandı — bulgu yok · {n}sn",
    "ZAP Active Scan": "ZAP Aktif Taraması",
    "OWASP ZAP spider, passive and active rules (SQL injection, XSS, path traversal, command injection and more) over the recon corpus.":
        "Keşif havuzu üzerinde OWASP ZAP spider, pasif ve aktif kurallar (SQL injection, XSS, path traversal, command injection ve daha fazlası).",
    "With credentials, ZAP finds the login form, signs in and tests the pages behind it.":
        "Kimlik bilgileri verilirse ZAP giriş formunu bulur, oturum açar ve arkasındaki sayfaları da test eder.",
    "OWASP ZAP spider, passive and active rules": "OWASP ZAP spider, pasif ve aktif kurallar",
    "Credentials (optional)": "Kimlik bilgileri (isteğe bağlı)",
    "Username / e-mail": "Kullanıcı adı / e-posta", "Password": "Parola",
    "Login page URL": "Giriş sayfası URL'si",
    "empty = find the login form automatically": "boş = giriş formunu otomatik bul",
    "Session cookie": "Oturum çerezi",
    "name=value; name{n}=value{n} (instead of a login)": "ad=değer; ad{n}=değer{n} (giriş yerine)",
    "Used for this run only and not saved. ZAP opens the login page in headless Firefox, fills the fields and checks that the session works.":
        "Yalnızca bu çalıştırmada kullanılır, kaydedilmez. ZAP giriş sayfasını headless Firefox'ta açar, alanları doldurur ve oturumun çalıştığını kontrol eder.",
    "Active scan: sends attack payloads and submits forms. Run it only against targets you are authorized to test.":
        "Aktif tarama: saldırı payload'ları gönderir ve formları gönderir. Yalnızca test etme yetkiniz olan hedeflere karşı çalıştırın.",
    "(found automatically)": "(otomatik bulundu)",
    "waiting for results…": "sonuçlar bekleniyor…", "running…": "çalışıyor…",
    "error": "hata", "bridge error": "köprü hatası",
    "done — refreshing this report…": "bitti — rapor yenileniyor…",
    "stopped — refreshing this report…": "durduruldu — rapor yenileniyor…",
    "⚠ scan error — see the console": "⚠ tarama hatası — konsola bakın",

    # ── Template scan (nuclei) ─────────────────────────────────────────────
    "Scan was interrupted (Ctrl+C):": "Tarama kesildi (Ctrl+C):",
    "not all targets/templates were tested": "tüm hedefler/şablonlar test edilmedi",
    "not all targets were tested": "tüm hedefler test edilmedi",
    "Risk Level": "Risk Seviyesi",
    "Template vulnerability scan over the full live URL corpus (alive host roots + every live URL found by the crawl)":
        "Tüm canlı URL havuzu üzerinde şablon zafiyet taraması (aktif host kökleri + crawl ile bulunan her canlı URL)",
    "Scan completed — {n} findings.": "Tarama tamamlandı — {n} bulgu.",
    "Scan stopped early (Ctrl+C). Findings may be incomplete; targets that did not finish are not clean.":
        "Tarama erken durduruldu (Ctrl+C). Bulgular eksik olabilir; tamamlanmayan hedefler temiz sayılmaz.",
    "— this does NOT necessarily mean the target is clean; the scan may not have completed.":
        "— bu, hedefin temiz olduğu anlamına GELMEZ; tarama tamamlanmamış olabilir.",
    "Template scan not run.": "Şablon taraması çalıştırılmadı.",
    "The template scan exited with an error:": "Şablon taraması hatayla sonlandı:",
    "Raw scanner output:": "Ham tarayıcı çıktısı:",

    # ── XSS ────────────────────────────────────────────────────────────────
    "XSS Findings": "XSS Bulguları", "Dialog confirmed": "Dialog doğrulandı",
    "Scanner verified (no dialog capture)": "Tarayıcı doğruladı (dialog yakalanmadı)",
    "Unconfirmed (reflected/grep only)": "Doğrulanmadı (yalnızca reflected/grep)",
    "Reflected & DOM XSS candidates from dalfox scan.": "dalfox taramasından reflected ve DOM XSS adayları.",
    "means a headless replay actually fired a dialog.": "headless tekrar oynatmada gerçekten bir dialog tetiklendiği anlamına gelir.",
    "Scanner verified": "Tarayıcı doğruladı",
    "means dalfox marked the payload as breaking out of context, but this run has no dialog screenshot.":
        "dalfox'un payload'ı bağlamdan kaçmış olarak işaretlediği, ancak bu çalıştırmada dialog ekran görüntüsü olmadığı anlamına gelir.",
    "Reflected/Grep match": "Reflected/Grep eşleşmesi",
    "only means the payload text came back unescaped — open the PoC URL yourself before reporting it.":
        "yalnızca payload metninin escape edilmeden geri döndüğü anlamına gelir — raporlamadan önce PoC URL'sini kendiniz açın.",
    "XSS testing completed — {n} reflected/DOM XSS on the tested parameters.":
        "XSS testi tamamlandı — test edilen parametrelerde {n} reflected/DOM XSS.",
    "Blind XSS callback": "Blind XSS callback",
    "was active during this scan — no out-of-band callbacks received. This does not rule out blind XSS: a stored payload may still fire later (e.g. when an admin views it) after the callback stopped listening.":
        "bu tarama boyunca aktifti — out-of-band callback alınmadı. Bu, blind XSS ihtimalini dışlamaz: stored bir payload, callback dinlemeyi bıraktıktan sonra (ör. bir admin görüntülediğinde) yine tetiklenebilir.",
    "All targeted URLs": "Hedeflenen tüm URL'ler",
    "({n} queued —": "({n} kuyrukta —", "{n} vulnerable": "{n} zafiyetli", "{n} clean": "{n} temiz",
    "/ {n} time ran out / {n} not started / {n} same parameter skipped)":
        "/ {n} süre doldu / {n} başlamadı / {n} aynı parametre atlandı)",
    "Only a URL dalfox finished with no finding is clean.": "Yalnızca dalfox'un bulgusuz bitirdiği URL temizdir.",
    "If the time budget hit mid-URL, that row says the URL did not finish.":
        "Süre bütçesi URL ortasında dolduysa o satır URL'nin tamamlanmadığını belirtir.",
    "A URL the scan never reached says not started.": "Taramanın hiç ulaşmadığı URL 'başlamadı' olarak görünür.",
    "Extra values of a parameter that already has a finding are skipped.":
        "Zaten bulgusu olan bir parametrenin ek değerleri atlanır.",
    "Base URL": "Temel URL", "Payload(s) that hit": "İsabet eden payload(lar)",
    "Payload": "Payload", "Payload hits": "Payload isabetleri", "All payload hits": "Tüm payload isabetleri",
    "Time ran out — this URL did not finish": "Süre doldu — bu URL tamamlanmadı",
    "Same parameter already confirmed": "Aynı parametre zaten doğrulandı",
    "Confirmed (dialog fired)": "Doğrulandı (dialog tetiklendi)", "Confirmed XSS": "Doğrulanmış XSS",
    "Verified XSS": "Doğrulanmış XSS", "Verified (scanner)": "Doğrulandı (tarayıcı)",
    "Verified (ReconX replay)": "Doğrulandı (ReconX tekrar oynatma)", "Reflected": "Reflected",
    "Grep match": "Grep eşleşmesi", "Reflected — verify context": "Reflected — bağlamı doğrulayın",
    "Unconfirmed — check context": "Doğrulanmadı — bağlamı kontrol edin",
    "Reflection context (dalfox evidence)": "Yansıma bağlamı (dalfox kanıtı)",
    "Vulnerable — ready-to-open PoC URLs": "Zafiyetli — açılmaya hazır PoC URL'leri",
    "Full PoC URL — click ⧉ to copy": "Tam PoC URL — kopyalamak için ⧉'ye tıklayın",
    "PoC URL — click ⧉ to copy": "PoC URL — kopyalamak için ⧉'ye tıklayın",
    "PoC URL (full — copy button →)": "PoC URL (tam — kopyala düğmesi →)",
    "Screenshots": "Ekran görüntüleri",
    "Headless Chrome opened this URL. The banner in the screenshot marks the verified payload on the page.":
        "Headless Chrome bu URL'yi açtı. Ekran görüntüsündeki bant, sayfadaki doğrulanmış payload'ı işaretler.",
    "Open this URL in a browser — the JavaScript dialog fires on load. Screenshot below is the headless-Chrome replay ReconX captured.":
        "Bu URL'yi tarayıcıda açın — JavaScript dialog'u yüklenince tetiklenir. Aşağıdaki ekran görüntüsü ReconX'in yakaladığı headless Chrome tekrar oynatmasıdır.",
    "XSS scan not run.": "XSS taraması çalıştırılmadı.",
    "XSS testing exited with an error:": "XSS testi hatayla sonlandı:",
    "XSS testing reached its time budget and was stopped.": "XSS testi süre bütçesine ulaştı ve durduruldu.",
    "XSS testing found {n} — but the run took real time across several targets.":
        "XSS testi {n} buldu — ancak çalıştırma birden çok hedefte gerçek süre harcadı.",
    "Treat this as \"inconclusive\", not \"clean\"": "Bunu \"temiz\" değil, \"sonuçsuz\" olarak değerlendirin",
    "The target most likely rate-limited the liveness probe.": "Hedef büyük olasılıkla canlılık sorgusunu hız sınırlamasına takmıştır.",
    "Blind XSS CONFIRMED": "Blind XSS DOĞRULANDI",

    # ── Open redirect ──────────────────────────────────────────────────────
    "URLs tested": "Test edilen URL'ler",
    "Each redirect-like parameter is injected with a canary host; a finding is confirmed only when the target returns a":
        "Yönlendirme benzeri her parametreye bir canary host enjekte edilir; bulgu yalnızca hedef, o canary'ye işaret eden alan dışı bir",
    "header pointing off-domain to that canary — a replayable proof, not just \"a redirect happened\".":
        "başlığı döndürdüğünde doğrulanır — yalnızca \"bir yönlendirme oldu\" değil, tekrar oynatılabilir bir kanıt.",
    "✓ No parameter followed the canary off-domain — no confirmed open redirect.":
        "✓ Hiçbir parametre canary'yi alan dışına izlemedi — doğrulanmış open redirect yok.",
    "Confirmed redirect (Location)": "Doğrulanmış yönlendirme (Location)",
    "Original URL": "Orijinal URL", "Redirects to": "Yönlendirdiği yer",
    "interrupted — coverage may be partial": "kesildi — kapsam kısmi olabilir",

    # ── Extra checks ───────────────────────────────────────────────────────
    "Extra Security Checks": "Ek Güvenlik Kontrolleri",
    "Extra checks (stage {n}) not performed": "Ek kontroller (aşama {n}) yapılmadı",
    "No CORS misconfiguration found": "CORS yanlış yapılandırması bulunmadı",
    "No subdomain takeover risk found": "Subdomain takeover riski bulunmadı",
    "No open or protected bucket for these names": "Bu adlar için açık veya korumalı bucket yok",
    "CORS misconfiguration": "CORS yanlış yapılandırması", "Public Buckets": "Genel bucket'lar",
    "Reflected Origin or wildcard with credentials — headers inspected only, no exploit attempted":
        "Credentials ile yansıtılan Origin veya wildcard — yalnızca başlıklar incelendi, istismar denenmedi",
    "CNAME fingerprint and HTTP body signature matched — detection only, no takeover attempted":
        "CNAME parmak izi ve HTTP gövde imzası eşleşti — yalnızca tespit, takeover denenmedi",

    # ── API discovery ──────────────────────────────────────────────────────
    "{n} live · {n} pattern hits · {n} probed — GraphQL / Swagger / OpenAPI":
        "{n} canlı · {n} desen eşleşmesi · {n} probe — GraphQL / Swagger / OpenAPI",
    "Live Endpoints": "Canlı Endpoint'ler", "Probed": "Denenen", "Probes ({n})": "Probe'lar ({n})",
    "{n} live API endpoint(s) confirmed": "{n} canlı API endpoint'i doğrulandı",
    "— exposed schema / introspectable GraphQL. Verify what they leak and whether auth is required.":
        "— açık şema / introspection'a açık GraphQL. Neyi sızdırdıklarını ve kimlik doğrulama gerekip gerekmediğini doğrulayın.",
    "Scanned — no GraphQL, Swagger or OpenAPI endpoints in the collected URLs.":
        "Tarandı — toplanan URL'lerde GraphQL, Swagger veya OpenAPI endpoint'i yok.",
    "Not scanned yet. Run": "Henüz taranmadı. Çalıştırın:",
    "from the Scan Center once the URL corpus is in this report.":
        "— URL havuzu bu rapora girdikten sonra Tarama Merkezi'nden.",

    # ── JS secrets ─────────────────────────────────────────────────────────
    "Endpoints & secrets harvested from JavaScript": "JavaScript'ten toplanan endpoint'ler ve gizli anahtarlar",
    "Endpoints & secrets harvested from JavaScript · {n} real · {n} unclassified · {n} public-by-design · {n} not a credential":
        "JavaScript'ten toplanan endpoint'ler ve gizli anahtarlar · {n} gerçek · {n} sınıflandırılmamış · {n} tasarım gereği herkese açık · {n} kimlik bilgisi değil",
    "Endpoints": "Endpoint'ler", "Candidates": "Adaylar", "Real credentials": "Gerçek kimlik bilgileri",
    "Unclassified": "Sınıflandırılmamış",
    "Each candidate is graded by an auditable pattern table (": "Her aday denetlenebilir bir desen tablosuyla derecelendirilir (",
    "grants access,": "erişim sağlar,", "public by design": "tasarım gereği herkese açık",
    "is meant to ship in client-side JS (Stripe pk_, Google Maps/Firebase browser keys, reCAPTCHA site keys),":
        "istemci tarafı JS'te bulunması amaçlanır (Stripe pk_, Google Maps/Firebase tarayıcı anahtarları, reCAPTCHA site anahtarları),",
    "not a credential": "kimlik bilgisi değil",
    "is a hash/uuid/placeholder. Anything the table cannot identify stays":
        "bir hash/uuid/yer tutucudur. Tablonun tanımlayamadığı her şey tahmin edilmek yerine",
    "unclassified": "sınıflandırılmamış", "rather than being guessed.": "olarak kalır.",
    "Graded ({n})": "Derecelendirilen ({n})", "Endpoints ({n})": "Endpoint'ler ({n})",
    "All candidates ({n})": "Tüm adaylar ({n})", "Verdict": "Karar", "Why": "Neden",
    "Source JS": "Kaynak JS", "Endpoint": "Endpoint", "Secret": "Gizli anahtar",
    "No JS secrets found": "JS gizli anahtarı bulunamadı",
    "from the Scan Center — it downloads every in-scope script and reads it without the recon time cap.":
        "— Tarama Merkezi'nden; kapsamdaki her script'i indirir ve keşif süresi sınırı olmadan okur.",
    "REAL — treat as leaked": "GERÇEK — sızmış kabul edin", "UNKNOWN": "BİLİNMİYOR",
    "unclassified — review": "sınıflandırılmamış — inceleyin",
    "plain word or identifier, not credential-shaped": "düz kelime veya tanımlayıcı, kimlik bilgisi biçiminde değil",
    "hex value with no telling context": "belirleyici bağlamı olmayan hex değer",
    "unrecognised value the code itself labels as a secret": "kodun kendisinin gizli anahtar olarak etiketlediği tanınmayan değer",
    "unrecognised value under a secret-like label": "gizli anahtar benzeri etiket altındaki tanınmayan değer",
    "no rule matched": "eşleşen kural yok",
    "JWT hard-coded in client code — check its claims and expiry":
        "İstemci koduna gömülü JWT — claim'lerini ve süresini kontrol edin",

    # ── Tech priority ──────────────────────────────────────────────────────
    "{n} hosts by tech score": "teknoloji puanına göre {n} host",
    "High Risk": "Yüksek Risk", "Technologies": "Teknolojiler",
    "High-Risk Technologies": "Yüksek Riskli Teknolojiler",

    # ── Security posture ───────────────────────────────────────────────────
    "HTTP security headers, cookie flags, TLS and e-mail DNS": "HTTP güvenlik başlıkları, çerez bayrakları, TLS ve e-posta DNS",
    "Issues ({n})": "Sorunlar ({n})", "Headers": "Başlıklar", "E-mail DNS": "E-posta DNS",
    "Check": "Kontrol", "Origin": "Origin", "Framing": "Çerçeveleme", "Referrer": "Referrer",
    "Certificate": "Sertifika", "Issuer": "Veren", "Days": "Gün", "Negotiated": "Anlaşılan",
    "Domain": "Alan adı", "No posture weakness found": "Duruş zayıflığı bulunmadı",
    "No origin checked": "Hiç origin kontrol edilmedi", "No HTTPS host checked": "Hiç HTTPS host kontrol edilmedi",
    "E-mail DNS not checked (IP target or posture.email: false)":
        "E-posta DNS kontrol edilmedi (IP hedefi veya posture.email: false)",
    "No HTTPS": "HTTPS yok", "no MX": "MX yok", "MX present": "MX var",
    "No SPF record": "SPF kaydı yok", "No DMARC record": "DMARC kaydı yok",
    "— headers of an error page are not judged": "— hata sayfasının başlıkları değerlendirilmez",

    # Posture / CTI check titles and fixes (reconx_posture.py, reconx_cti.py)
    "TLS certificate is not trusted": "TLS sertifikası güvenilir değil",
    "Install a certificate from a public CA that covers the host name, with the full intermediate chain, and renew it before it expires.":
        "Host adını kapsayan, genel bir CA'dan alınmış ve ara sertifika zinciri eksiksiz bir sertifika kurun; süresi dolmadan yenileyin.",
    "TLS certificate expires within {n} days": "TLS sertifikasının süresi {n} gün içinde doluyor",
    "Renew the certificate now and automate renewal (ACME / certbot or the CA's API).":
        "Sertifikayı şimdi yenileyin ve yenilemeyi otomatikleştirin (ACME / certbot veya CA'nın API'si).",
    "Content-Security-Policy header missing": "Content-Security-Policy başlığı eksik",
    "Define a Content-Security-Policy that limits script sources (start with default-src 'self'; object-src 'none'; base-uri 'self') and tighten it per page.":
        "Script kaynaklarını sınırlayan bir Content-Security-Policy tanımlayın (default-src 'self'; object-src 'none'; base-uri 'self' ile başlayın) ve sayfa bazında sıkılaştırın.",
    "Content-Security-Policy allows inline or wildcard scripts": "Content-Security-Policy inline veya wildcard script'lere izin veriyor",
    "Remove 'unsafe-inline', 'unsafe-eval' and * from script-src; use nonces or hashes for the inline scripts the page needs.":
        "script-src'den 'unsafe-inline', 'unsafe-eval' ve * değerlerini kaldırın; sayfanın ihtiyaç duyduğu inline script'ler için nonce veya hash kullanın.",
    "Cookie set over HTTPS without the Secure flag": "HTTPS üzerinden Secure bayrağı olmadan ayarlanan çerez",
    "Add the Secure attribute to every cookie set by an HTTPS site.":
        "HTTPS sitesinin ayarladığı her çereze Secure özniteliğini ekleyin.",
    "Session-like cookie without the HttpOnly flag": "HttpOnly bayrağı olmayan oturum benzeri çerez",
    "Add HttpOnly to session and authentication cookies so scripts cannot read them.":
        "Script'lerin okuyamaması için oturum ve kimlik doğrulama çerezlerine HttpOnly ekleyin.",
    "Cookie without a SameSite attribute": "SameSite özniteliği olmayan çerez",
    "Set SameSite=Lax (or Strict) on cookies; use SameSite=None only with Secure and only where a cross-site flow needs it.":
        "Çerezlerde SameSite=Lax (veya Strict) ayarlayın; SameSite=None değerini yalnızca Secure ile ve yalnızca cross-site bir akış gerektirdiğinde kullanın.",
    "Legacy TLS protocol accepted (TLS {n} / {n})": "Eski TLS protokolü kabul ediliyor (TLS {n} / {n})",
    "Disable TLS {n} and TLS {n} on the server; keep TLS {n} and TLS {n}.":
        "Sunucuda TLS {n} ve TLS {n}'i devre dışı bırakın; TLS {n} ve TLS {n}'ü koruyun.",
    "No clickjacking protection (X-Frame-Options / frame-ancestors)":
        "Clickjacking koruması yok (X-Frame-Options / frame-ancestors)",
    "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY / SAMEORIGIN for older browsers).":
        "Content-Security-Policy: frame-ancestors 'self' gönderin (eski tarayıcılar için X-Frame-Options: DENY / SAMEORIGIN).",
    "Plain HTTP served without redirect to HTTPS": "Düz HTTP, HTTPS'e yönlendirilmeden sunuluyor",
    "Answer every http:// request with a {n} to the https:// URL, and enable HSTS.":
        "Her http:// isteğini https:// URL'sine {n} ile yanıtlayın ve HSTS'yi etkinleştirin.",
    "Host is reachable over plain HTTP only": "Host'a yalnızca düz HTTP üzerinden erişiliyor",
    "Serve the host over HTTPS with a valid certificate and redirect HTTP to it.":
        "Host'u geçerli bir sertifikayla HTTPS üzerinden sunun ve HTTP'yi buna yönlendirin.",
    "Strict-Transport-Security header missing": "Strict-Transport-Security başlığı eksik",
    "Send Strict-Transport-Security: max-age={n}; includeSubDomains on every HTTPS response, then consider HSTS preload.":
        "Her HTTPS yanıtında Strict-Transport-Security: max-age={n}; includeSubDomains gönderin, ardından HSTS preload'u değerlendirin.",
    "HSTS max-age shorter than {n} days": "HSTS max-age {n} günden kısa",
    "Raise max-age to at least {n} ({n} days); {n} is the common value.":
        "max-age değerini en az {n} ({n} gün) yapın; yaygın değer {n}'dir.",
    "DMARC policy is p=none (monitor only)": "DMARC politikası p=none (yalnızca izleme)",
    "After reviewing the aggregate reports, move the policy to p=quarantine or p=reject.":
        "Toplu raporları inceledikten sonra politikayı p=quarantine veya p=reject yapın.",
    "Publish _dmarc TXT v=DMARC1; p=none; rua=mailto:... to monitor, then move to p=quarantine or p=reject.":
        "İzleme için _dmarc TXT v=DMARC1; p=none; rua=mailto:... yayınlayın, ardından p=quarantine veya p=reject'e geçin.",
    "Publish a TXT record v=spf1 listing the senders the domain uses and ending in -all (v=spf1 -all for a domain that sends no mail).":
        "Alan adının kullandığı göndericileri listeleyen ve -all ile biten bir v=spf1 TXT kaydı yayınlayın (posta göndermeyen alan adı için v=spf1 -all).",
    "SPF record allows any sender (+all / ?all)": "SPF kaydı her göndericiye izin veriyor (+all / ?all)",
    "Replace +all or ?all with -all (or ~all while monitoring).": "+all veya ?all yerine -all kullanın (izleme sürecinde ~all).",
    "More than one SPF record (SPF permerror)": "Birden fazla SPF kaydı (SPF permerror)",
    "Merge the SPF records into one v=spf1 TXT record.": "SPF kayıtlarını tek bir v=spf1 TXT kaydında birleştirin.",
    "Referrer-Policy header missing": "Referrer-Policy başlığı eksik",
    "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).":
        "Referrer-Policy: strict-origin-when-cross-origin (veya daha sıkı) gönderin.",
    "Server software version disclosed in headers": "Sunucu yazılım sürümü başlıklarda ifşa ediliyor",
    "Remove version numbers from Server, X-Powered-By, X-AspNet-Version and X-AspNetMvc-Version headers.":
        "Server, X-Powered-By, X-AspNet-Version ve X-AspNetMvc-Version başlıklarından sürüm numaralarını kaldırın.",
    "X-Content-Type-Options: nosniff missing": "X-Content-Type-Options: nosniff eksik",
    "Send X-Content-Type-Options: nosniff on every response.": "Her yanıtta X-Content-Type-Options: nosniff gönderin.",
    "Database or remote-administration service exposed to the internet":
        "Veritabanı veya uzaktan yönetim servisi internete açık",
    "Close the port at the firewall or bind the service to an internal interface; put administration behind a VPN or bastion host.":
        "Portu güvenlik duvarında kapatın veya servisi iç arayüze bağlayın; yönetimi VPN veya bastion host arkasına alın.",
    "Known CVEs matched to exposed software (passive, unverified)":
        "Açıktaki yazılımla eşleşen bilinen CVE'ler (pasif, doğrulanmamış)",
    "Confirm the running versions on each host and patch or upgrade the affected software; Shodan matches CVEs to banners, so each one needs verification.":
        "Her host'ta çalışan sürümleri doğrulayın ve etkilenen yazılımı yamalayın veya yükseltin; Shodan CVE'leri banner'larla eşleştirir, bu yüzden her biri doğrulanmalıdır.",
    "Target IP tagged as compromised or malicious (Shodan)": "Hedef IP ele geçirilmiş veya kötü amaçlı olarak etiketlenmiş (Shodan)",
    "Investigate the host for compromise (unexpected services, processes, outbound traffic) and rebuild it from a known-good image if confirmed.":
        "Host'u ele geçirilme açısından inceleyin (beklenmeyen servisler, süreçler, dışa giden trafik); doğrulanırsa bilinen temiz bir imajdan yeniden kurun.",
    "End-of-life software exposed (Shodan tag)": "Destek süresi bitmiş yazılım açıkta (Shodan etiketi)",
    "Upgrade the operating system or product to a supported release.": "İşletim sistemini veya ürünü desteklenen bir sürüme yükseltin.",
    "Domain flagged as malicious by VirusTotal engines": "Alan adı VirusTotal motorları tarafından kötü amaçlı olarak işaretlenmiş",
    "Check which engines flag the domain and why (hosted malware, phishing pages, spam), clean the content and request re-analysis.":
        "Hangi motorların alan adını neden işaretlediğini kontrol edin (barındırılan zararlı yazılım, oltalama sayfaları, spam), içeriği temizleyin ve yeniden analiz isteyin.",
    "Malware URLs hosted on the target (URLhaus)": "Hedefte barındırılan zararlı URL'ler (URLhaus)",
    "Treat the listed hosts as compromised: take the files down, find the entry point and rotate credentials, then request delisting from URLhaus.":
        "Listelenen host'ları ele geçirilmiş kabul edin: dosyaları kaldırın, giriş noktasını bulun ve kimlik bilgilerini değiştirin, ardından URLhaus'tan listeden çıkarılmayı isteyin.",
    "Domain registration expires within {n} days": "Alan adı kaydının süresi {n} gün içinde doluyor",
    "Renew the domain and enable auto-renew and registrar lock; an expired domain can be re-registered by anyone.":
        "Alan adını yenileyin, otomatik yenileme ve kayıt kuruluşu kilidini açın; süresi dolan bir alan adını herkes yeniden kaydedebilir.",
    "Target referenced in AlienVault OTX threat pulses": "Hedef AlienVault OTX tehdit pulse'larında geçiyor",
    "Read the pulses: they may list the domain as an indicator, a victim or just a mention. Act on any that tie it to active malware or phishing.":
        "Pulse'ları okuyun: alan adını gösterge, kurban veya sadece bir anma olarak listeliyor olabilirler. Aktif zararlı yazılım veya oltalamaya bağlayanlar için aksiyon alın.",
    # Kind-level remediation (report_builder._KIND_KB)
    "Encode output for the context it lands in (HTML body, attribute, JavaScript, URL), validate input on the server and add a Content-Security-Policy that blocks inline script.":
        "Çıktıyı yerleştiği bağlama göre encode edin (HTML gövdesi, öznitelik, JavaScript, URL), girdiyi sunucuda doğrulayın ve inline script'i engelleyen bir Content-Security-Policy ekleyin.",
    "Redirect only to relative paths or to an allow-list of hosts; reject absolute and scheme-relative (//host) values in redirect parameters.":
        "Yalnızca göreli yollara veya izin listesindeki host'lara yönlendirin; yönlendirme parametrelerinde mutlak ve şema-göreli (//host) değerleri reddedin.",
    "Revoke and rotate the credential, remove it from client-side code and build history, and move the call that needs it behind a server-side endpoint.":
        "Kimlik bilgisini iptal edip yenileyin, istemci kodundan ve build geçmişinden kaldırın, ona ihtiyaç duyan çağrıyı sunucu tarafı bir endpoint arkasına taşıyın.",
    "Return Access-Control-Allow-Origin only for an explicit allow-list of trusted origins; never reflect the request Origin together with Access-Control-Allow-Credentials: true.":
        "Access-Control-Allow-Origin'i yalnızca güvenilir origin'lerin açık bir izin listesi için döndürün; istek Origin'ini asla Access-Control-Allow-Credentials: true ile birlikte yansıtmayın.",
    "Delete the dangling DNS record or re-claim the resource at the provider before anyone else registers it.":
        "Sahipsiz DNS kaydını silin veya başkası kaydetmeden önce kaynağı sağlayıcıda yeniden sahiplenin.",
    "Disable public listing and public read on the bucket, enable account-level public access blocking and review what was exposed.":
        "Bucket'ta genel listeleme ve genel okumayı kapatın, hesap düzeyinde genel erişim engellemesini açın ve nelerin açığa çıktığını inceleyin.",
    "Apply the fix in the ZAP solution text, then re-run the scan to confirm.":
        "ZAP çözüm metnindeki düzeltmeyi uygulayın, ardından doğrulamak için taramayı yeniden çalıştırın.",
    "Apply the vendor fix or configuration change named in the template references, then re-run the template to confirm.":
        "Şablon referanslarında belirtilen üretici düzeltmesini veya yapılandırma değişikliğini uygulayın, ardından doğrulamak için şablonu yeniden çalıştırın.",
    # OWASP Top 10 categories
    "A01 Broken Access Control": "A01 Bozuk Erişim Kontrolü",
    "A02 Cryptographic Failures": "A02 Kriptografik Hatalar",
    "A03 Injection": "A03 Enjeksiyon",
    "A04 Insecure Design": "A04 Güvensiz Tasarım",
    "A05 Security Misconfiguration": "A05 Güvenlik Yanlış Yapılandırması",
    "A06 Vulnerable and Outdated Components": "A06 Zafiyetli ve Güncel Olmayan Bileşenler",
    "A07 Identification and Authentication Failures": "A07 Kimlik Tanımlama ve Doğrulama Hataları",
    "A08 Software and Data Integrity Failures": "A08 Yazılım ve Veri Bütünlüğü Hataları",
    "A09 Security Logging and Monitoring Failures": "A09 Güvenlik Günlükleme ve İzleme Hataları",
    "A10 Server-Side Request Forgery": "A10 Server-Side Request Forgery",

    # ── Threat intelligence ────────────────────────────────────────────────
    "Passive intelligence on the domain and its IPs": "Alan adı ve IP'leri hakkında pasif istihbarat",
    "{n} public IP(s) looked up": "{n} genel IP sorgulandı", "No public IP looked up": "Hiç genel IP sorgulanmadı",
    "skipped: no api_keys.virustotal": "atlandı: api_keys.virustotal yok",
    "skipped: no api_keys.abusech": "atlandı: api_keys.abusech yok",
    "Signals ({n})": "Sinyaller ({n})", "IP intelligence ({n})": "IP istihbaratı ({n})",
    "Scan history": "Tarama geçmişi", "No threat-intelligence signal": "Tehdit istihbaratı sinyali yok",
    "Created": "Oluşturulma", "Nameservers": "Ad sunucuları", "OTX pulses": "OTX pulse'ları",
    "{n} public scan(s)": "{n} genel tarama", "Country": "Ülke", "Ports (Shodan)": "Portlar (Shodan)",
    "Tags": "Etiketler", "No public urlscan.io history": "Genel urlscan.io geçmişi yok",
    "{n}-{n}-{n} ({n} days)": "{n}-{n}-{n} ({n} gün)", "Malware / tags": "Zararlı yazılım / etiketler",
    "(indicator whitelisted by OTX)": "(gösterge OTX tarafından beyaz listede)",

    # ── ZAP ────────────────────────────────────────────────────────────────
    "{n} alert group(s) · {n} seed URL(s) · {n}m ·": "{n} uyarı grubu · {n} başlangıç URL'si · {n}dk ·",
    "Authentication": "Kimlik doğrulama", "Alerts": "Uyarılar", "Start URLs": "Başlangıç URL'leri",
    "Not reported here": "Burada raporlanmaz", "ZAP raised no alert": "ZAP hiç uyarı üretmedi",
    "Signed in": "Oturum açıldı", "Sign-in failed": "Oturum açma başarısız",
    "no credentials given": "kimlik bilgisi verilmedi", "ZAP rule": "ZAP kuralı",
    "Results cover the unauthenticated surface only. Check the credentials and the login URL.":
        "Sonuçlar yalnızca kimlik doğrulamasız yüzeyi kapsar. Kimlik bilgilerini ve giriş URL'sini kontrol edin.",
    "Header, cookie-flag and banner alerts: see Security Posture. Low-confidence alerts are listed one severity lower; false positives are dropped.":
        "Başlık, çerez bayrağı ve banner uyarıları: Güvenlik Duruşu'na bakın. Düşük güvenli uyarılar bir önem seviyesi aşağıda listelenir; yanlış pozitifler çıkarılır.",
    "Stage 16 has not run. Run it from the Scan Center or with python3 reconX.py --session-dir":
        "Aşama 16 çalışmadı. Tarama Merkezi'nden veya şu komutla çalıştırın: python3 reconX.py --session-dir",
    "Stage 17 has not run. Run it from the Scan Center or with python3 reconX.py --session-dir":
        "Aşama 17 çalışmadı. Tarama Merkezi'nden veya şu komutla çalıştırın: python3 reconX.py --session-dir",
    "Stage 18 has not run. Run it from the Scan Center (credentials optional) or with python3 reconX.py --session-dir":
        "Aşama 18 çalışmadı. Tarama Merkezi'nden (kimlik bilgileri isteğe bağlı) veya şu komutla çalıştırın: python3 reconX.py --session-dir",

    # ── AI analysis (panel chrome; the model's own text stays as written) ──
    "{n} lead(s) from the last run": "son çalıştırmadan {n} ipucu",
    "Run AI Analysis": "AI Analizini Çalıştır", "Run AI Analysis again": "AI Analizini yeniden çalıştır",
    "Claude checks the scan data against itself, then keeps only the links that survive":
        "Claude tarama verilerini kendi içinde çapraz kontrol eder ve yalnızca doğrulanan bağlantıları tutar",
    "This report is open as a plain file, so the button has no backend to call — the Anthropic API key deliberately never gets written into the HTML. Start the local bridge and it reopens this report with the button live:":
        "Bu rapor düz dosya olarak açık, bu yüzden düğmenin çağıracağı bir backend yok — Anthropic API anahtarı bilinçli olarak HTML'e asla yazılmaz. Yerel köprüyü başlatın; rapor düğme aktif şekilde yeniden açılır:",
    "Each lead has to survive a check against the other scan data. It is still a":
        "Her ipucu diğer tarama verilerine karşı bir kontrolden geçmek zorundadır. Yine de bir",
    ": nothing here was sent to the target. Confirm it before you report.":
        "olarak kalır: buradaki hiçbir şey hedefe gönderilmedi. Raporlamadan önce doğrulayın.",
    "Coverage gaps — what this scan did NOT establish": "Kapsam boşlukları — bu taramanın ortaya KOYMADIKLARI",
    "Leads ({n}) — checked against the scan data, not yet tested on the target":
        "İpuçları ({n}) — tarama verilerine karşı kontrol edildi, henüz hedefte test edilmedi",
    "Leads — none": "İpuçları — yok",
    "Nothing in the evidence supported a lead worth testing. That is an answer, not a failure.":
        "Kanıtlar test etmeye değer bir ipucunu desteklemedi. Bu bir başarısızlık değil, bir cevaptır.",
    "Dismissed ({n}) — checked and ruled out": "Elenenler ({n}) — kontrol edildi ve dışlandı",
    "Next recon": "Sonraki keşif adımları", "Asset": "Varlık", "Class": "Sınıf", "Chain": "Zincir",
    "Data check": "Veri kontrolü", "Verify": "Doğrula", "Proves it": "Kanıtlar", "N/A if": "Geçersizse",
    "confidence high": "güven yüksek", "confidence medium": "güven orta", "confidence low": "güven düşük",
    "Reasoning so far": "Şu ana kadarki akıl yürütme", "Still being written": "Hâlâ yazılıyor",
    "Stopped. This is everything produced up to that moment — not a finished review.":
        "Durduruldu. Bu, o ana kadar üretilen her şeydir — tamamlanmış bir inceleme değildir.",
    "Stopped while the evidence pack was still being built. The model had not started writing.":
        "Kanıt paketi hâlâ hazırlanırken durduruldu. Model yazmaya başlamamıştı.",
    "Stopping…": "Durduruluyor…", "AI analysis failed:": "AI analizi başarısız:",
    "the analysis stopped before a result came back": "analiz bir sonuç dönmeden durdu",
    "via claude CLI (subscription)": "claude CLI üzerinden (abonelik)",
    "cached result": "önbellekten sonuç", "stopped early": "erken durduruldu",
    "open via bridge": "köprü ile aç",
    "re-analysing": "yeniden analiz ediliyor", "loading": "yükleniyor", "thinking": "düşünüyor",
    "analysing… {n}s": "analiz ediliyor… {n}sn", "re-analysing… {n}s": "yeniden analiz ediliyor… {n}sn",
    "loading… {n}s": "yükleniyor… {n}sn", "thinking… {n}s": "düşünüyor… {n}sn",
    "building evidence pack…": "kanıt paketi hazırlanıyor…",
    "Ask about this scan — e.g. \"expand lead #{n}\" or \"what did the scan miss on api.*?\"":
        "Bu tarama hakkında sorun — ör. \"#{n} numaralı ipucunu genişlet\" veya \"tarama api.* üzerinde neyi kaçırdı?\"",

    # ── Pipeline activity names (reconx_labels) and assessed stages ─────────
    "API discovery": "API keşfi", "CDN detection": "CDN tespiti", "CORS check": "CORS kontrolü",
    "Cloud bucket check": "Bulut bucket kontrolü", "Content discovery": "İçerik keşfi",
    "DNS lookup": "DNS sorgusu", "DNS resolution": "DNS çözümleme", "HTTP probing": "HTTP probing",
    "JavaScript analysis": "JavaScript analizi", "JavaScript collection": "JavaScript toplama",
    "Open redirect testing": "Open redirect testi", "Out-of-band callback": "Out-of-band callback",
    "Parameter discovery": "Parametre keşfi", "Passive OSINT": "Pasif OSINT",
    "Passive subdomain discovery": "Pasif alt alan adı keşfi", "Port discovery": "Port keşfi",
    "Registration lookup": "Kayıt (whois) sorgusu", "Secret scan": "Gizli anahtar taraması",
    "Subdomain takeover check": "Subdomain takeover kontrolü", "TLS analysis": "TLS analizi",
    "Template vulnerability scan": "Şablon zafiyet taraması", "XSS testing": "XSS testi",
    "Template Vulnerability Scan": "Şablon Zafiyet Taraması", "stage {n}": "aşama {n}",
    "Subdomain discovery": "Alt alan adı keşfi", "URL discovery": "URL keşfi",
    "Template scan": "Şablon taraması", "JS analysis": "JS analizi",
    "CORS / takeover / bucket": "CORS / takeover / bucket", "Port scan": "Port taraması",
    "Security posture": "Güvenlik duruşu", "Threat intelligence": "Tehdit istihbaratı",
    "ZAP active scan": "ZAP aktif taraması",
    "Stopped early (resumable)": "Erken durduruldu (devam ettirilebilir)",
    "Not scanned yet — run": "Henüz taranmadı — çalıştırın:",
    "from the Scan Center.": "— Tarama Merkezi'nden.",

    # ── Markdown export (fxExport) ──────────────────────────────────────────
    "Report generated:": "Rapor oluşturulma:", "Scan window:": "Tarama aralığı:",
    "Exported:": "Dışa aktarılma:", "False positives removed:": "Çıkarılan yanlış pozitifler:",
    "Status:": "Durum:", "Location:": "Konum:", "Proof of concept:": "Kavram kanıtı (PoC):",
    "Classification:": "Sınıflandırma:", "Remediation.": "Düzeltme.", "Analyst note.": "Analist notu.",
    "| Critical | High | Medium | Low | Info |": "| Kritik | Yüksek | Orta | Düşük | Bilgi |",

    # ── Toasts, misc ───────────────────────────────────────────────────────
    "Copied": "Kopyalandı", "copied": "kopyalandı", "failed": "başarısız", "Copied URLs": "URL'ler kopyalandı", "✓ copied": "✓ kopyalandı",
    "Link copied": "Bağlantı kopyalandı", "PoC copied to clipboard": "PoC panoya kopyalandı",
    "Report exported": "Rapor dışa aktarıldı", "Export ready": "Dışa aktarım hazır",
    "Copy blocked by the browser — select the value and press Ctrl+C":
        "Kopyalama tarayıcı tarafından engellendi — değeri seçip Ctrl+C'ye basın",
    "Browser storage is full or blocked — triage not saved":
        "Tarayıcı depolaması dolu veya engelli — triyaj kaydedilmedi",
}

# Regular expressions for text that embeds a target, a date or a severity list.
# In the replacement $1 is the group as matched, $T1 the group looked up again
# (a finding title inside a sentence), $L1 a comma-separated list looked up item
# by item, and $W1 the group with TR_WORDS applied.
TR_RE = [
    [r"^Assessment overview for (.+) · printable as the report cover$",
     "$1 için değerlendirme özeti · rapor kapağı olarak yazdırılabilir"],
    [r"^ReconX assessed (.+) between (.+) and (.+)\.$", "ReconX, $1 hedefini $2 ile $3 arasında değerlendirdi."],
    [r"^ReconX assessed (.+) on (.+)\.$", "ReconX, $1 hedefini $2 tarihinde değerlendirdi."],
    [r"^The assessment recorded (\d+) findings?: (.+)\.$", "Değerlendirmede $1 bulgu kaydedildi: $W2."],
    [r"^Overall risk is rated (\w+), the highest severity observed\. The most severe issue is “(.+)”\.$",
     "Genel risk, gözlenen en yüksek önem olan $W1 olarak derecelendirildi. En ciddi sorun: “$T2”."],
    [r"^\): (subdomains .+)$", "): $W1"],
    [r"^· ((?:urls|subdomains|alive hosts) \d.+)$", "· $W1"],
    [r"^Not run: (.+)\.$", "Çalıştırılmayan: $L1."],
    [r"^Incomplete: (.+)\.$", "Eksik kalan: $L1."],
    [r"^(\d[\d,]*) origin\(s\) · (\d[\d,]*) TLS host\(s\) · SPF/DMARC for (.+)$",
     "$1 origin · $2 TLS host · $3 için SPF/DMARC"],
    [r"^(.+) · hover a host for IP, WAF, technology and ports$",
     "$1 · IP, WAF, teknoloji ve portlar için bir host'un üzerine gelin"],
    [r"^status: (\w+) · duration: ([\d.]+)s · (.+)$", "durum: $W1 · süre: $2sn · $W3"],
    [r"^canary host: (\S+) · interrupted — coverage may be partial$",
     "canary host: $1 · kesildi — kapsam kısmi olabilir"],
    [r"^(\d+) findings · RISK: (\w+)$", "$1 bulgu · RİSK: $W2"],
    [r"^(\d+) confirmed · (\d+) tested · RISK: (\w+)$", "$1 doğrulandı · $2 test edildi · RİSK: $W3"],
    [r"^Copied (\d[\d,]*) URLs$", "$1 URL kopyalandı"],
    [r"^still running — (.+)$", "hâlâ çalışıyor — $1"],
    [r"^no new output for (.+)$", "$1 süredir yeni çıktı yok"],
    [r"^could not reach the local AI bridge \((.+)\)$", "yerel AI köprüsüne ulaşılamadı ($1)"],
    [r"^cache read (.+)$", "önbellekten okunan $1"],
    [r"^(.+) wrote ([\d,]+) lines; ([\d,]+) are unique URLs in All\.?$",
     "$T1 $2 satır yazdı; bunların $3 tanesi Tümü içindeki benzersiz URL'ler."],
    [r"^: it reported ([\d,]+) of ([\d,]+) URLs \(([\d.]+)%\) as dead\. (.+?) The$",
     ": $2 URL'nin $1 tanesini (%$3) ölü olarak raporladı. $T4"],
    [r"^probe finished in (\d+)s; a timeout storm of ([\d,]+) URLs on (\d+) threads would take at least (\d+)s, so the dropped URLs answered with a filtered status$",
     "probe $1 sn'de bitti; $3 thread üzerinde $2 URL'lik bir zaman aşımı fırtınası en az $4 sn sürerdi, yani elenen URL'ler filtrelenen bir durum koduyla yanıt verdi"],
    [r"^removed ([\d.]+)% \(over the (\d+)% limit\) and the probe was slow enough that throttling cannot be ruled out$",
     "%$1 kaldırıldı (%$2 sınırının üzerinde) ve probe, hız sınırlaması dışlanamayacak kadar yavaştı"],
    [r"^(CRITICAL|HIGH|MEDIUM|LOW|INFO) · ([\d,]+) hits · ([\d,]+) templates$", "$W1 · $2 eşleşme · $3 şablon"],
    [r"^Security Assessment Report — (.+)$", "Güvenlik Değerlendirme Raporu — $1"],
    [r"^(CWE-\d+) · (A\d\d .+)$", "$1 · $T2"],
    [r"^OWASP (A\d\d .+)$", "OWASP $T1"],
    [r"^Open (.+) section$", "$T1 bölümünü aç"],
]

# Words translated inside $W groups of TR_RE replacements.
TR_WORDS = [
    ["informational", "bilgi"], ["critical", "kritik"], ["high", "yüksek"], ["medium", "orta"],
    ["low", "düşük"], ["CRITICAL", "KRİTİK"], ["HIGH", "YÜKSEK"], ["MEDIUM", "ORTA"],
    ["LOW", "DÜŞÜK"], ["NONE", "YOK"], ["alive hosts", "aktif host"], ["subdomains", "alt alan adı"],
    ["urls", "URL"], ["partial", "kısmi"], ["done", "bitti"], ["failed", "başarısız"],
    ["severity filter", "önem filtresi"], ["targets", "hedefler"], ["templates", "şablonlar"],
]

RUNTIME_JS = r"""
(function(){
  var TR = window._I18N_TR || {}, WORDS = window._I18N_WORDS || [];
  var RES = (window._I18N_RE || []).map(function(p){ return [new RegExp(p[0]), p[1]]; });
  var SKIP = 'script,style,pre,code,textarea,kbd,.scan-console,.no-i18n';
  var ATTRS = ['title', 'placeholder', 'aria-label'];
  var NUM = /\d+(?:[.,]\d+)*/g;
  var orig = new WeakMap(), shown = new WeakMap();
  var lang = 'en', obs = null;

  function words(s){
    WORDS.forEach(function(w){ s = s.replace(new RegExp('\\b' + w[0] + '\\b', 'g'), w[1]); });
    return s;
  }
  function lookup(t){
    if (Object.prototype.hasOwnProperty.call(TR, t)) return TR[t];
    var nums = [], key = t.replace(NUM, function(m){ nums.push(m); return '{n}'; });
    if (nums.length && Object.prototype.hasOwnProperty.call(TR, key)) {
      var i = 0; return TR[key].replace(/\{n\}/g, function(){ return nums[i++]; });
    }
    for (var j = 0; j < RES.length; j++) {
      var g = t.match(RES[j][0]);
      if (g) return RES[j][1].replace(/\$([TWL]?)(\d)/g, function(_, k, d){
        var v = g[+d] || '';
        if (k === 'T') { var x = lookup(v); return x == null ? v : x; }
        if (k === 'L') return v.split(', ').map(function(p){ var y = lookup(p); return y == null ? p : y; }).join(', ');
        return k === 'W' ? words(v) : v;
      });
    }
    var m = t.match(/^([^A-Za-z0-9(+\-]+)(.*[A-Za-z].*)$/);
    if (m) { var r = lookup(m[2]); if (r != null) return m[1] + r; }
    return null;
  }
  // Several sentences in one node: translate the ones the dictionary knows.
  function sentences(t){
    var parts = t.split(/(?<=[.!?])\s+/);
    if (parts.length < 2) return null;
    var hit = false, out = parts.map(function(p){
      var r = lookup(p); if (r == null) return p; hit = true; return r;
    });
    return hit ? out.join(' ') : null;
  }
  // English text -> Turkish, keeping the whitespace around it; null = no entry.
  function tr(s){
    if (!s || !/[A-Za-z]{2}/.test(s)) return null;
    var t = s.replace(/\s+/g, ' ').trim();
    if (!t || /^https?:\/\//.test(t)) return null;
    var r = lookup(t);
    if (r == null) r = sentences(t);
    if (r == null) return null;
    var lead = s.match(/^\s*/)[0], trail = s.match(/\s*$/)[0];
    return lead + r + trail;
  }
  window.rxT = function(s){ if (lang !== 'tr') return s; var r = tr(s); return r == null ? s : r; };
  window.rxLang = function(){ return lang; };

  function skipped(el){ return !el || (el.closest && el.closest(SKIP)); }
  function doText(n){
    if (skipped(n.parentElement)) return;
    var cur = n.nodeValue;
    // JS rewrote a node we had translated: its new text is the English one.
    if (orig.has(n) && shown.get(n) !== cur) { orig.delete(n); shown.delete(n); }
    if (lang === 'tr') {
      if (orig.has(n)) return;
      var r = tr(cur);
      if (r != null && r !== cur) { orig.set(n, cur); shown.set(n, r); n.nodeValue = r; }
    } else if (orig.has(n)) {
      n.nodeValue = orig.get(n); orig.delete(n); shown.delete(n);
    }
  }
  function doAttrs(el){
    if (skipped(el) && !el.matches('textarea,input')) return;
    ATTRS.forEach(function(a){
      if (!el.hasAttribute(a)) return;
      var cur = el.getAttribute(a), ok = 'data-i18n-' + a, sk = 'data-i18n-shown-' + a;
      if (el.hasAttribute(ok) && el.getAttribute(sk) !== cur) { el.removeAttribute(ok); el.removeAttribute(sk); }
      if (lang === 'tr') {
        if (el.hasAttribute(ok)) return;
        var r = tr(cur);
        if (r != null && r !== cur) { el.setAttribute(ok, cur); el.setAttribute(sk, r); el.setAttribute(a, r); }
      } else if (el.hasAttribute(ok)) {
        el.setAttribute(a, el.getAttribute(ok)); el.removeAttribute(ok); el.removeAttribute(sk);
      }
    });
  }
  function walk(root){
    if (root.nodeType === 3) { doText(root); return; }
    if (root.nodeType !== 1 || skipped(root)) { if (root.nodeType === 1) doAttrs(root); return; }
    doAttrs(root);
    root.querySelectorAll('[title],[placeholder],[aria-label]').forEach(doAttrs);
    var w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT), n, list = [];
    while ((n = w.nextNode())) list.push(n);
    list.forEach(doText);
  }
  function quiet(fn){ fn(); if (obs) obs.takeRecords(); }
  function observe(){
    if (obs || !window.MutationObserver) return;
    obs = new MutationObserver(function(muts){
      quiet(function(){
        muts.forEach(function(m){
          if (m.type === 'childList') m.addedNodes.forEach(walk);
          else if (m.type === 'characterData') doText(m.target);
          else if (m.type === 'attributes' && ATTRS.indexOf(m.attributeName) !== -1) doAttrs(m.target);
        });
      });
    });
    obs.observe(document.body, {childList: true, subtree: true, characterData: true,
                                attributes: true, attributeFilter: ATTRS});
  }
  window.rxSetLang = function(l, transient){
    lang = l === 'tr' ? 'tr' : 'en';
    document.documentElement.setAttribute('lang', lang);
    if (!transient) { try { localStorage.setItem('reconx-report-lang', lang); } catch(e){} }
    quiet(function(){
      walk(document.body);
      document.querySelectorAll('.lang-btn').forEach(function(b){
        var on = b.getAttribute('data-lang-set') === lang;
        b.classList.toggle('on', on); b.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
    });
    observe();
    document.dispatchEvent(new CustomEvent('rxlang', {detail: lang}));
  };
  var saved = 'en';
  try { var v = localStorage.getItem('reconx-report-lang'); if (v === 'tr' || v === 'en') saved = v; } catch(e){}
  function start(){ if (saved === 'tr') rxSetLang('tr', true); else observe(); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
"""
