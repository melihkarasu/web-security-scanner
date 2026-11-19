#!/usr/bin/env python3
"""PHP-ADV-026..034 kurallarını deep_sast_engine.py EXTRA_RULES içine güvenle ekler."""
import re

PATH = "deep_sast_engine.py"

RULES = [
    ("PHP-ADV-026", "PHP Güvenliği (Kasım 2026 Bülteni)", "ORTA", "CWE-125",
     "CVE-2026-129538 (GHSA-5j3f-64r7-f564): PHP-CGI PATH_INFO Düzeltmesinde Sınır Dışı Okuma/Yazma (19 Kasım 2026)",
     r'(?i)cgi\.fix_pathinfo\s*=\s*["\']?(?:1|on|true|yes)["\']?\b|\bSCRIPT_FILENAME\b[^\n]*\$',
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129538): Yamasız PHP-CGI'de PATH_INFO düzeltmesi sırasında sınır dışı okuma/yazma oluşur. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin; üretimde php-cgi yerine PHP-FPM kullanın ve cgi.fix_pathinfo=0 yapın."),
    ("PHP-ADV-027", "PHP Güvenliği (Kasım 2026 Bülteni)", "KRİTİK", "CWE-416",
     "CVE-2026-129496 (GHSA-gr4f-wgx5-jpfv): Timezone Cache Use-After-Free RCE — date_default_timezone_set Yüzeyi (19 Kasım 2026)",
     r'(?i)date_default_timezone_set\s*\(\s*\$|\btimezone_name_from_abbr\s*\(',
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129496): Yamasız PHP'de timezone önbelleğinde use-after-free ile uzaktan kod yürütme (RCE) mümkündür. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin ve kullanıcı girdisiyle timezone değiştiren çağrıları doğrulayın."),
    ("PHP-ADV-028", "PHP Güvenliği (Kasım 2026 Bülteni)", "ORTA", "CWE-79",
     "CVE-2026-129292 (GHSA-3mg3-cr28-46gc): PHP-FPM pm.status_path XSS — user/script Alanları Kaçışsız (19 Kasım 2026)",
     r'(?i)^\s*pm\.status_path\s*=\s*\S+',
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129292): Yamasız PHP-FPM durum sayfası user ve script alanlarını HTML kaçışı olmadan yansıtır (XSS). PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin; pm.status_path'i üretimde kapatın veya yalnızca dahili ağlara kısıtlayın."),
    ("PHP-ADV-029", "PHP Güvenliği (Kasım 2026 Bülteni)", "YÜKSEK", "CWE-269",
     "CVE-2026-129291 (GHSA-jm4m-qfqx-967m): PHP-FPM epoll Use-After-Free ile Yerel Yetki Yükseltme (19 Kasım 2026)",
     r'(?i)^\s*(?:pm\s*=\s*(?:dynamic|static|ondemand)|events\.mechanism\s*=\s*epoll|listen\.owner|listen\.group)',
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129291): Yamasız PHP-FPM'de epoll use-after-free yerel yetki yükseltmeye imkân verir. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin; havuz kullanıcı ayrıcalıklarını en aza indirin ve process manager yapılandırmasını gözden geçirin."),
    ("PHP-ADV-030", "PHP Güvenliği (Kasım 2026 Bülteni)", "YÜKSEK", "CWE-347",
     "CVE-2026-128090 (GHSA-68fq-fh7h-f8gr): PHAR OpenSSL İmza Algoritma Düşürme Atlatması (19 Kasım 2026)",
     r'(?i)\bPhar\s*\([^)]*\$|phar\.readonly\s*=\s*["\']?(?:off|0|false|no)["\']?',
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-128090): Yamasız PHP'de PHAR OpenSSL imza doğrulaması algoritma düşürme (downgrade) ile atlatılabilir. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin, php.ini'de phar.readonly = On yapın ve güvenilmeyen .phar arşivlerini yüklemeyin."),
    ("PHP-ADV-031", "PHP Güvenliği (Kasım 2026 Bülteni)", "ORTA", "CWE-200",
     "CVE-2026-15353 (GHSA-q23r-hr55-xmpg): SOAP Hatalı Dizi Boyutları ile Bilgi İfşası (19 Kasım 2026)",
     r'(?i)\bSoap(?:Server|Client|Var)\s*\(|\?wsdl\b',
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-15353): Yamasız PHP'de SOAP yanıtında hatalı biçimlendirilmiş dizi boyutları hassas bellek içeriğini ifşa edebilir. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin ve SOAP arayüzlerinde girdi boyutlarını doğrulayın."),
    ("PHP-ADV-032", "PHP Güvenliği (Kasım 2026 Bülteni)", "ORTA", "CWE-416",
     "CVE-2026-129506 (GHSA-4646-p932-gw34): SOAP DTD Entity İşlenmesinde Use-After-Free (19 Kasım 2026)",
     r'(?i)libxml_disable_entity_loader\s*\(\s*false|LIBXML_NOENT',
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129506): Yamasız PHP'de SOAP DTD entity referanslarının işlenmesi sırasında use-after-free oluşur. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin ve SOAP/XML işlemede harici entity çözümlemesini (LIBXML_NOENT / entity loader) devre dışı bırakın."),
    ("PHP-ADV-033", "PHP Güvenliği (Kasım 2026 Bülteni)", "YÜKSEK", "CWE-319",
     "CVE-2026-128064 (GHSA-f6gg-rchx-xw8j): Büyük/Küçük Harf Karışık HTTPS/FTPS URL'leri Düz Metin Sızıntısı (19 Kasım 2026)",
     r'(?i)file_get_contents\s*\(\s*["\'](?:https?|ftps?)://|fopen\s*\(\s*["\'](?:https?|ftps?)://',
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-128064): Yamasız PHP'de karışık harfli (mixed-case) HTTPS/FTPS URL şemaları yanlış çözümlenerek verinin şifresiz (düz metin) kanaldan gönderilmesine yol açar. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin ve URL şemalarını küçük harfe normalize edin."),
    ("PHP-ADV-034", "PHP Güvenliği (Kasım 2026 Bülteni)", "YÜKSEK", "CWE-476",
     "CVE-2026-127960 (GHSA-mmf9-xm3v-hg2x): Katlanmış HTTP Yanıt Başlıkları ile DoS (19 Kasım 2026)",
     r'(?i)header\s*\(\s*["\'][^"\']*\r?\\\n|expose_php\s*=\s*["\']?(?:on|1|true)["\']?',
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-127960): Yamasız PHP'de katlanmış (folded) HTTP yanıt başlıkları sunucuda hizmet dışı bırakmaya (DoS) yol açar. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin ve başlık çıktılarında satır sonu karakterleri göndermeyin."),
]


def esc(s: str) -> str:
    """Python string literal olarak güvenli yazım (tek tırnak, kaçışlar korunur)."""
    return "r'" + s.replace("'", "\\'") + "'"


lines = []
lines.append("    # --- PHP 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 (19 Kasım 2026) — kaynak: php.net/archive/2026.php + php-net.pro PHP 8.2.36 makalesi ---")
for rid, cat, sev, cwe, title, rx, desc in RULES:
    lines.append(f'    ("{rid}", "{cat}", "{sev}", "{cwe}",')
    lines.append(f'     "{title}",')
    lines.append(f'     re.compile({esc(rx)}),')
    # desc contains single quotes (PHP'de) — use double-quoted literal
    desc_lit = '"' + desc.replace('\\', '\\\\').replace('"', '\\"') + '"'
    lines.append(f'     {desc_lit}),')
block = "\n".join(lines) + "\n"

src = open(PATH, encoding="utf-8").read()
anchor = "    # --- Oracle MySQL Critical Patch Update Bültenleri (Ekim 2026 & 2025 CPU) ---"
assert anchor in src, "anchor not found"
assert "PHP-ADV-026" not in src, "rules already present"
src = src.replace(anchor, block + anchor, 1)
open(PATH, "w", encoding="utf-8").write(src)
print("PHP-ADV-026..034 inserted cleanly")
