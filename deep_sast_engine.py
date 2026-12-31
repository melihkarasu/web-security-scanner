#!/usr/bin/env python3
"""
Web Security Scanner — Derin SAST Motoru (Faz 6B)
Regex üstü derin analiz katmanı:
1. Python AST analizi (stdlib `ast`): eval/exec/pickle/SQL veri akışı takibi
2. JS bağlam-farkında taint analizi: kaynak → sink eşleştirme (çok satırlı)
3. Shannon entropy tabanlı secret tespiti (bilinmeyen formatlı anahtarlar)
4. Genişletilmiş kural seti: deserialization, JWT, CORS, K8s, GraphQL, crypto

Yalnızca Python 3 standart kütüphanesi kullanır.
"""

import os
import re
import ast
import math

# =============================================================
# 1. PYTHON AST ANALİZ MOTORU
# Gerçek sözdizimi ağacı üzerinden veri akışı takibi.
# Regex'in yanlış-pozitiflerini eler; gerçek çağrı zincirlerini bulur.
# =============================================================

# Tehlikeli Python çağrıları (fonksiyon adı → bulgu şablonu)
PY_DANGEROUS_CALLS = {
    "eval": ("CRY-AST-001", "YÜKSEK", "CWE-95", "eval() çağrısı (AST doğrulandı)",
             "eval() kod enjeksiyonuna açıktır; güvenli ayrıştırıcı kullanın."),
    "exec": ("CRY-AST-002", "YÜKSEK", "CWE-95", "exec() çağrısı (AST doğrulandı)",
             "exec() dinamik kod yürütmeye açıktır."),
    "compile": ("CRY-AST-003", "ORTA", "CWE-95", "compile() ile dinamik kod derleme",
                "Dinamik kod derlemesi girdi kaynağına göre risk taşır."),
}

PY_DANGEROUS_ATTRS = {
    ("pickle", "loads"): ("CRY-AST-004", "YÜKSEK", "CWE-502", "pickle.loads() çağrısı (AST doğrulandı)",
                          "Pickle keyfi kod yürütmeye (RCE) açıktır; JSON kullanın."),
    ("yaml", "load"): ("CRY-AST-005", "ORTA", "CWE-502", "yaml.load() çağrısı (AST doğrulandı, Loader yok)",
                       "yaml.safe_load() kullanın."),
    ("os", "system"): ("CRY-AST-006", "YÜKSEK", "CWE-78", "os.system() çağrısı (AST doğrulandı)",
                       "subprocess.run([...], shell=False) kullanın."),
    ("subprocess", "call"): ("CRY-AST-007", "ORTA", "CWE-78", "subprocess.call() çağrısı",
                             "shell=True olup olmadığını ve girdi kaynağını denetleyin."),
    ("hashlib", "md5"): ("CRY-AST-008", "ORTA", "CWE-327", "hashlib.md5() çağrısı (AST doğrulandı)",
                         "Kırılmış özet; SHA-256+ kullanın."),
    ("hashlib", "sha1"): ("CRY-AST-009", "ORTA", "CWE-327", "hashlib.sha1() çağrısı (AST doğrulandı)",
                          "Çarpışma riski; SHA-256+ kullanın."),
    ("requests", "verify"): ("CRY-AST-010", "ORTA", "CWE-295", "requests çağrısında TLS doğrulaması",
                             "verify=False kullanımını arar."),
}

# SQL çalıştırma çağrıları — argüman f-string/%/+ ise SQLi veri akışı
PY_SQL_CALLS = {"execute", "executemany", "executescript"}


def _py_finding(rule_tuple, file, lineno, evidence):
    rid, sev, cwe, title, fix = rule_tuple
    return {
        "rule_id": rid, "category": "Python AST", "severity": sev, "cwe": cwe,
        "title": title, "file": file, "line": lineno,
        "match": evidence[:120], "description": fix, "fix": fix,
        "analyzer": "python_ast"
    }


def analyze_python_ast(fpath, rel_path):
    """Python dosyasını AST ile ayrıştırır ve veri akışı tabanlı bulgular üretir."""
    findings = []
    try:
        with open(fpath, "r", encoding="utf-8", errors="replace") as f:
            source = f.read()
        tree = ast.parse(source)
    except (SyntaxError, ValueError, OSError):
        return findings  # Ayrıştırılamayan dosya: regex katmanı zaten taradı

    # Basit taint kaynakları: fonksiyon parametreleri ve request-benzeri isimler
    taint_names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            for arg in node.args.args:
                if re.search(r"req|input|param|query|data|user|value|payload", arg.arg, re.IGNORECASE):
                    taint_names.add(arg.arg)
        if isinstance(node, ast.Name):
            if re.search(r"^(req(uest)?|params?|query|data|user_input|payload)$", node.id, re.IGNORECASE):
                taint_names.add(node.id)

    def is_tainted(node):
        """Düğüm tainted kaynağa mı bağlanıyor?"""
        if isinstance(node, ast.Name):
            return node.id in taint_names
        if isinstance(node, ast.JoinedStr):  # f-string
            return any(is_tainted(v) for v in node.values if isinstance(v, ast.FormattedValue))
        if isinstance(node, ast.BinOp):  # string birleştirme
            return is_tainted(node.left) or is_tainted(node.right)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            # request.GET.get('x') benzeri zincirler
            return is_tainted(node.func.value)
        return False

    for node in ast.walk(tree):
        # 1. Tehlikeli doğrudan çağrılar: eval(x), exec(x)
        if isinstance(node, ast.Call):
            func_name = None
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            if func_name and func_name in PY_DANGEROUS_CALLS:
                rule = PY_DANGEROUS_CALLS[func_name]
                tainted = any(is_tainted(a) for a in node.args)
                sev_override = "KRİTİK" if tainted and rule[1] == "YÜKSEK" else rule[1]
                title = rule[3] + (" — TAINTED GİRDİ!" if tainted else "")
                f = _py_finding(rule, rel_path, node.lineno, ast.dump(node)[:100])
                if tainted:
                    f["severity"] = sev_override
                    f["title"] = title
                    f["description"] = "Tehlikeli fonksiyon, kullanıcı kontrollü girdiyle çağrılıyor — doğrudan enjeksiyon riski."
                findings.append(f)

            # 2. Nitelik çağrıları: pickle.loads(x), os.system(x), hashlib.md5(x)
            if isinstance(node.func, ast.Attribute):
                attr_key = None
                if isinstance(node.func.value, ast.Name):
                    attr_key = (node.func.value.id, node.func.attr)
                if attr_key and attr_key in PY_DANGEROUS_ATTRS:
                    rule = PY_DANGEROUS_ATTRS[attr_key]
                    findings.append(_py_finding(rule, rel_path, node.lineno, "%s.%s(...)" % attr_key))

                # 3. SQL veri akışı: cursor.execute(f"...{tainted}") veya execute("..." + tainted)
                if node.func.attr in PY_SQL_CALLS and node.args:
                    arg = node.args[0]
                    # f-string SQL
                    if isinstance(arg, ast.JoinedStr):
                        has_taint = any(isinstance(v, ast.FormattedValue) and is_tainted(v.value) for v in arg.values)
                        findings.append({
                            "rule_id": "SQLI-AST-001", "category": "SQL Injection", "severity": "KRİTİK",
                            "cwe": "CWE-89",
                            "title": "f-string SQL sorgusu (AST veri akışı%s)" % (" — TAINTED GİRDİ!" if has_taint else ""),
                            "file": rel_path, "line": node.lineno,
                            "match": "execute(f\"...\") @ satır %d" % node.lineno,
                            "description": "f-string ile kurulan SQL sorgusu%s." % (" Kullanıcı girdisi doğrudan akıyor — enjeksiyon kesin risk." if has_taint else ""),
                            "fix": "Parametre yer tutucusu kullanın: execute('SELECT ... WHERE id=%s', (user_id,))",
                            "analyzer": "python_ast"
                        })
                    # String birleştirme SQL
                    elif isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
                        has_taint = is_tainted(arg)
                        if has_taint:
                            findings.append({
                                "rule_id": "SQLI-AST-002", "category": "SQL Injection", "severity": "KRİTİK",
                                "cwe": "CWE-89", "title": "String birleştirmeli SQL — TAINTED GİRDİ (AST)",
                                "file": rel_path, "line": node.lineno,
                                "match": "execute(... + tainted) @ satır %d" % node.lineno,
                                "description": "Kullanıcı girdisi + operatörüyle SQL sorgusuna birleştiriliyor.",
                                "fix": "Parametreli sorgular kullanın.",
                                "analyzer": "python_ast"
                            })
                    # % formatlama SQL
                    elif isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod):
                        findings.append({
                            "rule_id": "SQLI-AST-003", "category": "SQL Injection", "severity": "YÜKSEK",
                            "cwe": "CWE-89", "title": "% formatlamalı SQL sorgusu (AST)",
                            "file": rel_path, "line": node.lineno,
                            "match": "execute('...' % ...) @ satır %d" % node.lineno,
                            "description": "% formatlama ile kurulan SQL sorgusu.",
                            "fix": "Parametreli sorgular kullanın.",
                            "analyzer": "python_ast"
                        })

    return findings


# =============================================================
# 2. JS BAĞLAM-FARKINDA TAINT ANALİZİ
# Kaynak (user input) → sink (dangerous API) eşleştirme,
# değişken atama takibi ile çok satırlı akış yakalama.
# =============================================================

JS_SOURCES = re.compile(
    r'(?:req(?:uest)?\.(?:query|params|body|headers)|location\.(?:hash|search|href|pathname)|'
    r'document\.(?:URL|referrer|cookie)|window\.name|params\.|GET\[|POST\[|input\.|'
    r'URLSearchParams|localStorage\.getItem|sessionStorage\.getItem)',
    re.IGNORECASE
)

JS_SINKS = {
    "eval": ("JST-001", "YÜKSEK", "CWE-95", "eval() çağrısı"),
    "Function(": ("JST-002", "YÜKSEK", "CWE-95", "new Function() yapıcı çağrısı"),
    "setTimeout(\"": ("JST-003", "ORTA", "CWE-95", "setTimeout string argümanı"),
    "setInterval(\"": ("JST-004", "ORTA", "CWE-95", "setInterval string argümanı"),
    ".innerHTML": ("JST-005", "ORTA", "CWE-79", "innerHTML ataması"),
    ".outerHTML": ("JST-006", "ORTA", "CWE-79", "outerHTML ataması"),
    "document.write": ("JST-007", "ORTA", "CWE-79", "document.write() çağrısı"),
    "document.writeln": ("JST-008", "ORTA", "CWE-79", "document.writeln() çağrısı"),
    ".insertAdjacentHTML": ("JST-009", "ORTA", "CWE-79", "insertAdjacentHTML çağrısı"),
    "dangerouslySetInnerHTML": ("JST-010", "ORTA", "CWE-79", "React dangerouslySetInnerHTML"),
}

# Değişken atama: var x = req.query.foo (taint kaynağından)
JS_ASSIGN_PATTERN = re.compile(
    r'(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*(.*?)(?:;|$)'
)


def analyze_js_taint(fpath, rel_path):
    """JS dosyasında kaynak→sink taint akışını izler (satırlar arası değişken takibi)."""
    findings = []
    try:
        with open(fpath, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return findings

    # 1. Tainted değişkenleri topla (kaynak atamaları)
    tainted_vars = {}  # isim -> tanım satırı
    for lineno, line in enumerate(lines, 1):
        for m in JS_ASSIGN_PATTERN.finditer(line):
            var_name, rhs = m.group(1), m.group(2)
            if JS_SOURCES.search(rhs):
                tainted_vars[var_name] = lineno

    # 2. Sink çağrılarını tara ve tainted kullanım kontrolü yap
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("*"):
            continue
        for sink_key, (rid, sev, cwe, title) in JS_SINKS.items():
            idx = line.find(sink_key)
            if idx == -1:
                continue
            # Sink satırındaki tüm argüman bölgesi
            arg_region = line[idx:idx + 120]
            # Tainted değişken kullanımı var mı?
            tainted_used = [v for v in tainted_vars if re.search(r'\b' + re.escape(v) + r'\b', arg_region)]
            # Doğrudan kaynak kullanımı var mı?
            direct_source = bool(JS_SOURCES.search(arg_region))

            if tainted_used or direct_source:
                src_var = tainted_used[0] if tainted_used else "(doğrudan)"
                src_line = tainted_vars.get(tainted_used[0], lineno) if tainted_used else lineno
                findings.append({
                    "rule_id": rid + "-TAINT", "category": "Taint Akışı",
                    "severity": "KRİTİK" if sev == "YÜKSEK" else "YÜKSEK",
                    "cwe": cwe,
                    "title": "%s — TAINTED VERİ AKIŞI (kaynak→sink eşleşti)" % title,
                    "file": rel_path, "line": lineno,
                    "match": arg_region.strip()[:120],
                    "description": "Kullanıcı girdisi (satır %d: %s) işlenmeden doğrudan tehlikeli sink'e akıyor: %s" % (src_line, src_var, sink_key),
                    "fix": "Kaynağı sterilize edin (DOMPurify/textContent) veya girdiyi doğrulayın; sink'ten kaçının.",
                    "analyzer": "js_taint"
                })
            break  # satır başına bir sink yeter

    return findings


# =============================================================
# 3. SHANNON ENTROPY SECRET TESPİTİ
# Bilinmeyen formatlı anahtarlar: yüksek entropy'li uzun string'ler.
# =============================================================

# Bilinen yüksek-riskli entropy taşıyıcıları (bağlam ipuçlı)
ENTROPY_CONTEXT_HINTS = re.compile(
    r'(?:key|secret|token|password|passwd|pwd|auth|credential|api|private|bearer)',
    re.IGNORECASE
)

# String sabiti yakalama (JS/Python/Go/Java ortak)
STRING_LITERAL = re.compile(r'["\']([A-Za-z0-9+/=_\-]{20,128})["\']')

# Test/dummy değerleri (entropy'li ama zararsız)
ENTROPY_BLOCKLIST = re.compile(
    r'^(?:x{20,}|0{20,}|a{20,}|test|example|dummy|placeholder|your|change|'
    r'[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$',  # düz hex hash'ler değil anahtarlar
    re.IGNORECASE
)

def shannon_entropy(s):
    """String'in Shannon entropy'si (bit/karakter)."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    ent = 0.0
    for count in freq.values():
        p = count / length
        ent -= p * math.log2(p)
    return ent


def _is_sequential_string(s, min_run=8):
    """Sırla değil, sıralı karakter dizisi mi? (ABCDEF..., 123456..., abc...)
    Alfabe/rakam string'leri yüksek entropy gösterir ama sırra değildir."""
    if len(s) < min_run:
        return False
    run = 1
    max_run = 1
    for i in range(1, len(s)):
        if ord(s[i]) == ord(s[i - 1]) + 1:
            run += 1
            max_run = max(max_run, run)
        else:
            run = 1
    return max_run >= min_run


def analyze_entropy(fpath, rel_path):
    """Yüksek entropy'li string sabitlerini tespit eder (bilinmeyen formatlı secret'lar)."""
    findings = []
    try:
        if os.path.getsize(fpath) > 1024 * 1024:
            return findings
        with open(fpath, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return findings

    seen_values = set()
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("#") or stripped.startswith("*"):
            continue
        for m in STRING_LITERAL.finditer(line):
            value = m.group(1)
            if value in seen_values:
                continue
            seen_values.add(value)
            if ENTROPY_BLOCKLIST.match(value):
                continue
            # Faz 6B FP düzeltmesi: sıralı alfabe/rakam dizileri sırla değildir
            if _is_sequential_string(value):
                continue
            ent = shannon_entropy(value)
            # Eşik: 4.5 bit/karakter (rastgele anahtarlar ~4.5-6.5; İngilizce metin ~3.5)
            # VE uzunluk >= 25
            if ent >= 4.5 and len(value) >= 25:
                has_context = bool(ENTROPY_CONTEXT_HINTS.search(line))
                sev = "YÜKSEK" if has_context else "ORTA"
                findings.append({
                    "rule_id": "ENT-001", "category": "Sır Yönetimi", "severity": sev,
                    "cwe": "CWE-798",
                    "title": "Yüksek entropy'li olası sır (entropy=%.2f, uzunluk=%d%s)" % (
                        ent, len(value), ", bağlam ipucu: anahtar adı" if has_context else ""),
                    "file": rel_path, "line": lineno,
                    "match": value[:40] + "..." if len(value) > 40 else value,
                    "description": "String sabiti rastgele-anahtar benzeri entropy taşıyor (%.2f bit/karakter). Bu bir API anahtarı, token veya şifre olabilir." % ent,
                    "fix": "Değerin gerçek bir sır olup olmadığını doğrulayın; ise ortam değişkenine taşıyın ve rotate edin.",
                    "analyzer": "entropy"
                })
    return findings


# =============================================================
# 4. GENİŞLETİLMİŞ REGEX KURAL SETİ (42 → ~100)
# Yeni kategoriler: deserialization, JWT, CORS, K8s, GraphQL, crypto, header
# =============================================================

EXTRA_RULES = [
    # --- Java/PHP Deserialization ---
    ("DES-001", "Deserialization", "KRİTİK", "CWE-502", "Java ObjectInputStream Kullanımı",
     re.compile(r"ObjectInputStream|readObject\s*\("),
     "Java nesne deserialization'ı RCE'ye açıktır; look-ahead deserialization koruması kullanın."),
    ("DES-002", "Deserialization", "KRİTİK", "CWE-502", "PHP unserialize() Kullanımı",
     re.compile(r"unserialize\s*\("),
     "PHP unserialize() POP zinciri saldırılarına açıktır; JSON kullanın."),
    ("DES-003", "Deserialization", "YÜKSEK", "CWE-502", ".NET BinaryFormatter / LosFormatter",
     re.compile(r"BinaryFormatter|LosFormatter|ObjectStateFormatter|NetDataContractSerializer"),
     ".NET eski serializer'ları RCE'ye açıktır; DataContractSerializer/JsonSerializer kullanın."),
    ("DES-004", "Deserialization", "ORTA", "CWE-502", "Ruby Marshal.load",
     re.compile(r"Marshal\.load|Marshal\.restore"),
     "Ruby Marshal deserialization RCE riski taşır; JSON kullanın."),
    ("DES-005", "Deserialization", "ORTA", "CWE-502", "Python eval-literal Deserialization (shelve/dill)",
     re.compile(r"import\s+(?:shelve|dill)\b"),
     "shelve/dill pickle tabanlıdır; güvenli alternatifler kullanın."),

    # --- JWT Güvenliği ---
    ("JWT-001", "JWT", "KRİTİK", "CWE-347", "JWT alg:none Kullanımı",
     re.compile(r"alg['\"]?\s*[:=]\s*['\"]none['\"]|verify.*alg.*none|allow.*none"),
     "alg:none JWT imzasız bırakır — token forgery doğrudan mümkündür."),
    ("JWT-002", "JWT", "YÜKSEK", "CWE-327", "Zayıf JWT Algoritması (HS256 önerilmez yüksek güvenlikte)",
     re.compile(r"jwt\.(?:sign|decode)\([^)]*HS256"),
     "Yüksek güvenlik senaryolarında RS256/ES256 tercih edin."),
    ("JWT-003", "JWT", "YÜKSEK", "CWE-757", "JWT Doğrulamasız decode (verify: false)",
     re.compile(r"jwt\.decode\([^)]*(?:verify\s*[:=]\s*false|verify\s*[:=]\s*0)"),
     "verify:false imza kontrolünü kapatır; token forgery mümkün olur."),
    ("JWT-004", "JWT", "ORTA", "CWE-331", "Sabit JWT Secret Kullanımı",
     re.compile(r"jwt\.sign\([^,]+,\s*['\"][^'\"]{8,}['\"]"),
     "JWT imza anahtarı koda gömülü; env değişkenine taşıyın."),

    # --- CORS Kod İçi ---
 ("COR-001", "CORS", "YÜKSEK", "CWE-942", "Kod İçi CORS Wildcard (*)",
     re.compile(r"(?:Access-Control-Allow-Origin|origin|origins?)\s*[:=]\s*['\"]\*['\"]|cors\(\s*\{\s*origin\s*:\s*['\"]\*['\"]"),
     "Wildcard CORS tüm sitelere erişim verir; allow-list kullanın."),
    ("COR-002", "CORS", "KRİTİK", "CWE-942", "Reflect Origin + Credentials",
     re.compile(r"(?:setHeader|header)\s*\(\s*['\"]Access-Control-Allow-Origin['\"]\s*,\s*(?:req\.headers\.origin|origin|request\.headers\.origin)\b[^)]*(?:credentials|Credentials)"),
     "Origin yansıtma + credentials kombinasyonu herhangi bir siteden kimlik doğrulamalı erişim sağlar."),

    # --- Kubernetes Manifest ---
    ("K8S-001", "Kubernetes", "YÜKSEK", "CWE-250", "K8s Pod privileged: true",
     re.compile(r"privileged\s*:\s*true"),
     "Privileged konteyner host çekirdeğine tam erişim alır."),
    ("K8S-002", "Kubernetes", "ORTA", "CWE-798", "K8s Secret Düz Metin (stringData)",
     re.compile(r"stringData\s*:"),
     "stringData düz metin sır depolar;Secrets yine de base64'dir — encrypt at rest sağlayın."),
    ("K8S-003", "Kubernetes", "ORTA", "CWE-668", "K8s NodePort / 0.0.0.0 Expose",
     re.compile(r"type\s*:\s*NodePort|hostPort\s*:\s*\d+"),
     "NodePort/hostPort servisi küme dışına açar."),
    ("K8S-004", "Kubernetes", "ORTA", "CWE-1188", "K8s runAsRoot / capabilities Ekleme",
     re.compile(r"runAsNonRoot\s*:\s*false|capabilities\s*:\s*\n?\s*add\s*:\s*\n?\s*-\s*NET_ADMIN|SYS_ADMIN"),
     "Root çalıştırma veya tehlikeli capabilities ekleme tespit edildi."),
    ("K8S-005", "Kubernetes", "DÜŞÜK", "CWE-1104", "K8s latest Tag",
     re.compile(r"image\s*:\s*[\w/.-]+:latest"),
     "Imaj sürümü sabitlenmemiş."),

    # --- GraphQL ---
    ("GQL-001", "GraphQL", "ORTA", "CWE-200", "GraphQL Introspection Açık",
     re.compile(r"introspection\s*:\s*true|__schema|__type\("),
     "Introspection API şemasını sızdırır; üretimde kapatın."),
    ("GQL-002", "GraphQL", "ORTA", "CWE-770", "GraphQL Derinlik Limiti Yok (maxDepth)",
     re.compile(r"graphql\s*[\({][^)]*depth|maxDepth"),
     "Sorgu derinlik limiti yoksa nested sorgu DoS'u mümkündür."),
    ("GQL-003", "GraphQL", "YÜKSEK", "CWE-284", "GraphQL GraphiQL Üretimde",
     re.compile(r"graphiql\s*:\s*true"),
     "GraphiQL playground üretimde açık — şema keşfini kolaylaştırır."),

    # --- Ek Crypto ---
    ("CRX-001", "Zayıf Kriptografi", "ORTA", "CWE-327", "ECB Modu Kullanımı",
     re.compile(r"AES\.MODE_ECB|\/mode\/ecb|encrypt.*ecb"),
     "ECB modu desen sızıntırır; GCM/CBC kullanın."),
    ("CRX-002", "Zayıf Kriptografi", "ORTA", "CWE-326", "Kısa RSA Anahtarı (<2048)",
     re.compile(r"generateKey\(\s*['\"]rsa['\"]\s*,\s*(?:\d{3,3})\s*\)|rsa.*(?:1024|1536)"),
     "RSA anahtar boyutu <2048 bit; modern standart yetersiz."),
    ("CRX-003", "Zayıf Kriptografi", "YÜKSEK", "CWE-798", "Hardcoded IV / Nonce",
     re.compile(r"(?:iv|nonce)\s*[:=]\s*b?['\"][A-Za-z0-9+/=]{8,}['\"]"),
     "Sabit IV/nonce aynı plaintext'e aynı ciphertext üretir (semantic security kaybı)."),
    ("CRX-004", "Zayıf Kriptografi", "ORTA", "CWE-329", "Şifrelemede Math.random / random",
     re.compile(r"(?:Math\.random\(\)|[^_\w]random\(\))[^;\n]*(?:token|key|secret|password|iv|salt)",
                re.IGNORECASE),
     "Kriptografik amaçla tahmin edilebilir rastgelelik kullanılıyor; crypto/rand kullanın."),

    # --- Ek Güvenlik Başlıkları (kod içi) ---
    ("HDR-001", "HTTP Başlığı", "ORTA", "CWE-693", "Kodda X-Frame-Options Eksik + iframe Kullanımı",
     re.compile(r"res\.setHeader\(\s*['\"]X-Frame-Options['\"]\s*,\s*['\"]ALLOW"),
     "X-Frame-Options ALLOW-FROM clickjacking'e izin verir."),
    ("HDR-002", "HTTP Başlığı", "ORTA", "CWE-693", "Kodda CSP script-src 'unsafe-eval'",
     re.compile(r"script-src[^;]*unsafe-eval"),
     "unsafe-eval CSP'yi zayıflatır."),

    # --- Command Injection Ekleri ---
    ("CMD-001", "Command Injection", "KRİTİK", "CWE-78", "Shell=True Kullanımı",
     re.compile(r"shell\s*=\s*True"),
     "subprocess shell=True girdi enjeksiyonuna açıktır."),
    ("CMD-002", "Command Injection", "YÜKSEK", "CWE-78", "Template Literal ile Komut Çalıştırma",
     re.compile(r"(?:exec|execSync|spawnSync)\s*\(\s*`[^`]*\$\{"),
     "Şablon değişkeni komut satırına gömülüyor."),

    # --- Protokol / Ağ ---
    ("NET-001", "Ağ Güvenliği", "ORTA", "CWE-319", "Düz HTTP Kullanımı (Kritik URL'ler)",
     re.compile(r"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|www\.w3\.org|vibe-|supabase)[a-z0-9.-]+"),
     "Düz HTTP bağlantısı — veri transitte şifresiz."),
    ("NET-002", "Ağ Güvenliği", "ORTA", "CWE-1188", "Sunucu 0.0.0.0 Dinlemesi (debug)",
     re.compile(r"(?:host|bind|listen)[^\n]*0\.0\.0\.0"),
     "0.0.0.0 tüm arayüzlerde dinler; üretimde 127.0.0.1 veya reverse-proxy arkası kullanın."),

    # --- XXE (XML External Entity) ---
    ("XXE-001", "XXE", "KRİTİK", "CWE-611", "Java DocumentBuilderFactory Güvenli Değil",
     re.compile(r"DocumentBuilderFactory(?![^;]*secureProcessing)"),
     "XML ayrıştırıcısı harici entity yükleyebilir; setFeature ile DTD/external entity kapatın."),
    ("XXE-002", "XXE", "KRİTİK", "CWE-611", "Python lxml resolve_entities/DTD Açık",
     re.compile(r"resolve_entities\s*=\s*True|XMLParser\([^)]*load_dtd\s*=\s*True|no_network\s*=\s*False"),
     "lxml ayrıştırıcısı entity çözümlemesine açık; resolve_entities=False + no_network=True kullanın."),
    ("XXE-003", "XXE", "YÜKSEK", "CWE-611", ".NET XmlDocument DtdProcessing",
     re.compile(r"DtdProcessing\s*=\s*(?:DtdProcessing\.)?Parse|XmlResolver"),
     ".NET XML ayrıştırıcısı DTD işliyor; DtdProcessing.Ignore kullanın, XmlResolver=null yapın."),
    ("XXE-004", "XXE", "ORTA", "CWE-611", "PHP simplexml/libxml Açık Entity",
     re.compile(r"simplexml_load_(?:string|file)(?![^)]*LIBXML_NOENT)|LIBXML_DTDLOAD"),
     "PHP XML ayrıştırıcısında entity çözümlemesi kısıtlanmamış; LIBXML_NONET kullanın."),

    # --- LDAP Injection ---
    ("LDAP-001", "LDAP Injection", "KRİTİK", "CWE-90", "LDAP Sorgusunda Kullanıcı Girdisi",
     re.compile(r"(?:ldap_search|ldap_search_s|ldap\.search_s|search_s|LDAPSearch|ldap\.search)[^;]*(?:\$|\{|req|params|query|input|username|user_id|user_name|form)",
                re.IGNORECASE),
     "LDAP filtresine kullanıcı girdisi gömülüyor; ldap_escape / parametrik filtre kullanın."),
    ("LDAP-002", "LDAP Injection", "YÜKSEK", "CWE-90", "LDAP Filter String Birleştirme",
     re.compile(r'filter\s*[:=]\s*["\'][^"\']*(?:\+|%s|%d|\$\{|\$[a-z])["\']'),
     "LDAP filtresi string birleştirmeyle kuruluyor; girdi önce kaçışlanmalı."),

    # --- Dosya Yükleme Güvenliği ---
    ("UPL-001", "Dosya Yükleme", "YÜKSEK", "CWE-434", "Dosya Yüklemede Uzantı Doğrulaması Yok",
     re.compile(r"(?:multer|formidable|bodyParser)[^;]*(?:file|upload)|(?:file\.name|filename)[^;]*(?:path|write|save)",
                re.IGNORECASE),
     "Yüklenen dosyanın türü/uzantısı doğrulanmıyor görünüyor; allow-list + MIME kontrolü ekleyin."),
    ("UPL-002", "Dosya Yükleme", "KRİTİK", "CWE-434", "Yüklenen Dosya Web Root'a Yazılıyor",
     re.compile(r"(?:writeFile|move|rename)[^;]*(?:public|wwwroot|static|htdocs|webroot)",
                re.IGNORECASE),
     "Yüklenen dosya doğrudan web root altına yazılıyor — web shell yükleme riski; içerik ve isim sterilizasyonu şart."),

    # --- Host/Referer Header Enjeksiyonu ---
    ("HOST-001", "Header Enjeksiyonu", "ORTA", "CWE-113", "Host Header Yanıta Gömülüyor",
     re.compile(r'(?:res\.redirect|redirect)\s*\(\s*[^)]*req\.headers\.(?:host|origin)|Location["\']\s*[,+]\s*req\.headers\.host'),
     "Host/Origin başlığı doğrulanmadan yönlendirmede/yanıtta kullanılıyor (cache poisoning / password reset poisoning)."),
    ("HOST-002", "Header Enjeksiyonu", "ORTA", "CWE-113", "Referer Header Log/Çıktıda Kullanımı",
     re.compile(r"(?:log|logger|console|print)[^;]*(?:req\.headers\.(?:referer|referrer|user-agent))|(?:req\.headers\.(?:referer|referrer|user-agent))[^;]*(?:log|render|send|json|redirect)"),
     "İstemci kontrollü başlıklar doğrulanmadan kullanılıyor."),

    # --- Logging / Bilgi Sızıntısı ---
    ("LOG-001", "Log Hijyeni", "ORTA", "CWE-532", "Şifre/Token Loglanıyor",
     re.compile(r"(?:log|logger|print|console)\w*\([^)]*(?:password|passwd|secret|token|api[_-]?key)",
                re.IGNORECASE),
     "Hassas alanlar log kaydına yazılıyor."),
    ("LOG-002", "Log Hijyeni", "DÜŞÜK", "CWE-209", "Stack Trace Kullanıcıya Döndürülüyor",
     re.compile(r"(?:catch[^{]*\{[^}]*)(?:res\.send|res\.json|response\.write)[^;]*err(?:or)?\s*(?:\.\s*(?:stack|message))?"),
     "Hata detayları istemciye sızdırılıyor; genel hata mesajı döndürün."),

    # --- 7-Dil Derin Tarayıcı Kuralları (Go, Rust, PHP, Java, C#, TS, Python) ---
    ("LANG-GO-001", "Go Güvenliği", "YÜKSEK", "CWE-295", "Go TLS InsecureSkipVerify Aktif",
     re.compile(r"InsecureSkipVerify\s*:\s*true"),
     "Go tls.Config içinde InsecureSkipVerify: true sertifika doğrulamasını devre dışı bırakır (MITM riski)."),
    ("LANG-GO-002", "Go Güvenliği", "KRİTİK", "CWE-78", "Go exec.Command Kullanıcı Girdisi",
     re.compile(r"exec\.Command(?:Context)?\s*\(\s*(?:[\"'](?:sh|bash|cmd)[\"']\s*,\s*[\"']-(?:c|C)[\"']|r\.URL|r\.Form|req\.)"),
     "Go exec.Command kabuk üzerinden veya doğrudan HTTP isteğiyle çağrılıyor."),
    ("LANG-RUST-001", "Rust Güvenliği", "ORTA", "CWE-119", "Rust unsafe Bloğu Kullanımı",
     re.compile(r"\bunsafe\s*\{"),
     "Rust bellek güvenliği garantilerini devre dışı bırakan unsafe bloğu; sınır ve FFI kontrollerini doğrulayın."),
    ("LANG-RUST-002", "Rust Güvenliği", "KRİTİK", "CWE-78", "Rust std::process::Command Kabuk Çağrısı",
     re.compile(r"Command::new\s*\(\s*[\"'](?:sh|bash|cmd)[\"']\s*\)"),
     "Rust Command::new ile kabuk çalıştırılıyor; argümanları doğrudan dizi olarak geçin."),
    ("LANG-PHP-001", "PHP Güvenliği", "KRİTİK", "CWE-98", "PHP Dinamik Dosya Dahil Etme (LFI/RFI)",
     re.compile(r"\b(?:include|include_once|require|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
     "PHP include/require içinde doğrudan kullanıcı girdisi kullanılıyor (LFI/RFI -> RCE)."),
    ("LANG-PHP-002", "PHP Güvenliği", "KRİTİK", "CWE-502", "PHP Güvensiz unserialize()",
     re.compile(r"\bunserialize\s*\(\s*\$"),
     "PHP unserialize() kullanıcı girdisiyle çağrıldığında PHP Object Injection / RCE yol açar; json_decode kullanın."),

    # --- Resmi PHP 2026 Güvenlik Bültenleri (https://www.php.net/archive/2026.php): CVE-2026-109618 (OOM RCE) & CVE-2026-109619 (Stale Global State RCE) ---
    ("PHP-ADV-001", "PHP Güvenliği (php2shell)", "KRİTİK", "CWE-416",
     "CVE-2026-109619 (GHSA-6wmf-4rv5-p3rp): session.upload_progress.enabled Açık (Stale Global State RCE)",
     re.compile(r"(?i)^\s*;?\s*session\.upload_progress\.enabled\s*=\s*[\"']?(?:on|1|true|yes)[\"']?\b"),
     "Birincil Çözüm (https://www.php.net/archive/2026.php): PHP'yi resmi paket kaynaklarından yamalı sürüme (PHP 8.5.13, 8.4.28, 8.3.37, 8.2.36) yükseltin ve bellekte eski binary kalmaması için tüm PHP işçilerini (systemctl restart php*-fpm / apache2 / httpd) tam yeniden başlatın. Güncelleme yapılana kadar geçici önlem olarak php.ini içinde session.upload_progress.enabled = Off (0) yapın."),
    ("PHP-ADV-002", "PHP Güvenliği (php2shell)", "KRİTİK", "CWE-416",
     "CVE-2026-109619: PHP-FPM Havuzunda session.upload_progress Kilitsiz veya Açık",
     re.compile(r"(?i)php_(?:admin_)?(?:value|flag)\[\s*session\.upload_progress\.enabled\s*\]\s*=\s*[\"']?(?:on|1|true|yes)[\"']?|php_(?:value|flag)\[\s*session\.upload_progress\.enabled\s*\]"),
     "Birincil Çözüm (https://www.php.net/archive/2026.php): PHP'yi resmi depodan 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltip PHP-FPM servisini tam yeniden başlatın (systemctl restart php*-fpm). Güncelleme öncesi geçici önlem olarak FPM havuzunda .user.ini ile ezilmemesi için php_admin_flag[session.upload_progress.enabled] = off tanımlayın (php_value/php_flag yeterli değildir)."),
    ("PHP-ADV-003", "PHP Güvenliği (php2shell)", "KRİTİK", "CWE-416",
     "CVE-2026-109619: Apache/.htaccess üzerinde session.upload_progress Açık",
     re.compile(r"(?i)php_(?:admin_)?(?:flag|value)\s+session\.upload_progress\.enabled\s+[\"']?(?:on|1|true|yes)[\"']?"),
     "Birincil Çözüm (https://www.php.net/archive/2026.php): Apache mod_php en yüksek riskli SAPI'dir; PHP'yi derhal 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltip Apache'yi tam yeniden başlatın (graceful reload değil, systemctl restart apache2/httpd). Güncelleme yapılana kadar sunucu genelinde php_admin_flag session.upload_progress.enabled off tanımlayın."),
    ("PHP-ADV-004", "PHP Güvenliği (php2shell)", "YÜKSEK", "CWE-416",
     "CVE-2026-109619: Etkisiz ini_set('session.upload_progress.enabled') Kullanımı",
     re.compile(r"(?i)ini_set\s*\(\s*[\"']session\.upload_progress\.enabled[\"']"),
     "Resmi Bülten Uyarısı (https://www.php.net/archive/2026.php): session.upload_progress.enabled direktifi PHP_INI_PERDIR seviyesindedir ve istek gövdesi uygulama kodu çalışmadan ÖNCE ayrıştırılır; ini_set() CVE-2026-109619'u engellemez! Birincil çözüm olarak PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne güncelleyin; geçici önlem gerekiyorsa php.ini ve FPM havuzunda kapatın."),
    ("PHP-ADV-005", "PHP Güvenliği (php2shell)", "YÜKSEK", "CWE-416",
     "CVE-2026-109619: PHP_SESSION_UPLOAD_PROGRESS / upload_progress Oturum Kullanımı",
     re.compile(r"PHP_SESSION_UPLOAD_PROGRESS|\$_SESSION\s*\[\s*[\"']upload_progress_"),
     "Uygulama RFC1867 session upload progress mekanizmasını kullanıyor (CVE-2026-109619 consumer yüzeyi). Birincil çözüm olarak PHP'yi resmi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltip PHP işçilerini yeniden başlatın; yamalanana kadar session.upload_progress.enabled = Off yapın (https://www.php.net/archive/2026.php)."),
    ("PHP-ADV-006", "PHP Güvenliği (php2shell)", "YÜKSEK", "CWE-416",
     "CVE-2026-109618: PHP 8.4+ request_parse_body() Multipart PUT/PATCH Saldırı Yüzeyi",
     re.compile(r"\brequest_parse_body\s*\("),
     "CVE-2026-109618 (https://www.php.net/archive/2026.php): PHP 8.4+ request_parse_body() fonksiyonu PUT ve PATCH isteklerinde de multipart/form-data ayrıştırır. Birincil çözüm olarak PHP 8.5.12 / 8.4.27 sürümüne yükseltin; ayrıca web sunucusu/proxy katmanında tüm HTTP metotlarında istek boyutunu ve multipart sınırlarını kısıtlayın."),
    ("PHP-ADV-007", "PHP Güvenliği (php2shell)", "KRİTİK", "CWE-1104",
     "CVE-2026-109618/109619 & 19 Kasım 2026 Sürümü: Yamasız PHP (< 8.5.13, < 8.4.28, < 8.3.37, < 8.2.36) veya EOL PHP",
     re.compile(r"(?i)^FROM\s+php:(?:[57]\.|8\.0|8\.1(?![0-9])|8\.2(?:\.(?:[0-9]|[12][0-9]|3[0-5])(?![0-9]))?(?!\.[0-9])|8\.3(?:\.(?:[0-9]|[12][0-9]|3[0-6])(?![0-9]))?(?!\.[0-9])|8\.4(?:\.(?:[0-9]|1[0-9]|2[0-7])(?![0-9]))?(?!\.[0-9])|8\.5(?:\.(?:[0-9]|1[0-2])(?![0-9]))?(?!\.[0-9]))|\"php\"\s*:\s*\"[\^~>=<]*\s*(?:5\.|7\.|8\.[01]\b)"),
     "Birincil Çözüm (https://www.php.net/archive/2026.php — 21 Ekim 2026 Bülteni): PHP 8.5.12, 8.4.27, 8.3.36 ve 8.2.35 altı tüm sürümler CVE-2026-109618 (OOM Corruption RCE) ve CVE-2026-109619 (Stale Global State RCE) açıklarına karşı savunmasızdır. Doğrudan resmi PHP paket kaynaklarından 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin (EOL 7.4/8.0/8.1 için resmi kaynak kod backport yamasını uygulayın veya desteklenen sürüme geçin) ve tüm PHP işçilerini tam yeniden başlatın."),
    ("PHP-ADV-008", "PHP Güvenliği (php2shell)", "KRİTİK", "CWE-94",
     "CVE-2026-109618/109619: Webshell / Uzaktan Komut Yürütme IOC Kalıbı",
     re.compile(r"(?i)(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(|(?:system|passthru|shell_exec|popen|proc_open)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)"),
     "PHP dosyasında gizlenmiş webshell veya doğrudan süper-global komut yürütme kalıbı (IOC) bulundu. Dosyayı izole edin, PHP'yi resmi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin (https://www.php.net/archive/2026.php) ve sunucu süreçleri ile multipart 500/502/SIGSEGV loglarını denetleyin."),
    ("PHP-ADV-009", "PHP Güvenliği (php2shell)", "KRİTİK", "CWE-665",
     "CVE-2026-109619 (GHSA-6wmf-4rv5-p3rp): PHP 8.5 fatal_error_backtraces Açık (Stale State Producer)",
     re.compile(r"(?i)^\s*;?\s*fatal_error_backtraces\s*=\s*[\"']?(?:on|1|true|yes)[\"']?\b|php_(?:admin_)?(?:flag|value)\[\s*fatal_error_backtraces\s*\]\s*=\s*[\"']?(?:on|1|true|yes)[\"']?"),
     "Resmi PHP 21 Ekim 2026 Bülteni (https://www.php.net/archive/2026.php): Yamasız PHP 8.5'te fatal_error_backtraces varsayılan olarak açıktır ve CVE-2026-109619'un onaylanmış tetikleyicisidir (producer). Birincil çözüm olarak PHP 8.5.12'ye güncelleyin; güncelleme yapılana kadar php.ini içinde fatal_error_backtraces = 0 (Off) yapıp tüm işçileri yeniden başlatın."),
    ("PHP-ADV-010", "PHP Güvenliği (php2shell)", "YÜKSEK", "CWE-789",
     "CVE-2026-109618 (GHSA-w8hw-w9fx-j79w): OOM Corruption İçin Sonlu memory_limit veya Yüksek post_max_size",
     re.compile(r"(?i)^\s*memory_limit\s*=\s*(?!-1\b)[0-9]+\s*[KMG]?\b|^\s*post_max_size\s*=\s*(?:[4-9][0-9]|[1-9][0-9]{2,})\s*[MG]\b"),
     "Resmi PHP 21 Ekim 2026 Bülteni (https://www.php.net/archive/2026.php — CVE-2026-109618 OOM RCE): Birincil çözüm PHP'yi resmi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltip işçileri yeniden başlatmaktır. Yamalanana kadar geçici önlem olarak php_admin_value[memory_limit] = -1 ve düşük post_max_size (8M veya 32M, upload_max_filesize < post_max_size) kullanın; PHP yamalandıktan sonra ise FPM'de memory_limit = -1 kalıntısını kaldırın."),
    ("PHP-ADV-011", "PHP Güvenliği (php2shell)", "YÜKSEK", "CWE-400",
     "CVE-2026-109618: Tehlikeli RLIMIT_AS / RLIMIT_DATA (ulimit -v) veya Aşırı Girdi Sınırları",
     re.compile(r"(?i)\b(?:RLIMIT_AS|RLIMIT_DATA|LimitAS|ulimit\s+-v)\b|^\s*max_input_vars\s*=\s*[0-9]{5,}|^\s*max_input_nesting_level\s*=\s*[0-9]{3,}"),
     "Resmi PHP 21 Ekim 2026 Bülteni Uyarısı (https://www.php.net/archive/2026.php): RLIMIT_AS / RLIMIT_DATA (ulimit -v) kullanımı PHP'de CVE-2026-109618 zafiyetli bellek ayırma hatasını doğrudan tetikler! Kesinlikle ulimit -v / RLIMIT_AS kullanmayın; bunun yerine PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne güncelleyin, container/cgroup bellek sınırı kullanın ve max_input_vars / max_file_uploads / max_input_nesting_level sınırlarını daraltın."),
    ("PHP-ADV-013", "PHP Güvenliği (2026 Advisories)", "YÜKSEK", "CWE-284",
     "CVE-2026-91768 (GHSA-62xp-839h-2637): PHP-FPM listen.allowed_clients IPv6 ACL Atlatma (24 Eylül 2026)",
     re.compile(r"(?i)^\s*listen\.allowed_clients\s*=.*:"),
     "Resmi PHP Bülteni (https://www.php.net/archive/2026.php): PHP 8.4.26 / 8.3.35 / 8.2.34 öncesi sürümlerde PHP-FPM FastCGI listen.allowed_clients içinde IPv6 adres karşılaştırması kısmi yapılır ve ACL atlatılabilir (CVE-2026-91768). PHP'yi resmi 8.4.27 / 8.3.36 / 8.2.35 sürümüne yükseltin veya Unix domain socket (listen = /run/php/php-fpm.sock) kullanın."),
    ("PHP-ADV-014", "PHP Güvenliği (2026 Advisories)", "YÜKSEK", "CWE-79",
     "CVE-2026-6735 (GHSA-7qg2-v9fj-4mwv): PHP-FPM pm.status_path Üzerinde XSS Açığı (07 Mayıs 2026)",
     re.compile(r"(?i)^\s*pm\.status_path\s*=\s*\S+"),
     "Resmi PHP Bülteni (https://www.php.net/archive/2026.php): PHP 8.5.6 / 8.4.21 / 8.3.31 / 8.2.31 öncesi sürümlerde PHP-FPM durum sayfası (pm.status_path) XSS zafiyeti barındırır (CVE-2026-6735). PHP'yi güncelleyin ve üretimde pm.status_path direktifini kapatın veya yalnızca dahili IP'lere kısıtlayın."),
    ("PHP-ADV-015", "PHP Güvenliği (2026 Advisories)", "KRİTİK", "CWE-89",
     "CVE-2026-17543 (GHSA-7qpv-r5mr-78m4): PostgreSQL E'...' Backslash Breakout SQL Injection (30 Temmuz 2026)",
     re.compile(r"(?i)\bpg_(?:query|send_query|execute)\s*\([^;]*E'[\s\S]*?\$|\bpg_escape_(?:string|literal|identifier)\s*\("),
     "Resmi PHP Bülteni (https://www.php.net/archive/2026.php): PHP 8.4.24 / 8.3.33 / 8.2.33 öncesi sürümlerde PostgreSQL E'...' kaçış dizilerinde ters eğik çizgi (backslash) ile SQL enjeksiyonu mümkündür (CVE-2026-17543). PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne güncelleyin ve parametreli pg_query_params() veya PDO prepared statement kullanın."),
    ("PHP-ADV-016", "PHP Güvenliği (2026 Advisories)", "YÜKSEK", "CWE-787",
     "CVE-2026-17544 (GHSA-x692-q9x7-8c3f): BCMath bccomp() / bcround() Sınır Dışı Yazma & Taşma (30 Temmuz & 24 Eylül 2026)",
     re.compile(r"(?i)\b(?:bccomp|bcround|BcMath\\Number::round)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)"),
     "Resmi PHP Bülteni (https://www.php.net/archive/2026.php): PHP 8.5.11 / 8.4.26 öncesi sürümlerde bccomp(), bcround() ve bc_is_zero_for_scale() fonksiyonlarında kullanıcı kontrollü scale/girdi ile Out-of-Bounds Write/Read (CVE-2026-17544) oluşur. PHP'yi resmi yamalı sürüme güncelleyin ve scale parametresini tam sayı aralığında (0..64) doğrulayın."),
    ("PHP-ADV-017", "PHP Güvenliği (2026 Advisories)", "KRİTİK", "CWE-787",
     "CVE-2026-14355 (GH-22187): openssl_encrypt() AES-WRAP-PAD Bellek Bozulması (02 Temmuz 2026)",
     re.compile(r"(?i)\bopenssl_encrypt\s*\([^;]*aes[0-9-]*-wrap-pad"),
     "Resmi PHP Bülteni (https://www.php.net/archive/2026.php): PHP 8.5.8 / 8.4.23 / 8.3.32 / 8.2.32 öncesi sürümlerde openssl_encrypt() içinde AES-WRAP-PAD şifreleme modu zend_mm_heap bellek bozulmasına (CVE-2026-14355) yol açar. PHP'yi güncelleyin ve AES-256-GCM kullanın."),
    ("PHP-ADV-018", "PHP Güvenliği (2026 Advisories)", "YÜKSEK", "CWE-502",
     "CVE-2026-6103 & CVE-2026-7260: Phar/PharData TAR Arşiv Enjeksiyonu & phar.readonly=Off (24 Eylül & 30 Temmuz 2026)",
     re.compile(r"(?i)^\s*;?\s*phar\.readonly\s*=\s*[\"']?(?:off|0|false|no)[\"']?\b|\bnew\s+Phar(?:Data)?\s*\(\s*\$"),
     "Resmi PHP Bülteni (https://www.php.net/archive/2026.php): PHP 8.4.26 / 8.3.35 / 8.2.34 öncesi sürümlerde Phar TAR ayrıştırıcısında tamsayı taşmasıyla arşiv girdisi enjeksiyonu (CVE-2026-6103) ve özyinelemeli sembolik bağ çökmesi (CVE-2026-7260) mevcuttur. PHP'yi güncelleyin, php.ini içinde phar.readonly = On yapın ve güvenilmeyen arşivleri PharData ile açmayın."),
    ("PHP-ADV-019", "PHP Güvenliği (2026 Advisories)", "KRİTİK", "CWE-416",
     "CVE-2026-7261 & CVE-2026-6722: SoapServer SOAP_PERSISTENCE_SESSION Use-After-Free & Sonsuz Özyineleme (Mayıs & Eylül 2026)",
     re.compile(r"(?i)\bSOAP_PERSISTENCE_SESSION\b|->setPersistence\s*\("),
     "Resmi PHP Bülteni (https://www.php.net/archive/2026.php): PHP 8.4.26 / 8.3.35 / 8.2.34 öncesi sürümlerde SoapServer SOAP_PERSISTENCE_SESSION kullanımı Use-After-Free (CVE-2026-7261), Stale Pointer (CVE-2026-6722) ve sınırsız özyineleme (GHSA-rgrp-mwpx-f6rm) zafiyetlerine yol açar. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin."),
    ("PHP-ADV-020", "PHP Güvenliği (2026 Advisories)", "ORTA", "CWE-116",
     "GHSA-ch8v-r6jh-4vvr & CVE-2026-91769: FILTER_SANITIZE_ENCODED 0xFF Atlatma & OpenSSL Wildcard/CN Doğrulama Hatası (24 Eylül 2026)",
     re.compile(r"(?i)\bFILTER_SANITIZE_ENCODED\b|verify_peer_name[\"']?\s*=>\s*false"),
     "Resmi PHP Bülteni (https://www.php.net/archive/2026.php): PHP 8.3.35 / 8.2.34 öncesi sürümlerde FILTER_SANITIZE_ENCODED 0xFF baytını kodlamaz (GHSA-ch8v-r6jh-4vvr) ve OpenSSL SAN uyuşmazlığında CN'ye geri düşer (CVE-2026-91769 / CVE-2026-91767). rawurlencode() kullanın ve PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin."),
    ("PHP-ADV-012", "PHP Güvenliği (php2shell)", "ORTA", "CWE-1104",
     "CVE-2026-109618/109619: İstek Başına Hatalı INI (Diagnostics Producer) veya Üçüncü Parti Depo Gecikmesi",
     re.compile(r"(?i)rpms\.remirepo\.net|ini_set\s*\(\s*[\"'](?:error_reporting|display_errors)[\"']"),
     "Resmi PHP 21 Ekim 2026 Bülteni (https://www.php.net/archive/2026.php): CVE-2026-109619 için istek başlatma öncesi uyarı (diagnostic) üreten geçersiz/deprecated per-request INI ayarlarını kaldırın (error_reporting/display_errors/@ ile gizlemek zafiyeti engellemez) ve PHP'yi resmi paket depolarından 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin."),
    ("PHP-ADV-021", "PHP Güvenliği (2026 Advisories)", "KRİTİK", "CWE-502",
     "CVE-2026-115560 (23 Ekim 2026 Bülteni): session.serialize_handler Çalışma Zamanı Değişimi & Session Upload Progress RCE",
     re.compile(r"(?i)ini_set\s*\(\s*[\"\']session\.serialize_handler[\"\']|^\s*session\.serialize_handler\s*=\s*[\"\']?(?:php_binary|php_serialize)[\"\']?\b"),
     "Resmi PHP 23 Ekim 2026 Bülteni (https://www.php.net/archive/2026.php#2026-10-23-1 — CVE-2026-115560): Yapılandırmada session.serialize_handler = php_binary veya php_serialize iken çalışma zamanında session_start() öncesinde ini_set('session.serialize_handler', 'php') çağrılması ve session.upload_progress.enabled açık olması uzaktan kod yürütmeye (RCE) yol açar. Birincil önlem olarak php.ini ve FPM havuzunda session.upload_progress.enabled = 0 (Off) yapın ve çalışma zamanında serialize_handler değiştirmeyin."),
    # --- Resmi PHP 19 Kasım 2026 Güvenlik Sürümleri (8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 — 17 CVE) ---
    ("PHP-ADV-022", "PHP Güvenliği (Kasım 2026 Bülteni)", "KRİTİK", "CWE-416",
     "CVE-2026-129474 (GHSA-8mjj-2r7p-4hg2): magic method backtrace Use-After-Free RCE (19 Kasım 2026)",
     re.compile(r"(?i)debug_backtrace\s*\(|debug_print_backtrace\s*\(|set_error_handler\s*\("),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129474): Yamasız PHP'de magic method (__call/__get/__set...) tetiklenmesi sırasında backtrace alınırken use-after-free ile uzaktan kod yürütme (RCE) mümkündür. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin; error handler içinde debug_backtrace() kullanımını gözden geçirin."),
    ("PHP-ADV-023", "PHP Güvenliği (Kasım 2026 Bülteni)", "KRİTİK", "CWE-416",
     "CVE-2026-129182 (GHSA-2fjv-p558-g82m): last_fatal_error_backtrace Global UAF — fatal_error_backtraces Producer (19 Kasım 2026)",
     re.compile(r"(?i)^\s*;?\s*fatal_error_backtraces\s*=\s*[\"']?(?:on|1|true|yes)[\"']?\b"),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129182): PHP 8.5'te fatal_error_backtraces açıkken shutdown sonrası last_fatal_error_backtrace globalinin yeniden doldurulması use-after-free ile RCE'ye yol açar. PHP'yi 8.5.13'e yükseltin; güncelleme öncesi php.ini'de fatal_error_backtraces = Off yapın ve işçileri yeniden başlatın."),
    ("PHP-ADV-024", "PHP Güvenliği (Kasım 2026 Bülteni)", "KRİTİK", "CWE-444",
     "CVE-2026-129289 (GHSA-qc49-hpvq-g2w6): PHP-FPM Okunmamış HTTP Gövdesi ile Request Smuggling (19 Kasım 2026)",
     re.compile(r"(?i)^\s*listen\s*=|^\s*pm\.\s"),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129289): Yamasız PHP-FPM, ardışık isteklerde okunmamış HTTP istek gövdesini sonraki isteğe taşıyarak ön uç proxy arkasında request smuggling'e imkân verir. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin; proxy katmanında Content-Length/gövde tüketimi tutarlılığını doğrulayın."),
    ("PHP-ADV-025", "PHP Güvenliği (Kasım 2026 Bülteni)", "KRİTİK", "CWE-502",
     "CVE-2026-126714 & CVE-2026-129481 (GHSA-fm2m-fjf5-v3cp / GHSA-g3vh-838c-65v7): Kısmen Üzerine Yazılan Session Dosyaları & Kesilen Session Shutdown UAF RCE (19 Kasım 2026)",
     re.compile(r"(?i)session_write_close\s*\(|^\s*session\.save_path\s*="),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-126714 & CVE-2026-129481): Yamasız PHP'de session dosyalarının kısmen üzerine yazılması (NUL baytı sonrası session ID taşması) ve yarıda kesilen session kapanışında use-after-free uzaktan kod yürütmeye (RCE) izin verir. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin ve uzun süreli oturum kilidi olan endpoint'leri gözden geçirin."),
    # --- PHP 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 (19 Kasım 2026) — kaynak: php.net/archive/2026.php + php-net.pro PHP 8.2.36 makalesi ---
    ("PHP-ADV-026", "PHP Güvenliği (Kasım 2026 Bülteni)", "ORTA", "CWE-125",
     "CVE-2026-129538 (GHSA-5j3f-64r7-f564): PHP-CGI PATH_INFO Düzeltmesinde Sınır Dışı Okuma/Yazma (19 Kasım 2026)",
     re.compile(r"(?i)cgi\.fix_pathinfo\s*=\s*[\"']?(?:1|on|true|yes)[\"']?\b|\bSCRIPT_FILENAME\b[^\n]*\$"),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129538): Yamasız PHP-CGI'de PATH_INFO düzeltmesi sırasında sınır dışı okuma/yazma oluşur. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin; üretimde php-cgi yerine PHP-FPM kullanın ve cgi.fix_pathinfo=0 yapın."),
    ("PHP-ADV-027", "PHP Güvenliği (Kasım 2026 Bülteni)", "KRİTİK", "CWE-416",
     "CVE-2026-129496 (GHSA-gr4f-wgx5-jpfv): Timezone Cache Use-After-Free RCE — date_default_timezone_set Yüzeyi (19 Kasım 2026)",
     re.compile(r'(?i)date_default_timezone_set\s*\(\s*\$|\btimezone_name_from_abbr\s*\('),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129496): Yamasız PHP'de timezone önbelleğinde use-after-free ile uzaktan kod yürütme (RCE) mümkündür. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin ve kullanıcı girdisiyle timezone değiştiren çağrıları doğrulayın."),
    ("PHP-ADV-028", "PHP Güvenliği (Kasım 2026 Bülteni)", "ORTA", "CWE-79",
     "CVE-2026-129292 (GHSA-3mg3-cr28-46gc): PHP-FPM pm.status_path XSS — user/script Alanları Kaçışsız (19 Kasım 2026)",
     re.compile(r'(?i)^\s*pm\.status_path\s*=\s*\S+'),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129292): Yamasız PHP-FPM durum sayfası user ve script alanlarını HTML kaçışı olmadan yansıtır (XSS). PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin; pm.status_path'i üretimde kapatın veya yalnızca dahili ağlara kısıtlayın."),
    ("PHP-ADV-029", "PHP Güvenliği (Kasım 2026 Bülteni)", "YÜKSEK", "CWE-269",
     "CVE-2026-129291 (GHSA-jm4m-qfqx-967m): PHP-FPM epoll Use-After-Free ile Yerel Yetki Yükseltme (19 Kasım 2026)",
     re.compile(r'(?i)^\s*(?:pm\s*=\s*(?:dynamic|static|ondemand)|events\.mechanism\s*=\s*epoll|listen\.owner|listen\.group)'),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129291): Yamasız PHP-FPM'de epoll use-after-free yerel yetki yükseltmeye imkân verir. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin; havuz kullanıcı ayrıcalıklarını en aza indirin ve process manager yapılandırmasını gözden geçirin."),
    ("PHP-ADV-030", "PHP Güvenliği (Kasım 2026 Bülteni)", "YÜKSEK", "CWE-347",
     "CVE-2026-128090 (GHSA-68fq-fh7h-f8gr): PHAR OpenSSL İmza Algoritma Düşürme Atlatması (19 Kasım 2026)",
     re.compile(r"(?i)\bPhar\s*\([^)]*\$|phar\.readonly\s*=\s*[\"']?(?:off|0|false|no)[\"']?"),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-128090): Yamasız PHP'de PHAR OpenSSL imza doğrulaması algoritma düşürme (downgrade) ile atlatılabilir. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin, php.ini'de phar.readonly = On yapın ve güvenilmeyen .phar arşivlerini yüklemeyin."),
    ("PHP-ADV-031", "PHP Güvenliği (Kasım 2026 Bülteni)", "ORTA", "CWE-200",
     "CVE-2026-15353 (GHSA-q23r-hr55-xmpg): SOAP Hatalı Dizi Boyutları ile Bilgi İfşası (19 Kasım 2026)",
     re.compile(r'(?i)\bSoap(?:Server|Client|Var)\s*\(|\?wsdl\b'),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-15353): Yamasız PHP'de SOAP yanıtında hatalı biçimlendirilmiş dizi boyutları hassas bellek içeriğini ifşa edebilir. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin ve SOAP arayüzlerinde girdi boyutlarını doğrulayın."),
    ("PHP-ADV-032", "PHP Güvenliği (Kasım 2026 Bülteni)", "ORTA", "CWE-416",
     "CVE-2026-129506 (GHSA-4646-p932-gw34): SOAP DTD Entity İşlenmesinde Use-After-Free (19 Kasım 2026)",
     re.compile(r'(?i)libxml_disable_entity_loader\s*\(\s*false|LIBXML_NOENT'),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-129506): Yamasız PHP'de SOAP DTD entity referanslarının işlenmesi sırasında use-after-free oluşur. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin ve SOAP/XML işlemede harici entity çözümlemesini (LIBXML_NOENT / entity loader) devre dışı bırakın."),
    ("PHP-ADV-033", "PHP Güvenliği (Kasım 2026 Bülteni)", "YÜKSEK", "CWE-319",
     "CVE-2026-128064 (GHSA-f6gg-rchx-xw8j): Büyük/Küçük Harf Karışık HTTPS/FTPS URL'leri Düz Metin Sızıntısı (19 Kasım 2026)",
     re.compile(r"(?i)file_get_contents\s*\(\s*[\"'](?:https?|ftps?)://|fopen\s*\(\s*[\"'](?:https?|ftps?)://"),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-128064): Yamasız PHP'de karışık harfli (mixed-case) HTTPS/FTPS URL şemaları yanlış çözümlenerek verinin şifresiz (düz metin) kanaldan gönderilmesine yol açar. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin ve URL şemalarını küçük harfe normalize edin."),
    ("PHP-ADV-034", "PHP Güvenliği (Kasım 2026 Bülteni)", "YÜKSEK", "CWE-476",
     "CVE-2026-127960 (GHSA-mmf9-xm3v-hg2x): Katlanmış HTTP Yanıt Başlıkları ile DoS (19 Kasım 2026)",
     re.compile(r"(?i)header\s*\(\s*[\"'][^\"']*\r?\\\n|expose_php\s*=\s*[\"']?(?:on|1|true)[\"']?"),
     "Resmi PHP 19 Kasım 2026 Güvenlik Sürümü (https://www.php.net/archive/2026.php — CVE-2026-127960): Yamasız PHP'de katlanmış (folded) HTTP yanıt başlıkları sunucuda hizmet dışı bırakmaya (DoS) yol açar. PHP'yi 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 sürümüne yükseltin ve başlık çıktılarında satır sonu karakterleri göndermeyin."),
    ("PHP-ADV-035", "PHP / WordPress Güvenliği (Kasım 2026 Bülteni)", "KRİTİK", "CWE-502",
     "CVE-2026-134481 (CVSS 9.8): WordPress Ultimate Member PHP Object Injection & Deserialization RCE (26 Kasım 2026)",
     re.compile(r"(?i)(?:ultimate[-_]member|wpackagist-plugin/ultimate-member|\bum_user\b|\bum_profile\b|\bum_account\b)[^;\n]*(?:unserialize\s*\(|\$this->um_)|(?:\$this->um_|ultimate_member)[^;\n]*unserialize|unserialize\s*\(\s*(?:\$_POST|\$_GET|\$_REQUEST|\$userdata|\$user_meta|base64_decode\s*\(\s*\$_(?:POST|GET|REQUEST))"),
     "WordPress Ultimate Member (CVE-2026-134481 - CVSS 9.8, 26 Kasım 2026): <= 2.14.1 sürümlerinde güvenilmeyen kullanıcı girdisinin doğrudan unserialize() edilmesi PHP Object Injection ile RCE / Account Takeover sağlar. Eklentiyi acilen 2.14.2+ sürümüne yükseltin ve kullanıcı girdilerini asla unserialize() etmeyin; json_decode() kullanın."),
    # --- Oracle MySQL Critical Patch Update Bültenleri (Ekim 2026 & 2025 CPU) ---
    ("MYSQL-ADV-001", "MySQL Güvenliği (Oracle CPU)", "KRİTİK", "CWE-287",
     "CVE-2026-114952: Kimlik Doğrulamasız MySQL Client Programs Sürümü (8.4.0-8.4.13, 9.7.0-9.7.4, 26.10 — CVSS 9.1)",
     re.compile(r"(?i)(?:image:\s*mysql:|(?:mysql|mariadb)[\s/=:]+)v?(?:8\.4\.(?:[0-9]|1[0-3])(?![0-9])|9\.7\.(?:[0-4])(?![0-9])|26\.10(?![0-9.]))"),
     "Oracle CPU Bülteni (kaynak: cve.now/CVE-2026-114952 & nvd.nist.gov): MySQL Server/Cluster client programs bileşeninde kimlik doğrulaması gerekmeden ağ üzerinden kritik veri okuma/değiştirme/silme zafiyeti (CVSS 9.1). Etkilenen sürümler: 8.4.0-8.4.13, 9.7.0-9.7.4, 26.10. Oracle Critical Patch Update ile yamalı sürüme yükseltin ve 3306 portunu yalnızca güvenilir hostlara kısıtlayın."),
    ("MYSQL-ADV-002", "MySQL Güvenliği (Oracle CPU)", "ORTA", "CWE-400",
     "CVE-2025-53044 / CVE-2025-30688 / CVE-2025-21490: InnoDB & Optimizer DoS Etkilenen MySQL Sürümleri",
     re.compile(r"(?i)(?:image:\s*mysql:|(?:mysql|mariadb)[\s/=]+)v?8\.0\.(?:[0-9]|[1-3][0-9]|4[0-3])(?![0-9])"),
     "Oracle CPU Bültenleri (kaynak: nvd.nist.gov): MySQL 8.0.0-8.0.43 InnoDB'de yüksek yetkili tam DoS (CVE-2025-53044), 8.0.0-8.0.41 Optimizer'da düşük yetkili tam DoS (CVE-2025-30688) ve 8.0.40 öncesi InnoDB DoS (CVE-2025-21490). Oracle CPU ile yamalı sürüme yükseltin; şüpheli sorgular için max_execution_time ve resource-group sınırları kullanın."),
    # --- Resmi Node.js 21 Ekim 2026 Güvenlik Bülteni (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases) ---
    ("NODE-ADV-001", "Node.js Güvenliği (Ekim 2026 Bülteni)", "KRİTİK", "CWE-1104",
     "CVE-2026-111497 / CVE-2026-105482 / CVE-2026-105483 / CVE-2026-106069: Yamasız veya EOL Node.js Sürümü (< 26.12.1, < 24.22.1, < 22.23.4)",
     re.compile(r"(?i)^FROM\s+node:(?:1[0-9]\.|2[0135]\.|20\.|18\.|22(?:\.(?:[0-9]|1[0-9]|2[0-2]|23\.[0-3]))?(?:[-\s]|$)|24(?:\.(?:[0-9]|1[0-9]|2[01]|22\.0))?(?:[-\s]|$)|26(?:\.(?:[0-9]|1[01]|12\.0))?(?:[-\s]|$))|^v?(?:1[0-9]|20|21|23|25)\.[0-9]+\.[0-9]+\s*$|^v?22\.(?:[0-9]|1[0-9]|2[0-2]|23\.[0-3])\b|^v?24\.(?:[0-9]|1[0-9]|2[01]|22\.0)\b|^v?26\.(?:[0-9]|1[01]|12\.0)\b"),
     "Birincil Çözüm (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases): Node.js 26.12.1, 24.22.1 ve 22.23.4 altı tüm sürümler ile EOL sürümler (<= 20.x, 21.x, 23.x, 25.x) Brotli RCE (CVE-2026-111497), dns.resolve NUL byte (CVE-2026-105482) ve TLS hostname bypass (CVE-2026-105483, CVE-2026-106069) dahil 10 güvenlik açığından etkilenmektedir. Doğrudan resmi Node.js v26.12.1, v24.22.1 (LTS) veya v22.23.4 (LTS) sürümüne yükseltin ve servisleri yeniden başlatın."),
    ("NODE-ADV-002", "Node.js Güvenliği (Ekim 2026 Bülteni)", "KRİTİK", "CWE-787",
     "CVE-2026-111497 (High — RCE): Node.js Brotli Decoder Out-of-Bounds Write Uzaktan Kod Yürütme Yüzeyi",
     re.compile(r"\b(?:brotliDecompress(?:Sync)?|createBrotliDecompress)\s*\(|[\"']accept-encoding[\"']\s*:\s*[\"'][^\"']*\bbr\b", re.IGNORECASE),
     "Resmi Node.js Ekim 2026 Bülteni (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases — CVE-2026-111497): Yamasız Node.js (26.x < 26.12.1, 24.x < 24.22.1, 22.x < 22.23.4) içindeki Brotli çözücüsünde sınır dışı yazma (OOB write) uzaktan kod yürütmeye (RCE) izin verir. Birincil çözüm olarak Node.js'i v26.12.1 / v24.22.1 / v22.23.4 sürümüne yükseltin; güncellenene kadar güvenilmeyen kaynaklardan gelen Brotli (br) sıkıştırmasını devre dışı bırakın."),
    ("NODE-ADV-003", "Node.js Güvenliği (Ekim 2026 Bülteni)", "YÜKSEK", "CWE-170",
     "CVE-2026-105482 (High): dns.resolve() NUL Karakter (\0) Alan Adı Kesme (Truncation) Zafiyeti",
     re.compile(r"\bdns\.(?:promises\.)?resolve(?:4|6|Any|Cname|Caa|Mx|Naptr|Ns|Ptr|Soa|Srv|Txt)?\s*\(\s*(?![\"'])"),
     "Resmi Node.js Ekim 2026 Bülteni (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases — CVE-2026-105482): Node.js 26.x, 24.x ve 22.x sürümlerinde dns.resolve* fonksiyonları NUL karakter (\x00) içeren alan adlarını keserek yanlış hedefe çözümleme yapabilir. Birincil çözüm olarak Node.js v26.12.1 / v24.22.1 / v22.23.4 sürümüne yükseltin ve dns.resolve girdilerinde NUL bayt (\0) kontrolü uygulayın."),
    ("NODE-ADV-004", "Node.js Güvenliği (Ekim 2026 Bülteni)", "YÜKSEK", "CWE-295",
     "CVE-2026-105483 / CVE-2026-106069 / CVE-2026-106072 (High/Medium): TLS Sertifika Hostname & Non-Canonical IP Doğrulama Atlatma",
     re.compile(r"\bcheckServerIdentity\s*:|\btls\.connect\s*\([^)]*(?:host|servername)\s*:\s*(?![\"'])"),
     "Resmi Node.js Ekim 2026 Bülteni (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases): Tam genişlikli (fullwidth) rakamlarla yazılmış IP'ler (CVE-2026-105483), esnek çözümlenen IP biçimleri (CVE-2026-106069) ve kanonik olmayan IPv4 adresleri (CVE-2026-106072) TLS sertifika hostname doğrulamasını atlatabilir. Node.js'i v26.12.1 / v24.22.1 / v22.23.4 sürümüne yükseltin ve dış bağlantı host adreslerini kanonik IP/ASCII biçimine normalize edin."),
    ("NODE-ADV-005", "Node.js Güvenliği (Ekim 2026 Bülteni)", "ORTA", "CWE-444",
     "CVE-2026-105481 (Medium): Keep-Alive Soketlerde İstek Gönderilmeden Önce Yazılan Yanıtın İşlenmesi",
     re.compile(r"new\s+(?:http|https)\.Agent\s*\(\s*\{[^}]*keepAlive\s*:\s*true"),
     "Resmi Node.js Ekim 2026 Bülteni (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases — CVE-2026-105481): Node.js 26.x, 24.x ve 22.x sürümlerinde keep-alive soketleri sonraki istek gönderilmeden önce sokete yazılmış erken yanıtları işleyerek HTTP yanıt kaçakçılığına (response smuggling) yol açabilir. Node.js'i v26.12.1 / v24.22.1 / v22.23.4 sürümüne güncelleyin."),
    ("NODE-ADV-006", "Node.js Güvenliği (Ekim 2026 Bülteni)", "ORTA", "CWE-338",
     "CVE-2026-106074 (Medium): Startup Snapshot / SEA İçinde crypto.randomUUID() ve randomInt() Entropi Tekrarı",
     re.compile(r"--build-snapshot|--snapshot-blob|--experimental-sea-config|\bv8\.startupSnapshot\b"),
     "Resmi Node.js Ekim 2026 Bülteni (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases — CVE-2026-106074): Kullanıcı alanı başlangıç anlık görüntülerinde (startup snapshots) ve tek yürütülebilir uygulamalarda (SEA) crypto.randomUUID() ve crypto.randomInt() entropi önbelleği kaydedildiği için her süreç aynı değerleri tekrar üretir. Node.js'i v26.12.1 / v24.22.1 / v22.23.4 sürümüne güncelleyin ve snapshot/SEA imajlarını yeniden oluşturun."),
    ("NODE-ADV-007", "Node.js Güvenliği (Ekim 2026 Bülteni)", "DÜŞÜK", "CWE-285",
     "CVE-2026-106071 (Low): Permission Model Wildcard (*) Radix Lookup ile Dosya Sistemi Aşırı Yetkilendirmesi",
     re.compile(r"--allow-fs-(?:read|write)=[^\s]*\*"),
     "Resmi Node.js Ekim 2026 Bülteni (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases — CVE-2026-106071): Node.js 26.x Permission Model içinde wildcard (*) içeren dosya yolu kuralları radix araması hatası nedeniyle hedeflenenden geniş dizin erişimi verir. Node.js v26.12.1 sürümüne yükseltin veya tam dizin yolları kullanın."),
    ("NODE-ADV-008", "Node.js Güvenliği (Ekim 2026 Bülteni)", "DÜŞÜK", "CWE-285",
     "CVE-2026-106073 (Low): fs.realpathSync ile Node.js Permission Model Atlatma",
     re.compile(r"\bfs\.realpathSync(?:\.native)?\s*\("),
     "Resmi Node.js Ekim 2026 Bülteni (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases — CVE-2026-106073): Node.js 26.x, 24.x ve 22.x sürümlerinde fs.realpathSync çağrısı Permission Model kontrollerini atlatabilir. Node.js'i v26.12.1 / v24.22.1 / v22.23.4 sürümüne yükseltin."),
    ("NODE-ADV-009", "Node.js Güvenliği (Ekim 2026 Bülteni)", "YÜKSEK", "CWE-1104",
     "Node.js Ekim 2026 Bağımlılık Güncellemesi: Yamasız Undici Sürümü (< 7.30.1 / < 8.12.2)",
     re.compile(r"\"undici\"\s*:\s*\"[\^~>=<]*\s*(?:[1-6]\.|7\.(?:[0-9]|1[0-9]|2[0-9]|30\.0)\b|8\.(?:[0-9]|1[01]|12\.[01])\b)"),
     "Resmi Node.js Ekim 2026 Bülteni (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases): Node.js güvenlik sürümüyle birlikte genel güvenlik açıklarını gidermek için Undici 8.12.2 (Node 26.x) ve 7.30.1 (Node 24.x/22.x) sürümlerine güncellenmiştir. Node.js'i ve doğrudan tanımlı undici paketini güncelleyin."),
    ("NODE-ADV-010", "Node.js Güvenliği (Ekim 2026 Bülteni)", "DÜŞÜK", "CWE-400",
     "CVE-2026-106070 (Low): Node.js 26.x zlib Geçersiz ZIP Yerel Başlık Önbellekleme Hatası",
     re.compile(r"\bzlib\.(?:unzip|unzipSync|createUnzip)\s*\("),
     "Resmi Node.js Ekim 2026 Bülteni (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases — CVE-2026-106070): Node.js 26.x zlib modülünde geçersiz ZIP yerel başlıklarının önbelleğe alınması hatasını gidermek için Node.js v26.12.1 sürümüne yükseltin."),
    # --- Resmi Node.js 9 Aralık 2026 Güvenlik Bülteni (https://nodejs.org/tr/blog/vulnerability/december-2026-security-releases) ---
    ("NODE-ADV-011", "Node.js Güvenliği (Aralık 2026 Bülteni)", "YÜKSEK", "CWE-1104",
     "Node.js Aralık 2026 Güvenlik Bülteni: Yamasız Node.js Sürümü (< 26.15.0, < 24.24.0, < 22.24.0) - CVE-2026-143941..143948",
     re.compile(r"(?i)^FROM\s+node:(?:1[0-9]\.|2[0135]\.|20\.|18\.|22(?:\.(?:[0-9]|1[0-9]|2[0-2]|23(?:\.[0-3])?)(?:\.\d+)?)?(?:[-\s]|$)|24(?:\.(?:[0-9]|1[0-9]|2[0-3])(?:\.\d+)?)?(?:[-\s]|$)|26(?:\.(?:[0-9]|1[0-4])(?:\.\d+)?)?(?:[-\s]|$))|^v?(?:1[0-9]|20|21|23|25)\.[0-9]+\.[0-9]+\s*$|^v?22\.(?:[0-9]|1[0-9]|2[0-3])\b|^v?24\.(?:[0-9]|1[0-9]|2[0-3])\b|^v?26\.(?:[0-9]|1[0-4])\b"),
     "Birincil Çözüm (https://nodejs.org/tr/blog/vulnerability/december-2026-security-releases): Node.js 26.15.0, 24.24.0 ve 22.24.0 altı tüm sürümler 17 güvenlik açığından (CVE-2026-143941 HTTP/2 respondWithFD UAF DoS, CVE-2026-143942 TLS renegotiation, CVE-2026-143943 IPv6 TLS bypass, CVE-2026-143948 PEM DoS) etkilenmektedir. Resmi Node.js v26.15.0, v24.24.0 (LTS) veya v22.24.0 (LTS) sürümüne yükseltin."),
    ("NODE-ADV-012", "Node.js Güvenliği (Aralık 2026 Bülteni)", "YÜKSEK", "CWE-416",
     "CVE-2026-143941 (CVSS 7.5 High): HTTP/2 stream.respondWithFD() Use-After-Free Uzaktan DoS",
     re.compile(r"\.respondWithFD\s*\("),
     "Node.js Aralık 2026 Bülteni (CVE-2026-143941): HTTP/2 stream.respondWithFD() bekleyen dosya okumasında istemci RST_STREAM gönderdiğinde use-after-free çökmeye (DoS) yol açar. Node.js v26.15.0 / v24.24.0 / v22.24.0 sürümüne yükseltin."),
    ("NODE-ADV-013", "Node.js Güvenliği (Aralık 2026 Bülteni)", "YÜKSEK", "CWE-295",
     "CVE-2026-143942 (High): TLS requestCert:true + rejectUnauthorized:false İstemci Sertifikası Yeniden Anlaşma Atlatma",
     re.compile(r"(?:requestCert\s*:\s*true[^\n]{0,200}rejectUnauthorized\s*:\s*false|rejectUnauthorized\s*:\s*false[^\n]{0,200}requestCert\s*:\s*true)"),
     "Node.js Aralık 2026 Bülteni (CVE-2026-143942): requestCert:true ve rejectUnauthorized:false ile kurulan TLS sunucularında istemci TLS yeniden anlaşmasıyla güvenilmeyen sertifikada authorized:true kalabilir. Node.js v26.15.0 / v24.24.0 / v22.24.0 sürümüne yükseltin."),
    ("NODE-ADV-014", "Tedarik Zinciri (pnpm CVE-2026-145650)", "KRİTİK", "CWE-22",
     "CVE-2026-145650 (CVSS 10.0 Kritik): pnpm enable-global-virtual-store=true Path Traversal / RCE Yüzeyi",
     re.compile(r"(?im)^\s*enable-global-virtual-store\s*=\s*true\b"),
     "Aralık 2026 Kritik Bülten (CVE-2026-145650): pnpm v12.0.0–12.9.x sürümlerinde enable-global-virtual-store=true aktifken kötü niyetli paket sürüm dizesiyle keyfi dosya yazma / RCE oluşur. pnpm >= 12.10.0 sürümüne güncelleyin veya küresel sanal depoyu kapatın."),

    ("LANG-JAVA-001", "Java Güvenliği", "KRİTİK", "CWE-502", "Java ObjectInputStream.readObject Deserialization",
     re.compile(r"\bObjectInputStream\b[^;]*\.readObject\s*\("),
     "Java ObjectInputStream.readObject güvensiz serileştirme çözümü RCE riski taşır."),
    ("LANG-JAVA-002", "Java Güvenliği", "KRİTİK", "CWE-917", "Spring SpEL Expression Güvensiz Değerlendirme",
     re.compile(r"SpelExpressionParser\s*\(\s*\)[^;]*\.parseExpression\s*\([^\"')]"),
     "Spring Expression Language (SpEL) kullanıcı girdisiyle değerlendirildiğinde RCE oluşur."),
    ("LANG-CS-001", "C# / .NET Güvenliği", "KRİTİK", "CWE-502", ".NET BinaryFormatter / NetDataContractSerializer Kullanımı",
     re.compile(r"\b(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter)\b"),
     ".NET BinaryFormatter ve türevleri güvensizdir (RCE); System.Text.Json kullanın."),
    ("LANG-CS-002", "C# / .NET Güvenliği", "KRİTİK", "CWE-89", ".NET FromSqlRaw / ExecuteSqlRaw Birleştirme",
     re.compile(r"\b(?:FromSqlRaw|ExecuteSqlRaw)\s*\(\s*(?:\$\"|[^)]*\+)"),
     "Entity Framework FromSqlRaw/ExecuteSqlRaw içinde dize birleştirme SQLi oluşturur; FromSqlInterpolated kullanın."),

    # --- Özel Yüzeyler: AI/Agents, WebSocket, Mass Assignment, CI/CD, Local IPC ---
    ("AI-SEC-001", "AI & Ajan Güvenliği", "YÜKSEK", "CWE-77", "LLM Çıktısının Doğrudan Kod/Kabuk Olarak Yürütülmesi",
     re.compile(r"(?:eval|exec|subprocess\.(?:run|Popen)|os\.system)\s*\([^)]*(?:completion|llm_output|ai_response|chat_res|choices\[0\])", re.IGNORECASE),
     "LLM yanıtı doğrulanmadan kod veya kabuk komutu olarak yürütülüyor (Prompt Injection -> RCE)."),
    ("AI-SEC-002", "AI & Ajan Güvenliği", "YÜKSEK", "CWE-74", "System Prompt İçine Doğrudan Kullanıcı Girdisi Formatlama (Prompt Injection)",
     re.compile(r"role[\"']?\s*:\s*[\"']system[\"'][^}]*content[\"']?\s*:\s*(?:f[\"']|[^,}\n]*(?:req\.|request\.|user_input|query|params))", re.IGNORECASE),
     "Kullanıcı girdisi doğrudan system prompt içerisine birleştiriliyor; sistem talimatları ile kullanıcı mesajlarını ayrı rollerde tutun."),
    ("AI-SEC-003", "AI & Ajan Güvenliği", "YÜKSEK", "CWE-79", "LLM Çıktısının Sanitize Edilmeden HTML/DOM Olarak Basılması (AI Markdown XSS)",
     re.compile(r"(?:innerHTML|dangerouslySetInnerHTML|v-html|document\.write)\s*[=:]\s*[^;\n]*(?:llm_output|ai_response|completion|choices\[0\]|assistant_msg)", re.IGNORECASE),
     "LLM çıktısı DOMPurify veya güvenli metin bağlamı olmadan doğrudan HTML'e basılıyor (Indirect Prompt Injection -> Stored/DOM XSS)."),
    ("AI-SEC-004", "AI & Ajan Güvenliği", "YÜKSEK", "CWE-918", "LLM Tool/Function Call Argümanından Doğrudan Ağ İsteği (AI Agent SSRF)",
     re.compile(r"(?:fetch|axios\.(?:get|post)|urllib\.request\.urlopen|requests\.(?:get|post))\s*\(\s*(?:tool_args|function_args|llm_args|ai_url)", re.IGNORECASE),
     "LLM ajanının ürettiği URL argümanı SSRF/allowlist doğrulaması olmadan doğrudan fetch ediliyor."),
    ("AI-SEC-005", "AI & Ajan Güvenliği", "ORTA", "CWE-285", "RAG / Vektör Veritabanı Sorgusunda Kiracı/Kullanıcı Filtresi Eksikliği",
     re.compile(r"\.(?:similarity_search|max_marginal_relevance_search|as_retriever)\s*\(\s*[^,)]+\s*\)"),
     "Vektör aramasında kullanıcı/tenant yetki filtresi (filter={...}) belirtilmemiş; çapraz kullanıcı RAG veri sızıntısı oluşabilir."),
    ("WS-SEC-001", "WebSocket Güvenliği", "ORTA", "CWE-346", "WebSocket Origin Kontrolü Eksik (CheckOrigin: true)",
     re.compile(r"CheckOrigin\s*:\s*func\([^)]*\)\s*bool\s*\{\s*return\s+true\s*\}|origins\s*:\s*[\"']\*[\"']"),
     "WebSocket bağlantılarında tüm Origin'lere izin veriliyor (Cross-Site WebSocket Hijacking)."),
    ("WS-SEC-002", "WebSocket Güvenliği", "YÜKSEK", "CWE-409",
     "Node.js ws WebSocketServer maxPayload / perMessageDeflate Sınırı Eksikliği (CVE-2026-162250..53)",
     re.compile(r"new\s+(?:ws\.)?WebSocket(?:\.Server|Server)\s*\(\s*\{(?![^}]{0,260}\b(?:maxPayload\s*:|perMessageDeflate\s*:\s*false)\b)"),
     "ws WebSocketServer örneğinde açık maxPayload sınırı veya perMessageDeflate: false tanımlanmamış; sıkıştırılmış veya parçalı WebSocket frame'leri bellek/event-loop DoS (CVE-2026-162250..53) oluşturabilir."),
    ("MASS-001", "Mass Assignment", "YÜKSEK", "CWE-915", "ORM Create/Update İçine Doğrudan req.body Geçilmesi",
     re.compile(r"\.(?:create|update|findOneAndUpdate|updateMany|assign)\s*\(\s*req\.(?:body|query)\s*[,)]"),
     "İstemci gövdesi (req.body) alan filtrelemesi (DTO/allowlist) olmadan doğrudan ORM modeline yazılıyor."),
    ("CICD-001", "CI/CD Güvenliği", "KRİTİK", "CWE-78", "GitHub Actions Workflow Script Injection",
     re.compile(r"run\s*:.*\$\{\{\s*github\.event\.(?:issue|pull_request|comment|commits|head_commit|discussion)\.[^}]*(?:title|body|message|ref|label)"),
     "GitHub Actions run bloğunda güvenilmeyen event verisi doğrudan kabuğa enjekte ediliyor; ortam değişkeni üzerinden geçirin."),
    ("CICD-002", "CI/CD Güvenliği", "KRİTİK", "CWE-829", "GitHub Actions pull_request_target Tetikleyicisi (Pwn Request Riski)",
     re.compile(r"^\s*pull_request_target\s*:", re.IGNORECASE),
     "pull_request_target dış PR'lara secret ve yazma yetkisi verir; güvenilmeyen PR kodunu checkout/build etmekten kaçının."),
    ("CICD-003", "CI/CD Güvenliği", "YÜKSEK", "CWE-250", "GitHub Actions Aşırı Yetkili GITHUB_TOKEN (write-all)",
     re.compile(r"permissions\s*:\s*(?:write-all|contents\s*:\s*write)", re.IGNORECASE),
     "Workflow izinlerinde en az ayrıcalık (permissions: read-all) ilkesini uygulayın; yalnızca gereken işi yetkilendirin."),
    ("CICD-004", "CI/CD Güvenliği", "ORTA", "CWE-829", "GitHub Actions Sabitlenmemiş (Unpinned) 3. Parti Action Kullanımı",
     re.compile(r"uses\s*:\s*(?!actions/|github/)[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@(?:main|master|HEAD|v\d+)\b"),
     "3. parti GitHub Action'ları dal/etiket (@main/@v1) yerine tam 40 karakterlik commit SHA değerine sabitleyin (Tedarik Zinciri Koruması)."),
    ("JWT-005", "JWT & OAuth", "KRİTİK", "CWE-347", "JWT Header 'jku' veya 'x5u' URL'sinin Doğrulanmadan Fetch Edilmesi",
     re.compile(r"(?:fetch|axios|urlopen|requests\.get)\s*\([^)]*(?:header\[\s*[\"'](?:jku|x5u)[\"']\s*\]|unverified_header\.(?:jku|x5u)|header\.(?:jku|x5u))", re.IGNORECASE),
     "JWT başlığındaki jku/x5u adresi allowlist olmadan çekiliyor; saldırgan kendi JWKS anahtarıyla sahte token imzalayabilir."),
    ("JWT-006", "JWT & OAuth", "YÜKSEK", "CWE-22", "JWT Header 'kid' Parametresinin Dosya Yolu veya SQL Sorgusunda Kullanımı",
     re.compile(r"(?:open|readFile|readFileSync|execute|query)\s*\([^)]*(?:header\[\s*[\"']kid[\"']\s*\]|header\.kid)", re.IGNORECASE),
     "JWT 'kid' (Key ID) parametresi doğrudan dosya okuma veya SQL sorgusuna geçiriliyor (Path Traversal / SQLi)."),
    ("OAUTH-001", "JWT & OAuth", "YÜKSEK", "CWE-352", "OAuth 2.0 Akışında CSRF Koruması (state) Devre Dışı veya Eksik",
     re.compile(r"state\s*:\s*false|checkState\s*:\s*false|disable_state_check\s*=\s*True", re.IGNORECASE),
     "OAuth 2.0 / OIDC akışında state doğrulaması kapatılmış; OAuth CSRF ile hesap bağlama/ele geçirme saldırılarına yol açar."),
    ("OAUTH-002", "JWT & OAuth", "YÜKSEK", "CWE-601", "OAuth redirect_uri İçin Güvensiz Wildcard veya Regex Eşleşmesi",
     re.compile(r"redirect_uri[s]?\s*[:=]\s*[^;\n]*\*"),
     "OAuth redirect_uri tanımında wildcard (*) kullanılmış; açık yönlendirme üzerinden authorization code çalınabilir."),
    ("OAUTH-003", "JWT & OAuth", "KRİTİK", "CWE-180",
     "CVE-2026-162896 (GHSA-63jm-59jj-478j, CVSS 9.3): Yamasız OAuth2 Proxy Sürümü (7.5.1 - 7.15.4)",
     re.compile(
         r"(?i)(?:github\.com/oauth2-proxy/oauth2-proxy(?:/v7)?\s+v?|"
         r"oauth2[-_]proxy(?:/oauth2[-_]proxy)?\s*[:=@]\s*v?)"
         r"7\.(?:5\.[1-9]\d*|[6-9]\.\d+|1[0-4]\.\d+|15\.[0-4])(?![0-9.])"
     ),
     "CVE-2026-162896 (GHSA-63jm-59jj-478j / EUVD-2026-171395 — CVSS 9.3 Kritik): OAuth2 Proxy 7.5.1 ile 7.15.4 arasındaki sürümlerde isAllowedPath() ve GetRequestPath() yol normalizasyonu uyumsuzluğu nedeniyle --skip-auth-route veya --skip-auth-regex tanımlı ortamlarda kimlik doğrulama atlatma (Authentication Bypass) zafiyeti bulunur. OAuth2 Proxy sürümünü v7.15.5 veya üzerine yükseltin ve skip-auth muafiyetlerini daraltın."),
    ("OAUTH-004", "JWT & OAuth", "YÜKSEK", "CWE-180",
     "CVE-2026-162896: OAuth2 Proxy Yol Tabanlı Skip-Auth Muafiyeti (--skip-auth-route / --skip-auth-regex)",
     re.compile(
         r"(?i)(?:--skip-auth-(?:route|regex)\b|"
         r"OAUTH2_PROXY_SKIP_AUTH_(?:ROUTES|REGEX)\b|"
         r"\bskip_auth_(?:routes|regex)\s*[:=])"
     ),
     "CVE-2026-162896 (GHSA-63jm-59jj-478j): OAuth2 Proxy 7.5.1–7.15.4 sürümlerinde --skip-auth-route / --skip-auth-regex muafiyetleri kodlanmış nokta segmentleri (%2e%2e/), çift eğik çizgi (//) veya servlet matrix parametreleriyle aşağı akış (downstream) serviste farklı çözümlenerek atlatılabilir. OAuth2 Proxy >= v7.15.5 kullandığınızı ve proxy ile arka uç yol normalizasyonunun tutarlı olduğunu doğrulayın."),
    ("K8S-006", "Kubernetes", "KRİTİK", "CWE-250", "Docker Socket (/var/run/docker.sock) Container İçine Mount Ediliyor",
     re.compile(r"/var/run/docker\.sock"),
     "Container içine docker.sock bağlanması doğrudan host root yetkisi (Container Escape) anlamına gelir."),
    ("K8S-007", "Kubernetes", "YÜKSEK", "CWE-250", "Kubernetes hostPID veya hostNetwork Aktif",
     re.compile(r"\b(?:hostPID|hostNetwork|hostIPC)\s*:\s*true\b"),
     "Pod'un host ağ veya süreç命名 alanını (hostPID/hostNetwork) paylaşması izolasyonu ortadan kaldırır."),
    ("K8S-008", "Kubernetes", "YÜKSEK", "CWE-269", "Kubernetes RBAC Wildcard (*) Yetkilendirmesi veya cluster-admin Bağlaması",
     re.compile(r"verbs\s*:\s*\[\s*[\"']\*[\"']\s*\]|roleRef[\s\S]{0,80}cluster-admin"),
     "Kubernetes RBAC tanımlarında wildcard (*) fiilleri veya cluster-admin rolü aşırı yetkilendirme oluşturur."),
    ("SUP-001", "Tedarik Zinciri", "YÜKSEK", "CWE-427", "Pip --extra-index-url veya --trusted-host Kullanımı (Dependency Confusion Riski)",
     re.compile(r"--extra-index-url\s+https?://|--trusted-host\s+"),
     "pip --extra-index-url kullanımı genel PyPI deposuna öncelik vererek Dependency Confusion (uzaktan kod yürütme) saldırılarına yol açar; --index-url kullanın."),
    ("SUP-002", "Tedarik Zinciri", "ORTA", "CWE-829", "package.json İçinde Sabitlenmemiş Git/HTTP Bağımlılık veya Güvensiz postinstall",
     re.compile(r"[\"']postinstall[\"']\s*:\s*[\"'][^\"']*(?:curl|wget|bash|sh\s+-c|node\s+-e)"),
     "package.json postinstall betiğinde ağdan kod indirme/çalıştırma kalıbı tespit edildi (Tedarik Zinciri / Malicious Package Riski)."),
    ("SMUG-001", "HTTP Request Smuggling", "YÜKSEK", "CWE-444", "HTTP Request Smuggling / Desync Zafiyetine Açık Başlık Yapılandırması",
     re.compile(r"insecureHTTPParser\s*:\s*true|allow_chunked_with_content_length|ignore_invalid_headers\s+off", re.IGNORECASE),
     "HTTP ayrıştırıcısında gevşek mod (insecureHTTPParser:true / çelişkili CL+TE kabulü) HTTP Request Smuggling (CL.TE / TE.CL desync) saldırılarına yol açar."),
    ("IPC-001", "Masaüstü & Yerel IPC", "KRİTİK", "CWE-94", "Electron nodeIntegration Aktif veya contextIsolation Kapalı",
     re.compile(r"nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false"),
     "Electron penceresinde nodeIntegration:true veya contextIsolation:false XSS'i doğrudan RCE'ye dönüştürür."),
    # --- Faz 2: Next.js / React, Laravel / PHP, Spring Boot / ASP.NET / SAML ---
    ("NEXT-001", "Framework Güvenliği (Next.js)", "YÜKSEK", "CWE-918", "Next.js Image Optimizer Wildcard remotePatterns/domains SSRF Riski",
     re.compile(r"hostname\s*:\s*[\"']\*\*?[\"']|domains\s*:\s*\[[^\]]*[\"']\*[\"']"),
     "next.config içinde wildcard (*) remotePatterns/domains kullanımı Image Optimizer üzerinden SSRF ve kaynak tüketimine yol açar; yalnızca güvenilen alan adlarını izin listesine alın."),
    ("NEXT-002", "Framework Güvenliği (Next.js)", "YÜKSEK", "CWE-915", "Next.js Server Action / API Route İçinde Doğrudan FormData/Body Mass Assignment",
     re.compile(r"(?:prisma|db)\.[a-zA-Z0-9_]+\.(?:create|update|upsert)\s*\(\s*\{\s*data\s*:\s*(?:Object\.fromEntries\s*\(\s*formData\s*\)|req\.body|await\s+req\.json\s*\(\s*\))"),
     "İstemciden gelen formData/body nesnesi şema doğrulaması (Zod/Valibot) ve alan beyaz listesi olmadan doğrudan veritabanına yazılıyor."),
    ("NEXT-003", "İstemci & DOM Güvenliği", "YÜKSEK", "CWE-345", "Güvensiz postMessage Wildcard TargetOrigin ('*') veya Origin Doğrulama Eksikliği",
     re.compile(r"\.postMessage\s*\([^,\n]{1,200},\s*[\"']\*[\"']\s*\)"),
     "window.postMessage çağrısında targetOrigin='*' kullanımı hassas verilerin herhangi bir origin tarafından okunmasına neden olur; kesin origin belirtin."),
    ("LARAVEL-001", "Framework Güvenliği (Laravel)", "YÜKSEK", "CWE-915", "Laravel Eloquent Modelinde $guarded = [] (Mass Assignment Riski)",
     re.compile(r"\$guarded\s*=\s*\[\s*\]\s*;"),
     "$guarded = [] tanımı modelin tüm sütunlarını toplu atamaya açar (örn. is_admin/role manipülasyonu); açık $fillable beyaz listesi kullanın."),
    ("LARAVEL-002", "Framework Güvenliği (Laravel)", "YÜKSEK", "CWE-79", "Laravel Blade Kaçışsız Çıktı ({!! ... !!}) ile Kullanıcı/İstek Verisi",
     re.compile(r"\{!!\s*\$(?:request|_GET|_POST|input|user|query|param|body|content|html)[^!]{0,120}!!\}", re.IGNORECASE),
     "Blade {!! !!} sözdizimi HTML kaçışını devre dışı bırakır; kullanıcı kontrollü veride doğrudan XSS'e yol açar. {{ }} veya sunucu taraflı sanitizer kullanın."),
    ("LARAVEL-003", "Güvensiz Deserialization", "KRİTİK", "CWE-502", "PHP unserialize() allowed_classes Kısıtı Olmadan veya phar:// Kullanımı",
     re.compile(r"\bunserialize\s*\(\s*\$[^,\)]{1,120}\)|phar://", re.IGNORECASE),
     "PHP unserialize() çağrısı ['allowed_classes' => false] olmadan veya phar:// akış sarmalayıcısı ile POP gadget zinciri üzerinden RCE riski taşır."),
    ("FW-001", "Framework Güvenliği (Spring Boot)", "YÜKSEK", "CWE-200", "Spring Boot Actuator Tüm Uç Noktalarının Dışa Açılması (include=*)",
     re.compile(r"management\.endpoints\.web\.exposure\.include\s*[:=]\s*[\"']?\*[\"']?"),
     "Spring Boot Actuator '*' ile env, heapdump, mappings ve shutdown uç noktalarını açığa çıkarır; yalnızca 'health,info' açın ve kimlik doğrulaması uygulayın."),
    ("FW-002", "Framework Güvenliği (ASP.NET)", "KRİTİK", "CWE-502", "ASP.NET ViewState MAC Doğrulaması Kapalı veya Şifreleme Devre Dışı",
     re.compile(r"enableViewStateMac\s*=\s*[\"']false[\"']|viewStateEncryptionMode\s*=\s*[\"']Never[\"']", re.IGNORECASE),
     "enableViewStateMac='false' ayarı ViewState deserialization yoluyla doğrudan RCE riski oluşturur; MAC ve şifrelemeyi her zaman zorunlu tutun."),
    ("FW-003", "Kimlik & SSO (SAML)", "KRİTİK", "CWE-347", "SAML / XML İmza Doğrulaması Devre Dışı (Signature Bypass Riski)",
     re.compile(r"wantAssertionsSigned\s*[:=]\s*false|wantResponseSigned\s*[:=]\s*false|validate_signature\s*[:=]\s*False", re.IGNORECASE),
     "SAML yanıt/iddia imza doğrulamasının kapatılması kimlik doğrulama atlatma (SSO Account Takeover) zafiyetine yol açar."),
    ("FW-004", "Güvensiz Deserialization", "KRİTİK", "CWE-502", "Güvensiz Nesne Deserialization (ObjectInputStream / BinaryFormatter / pickle / yaml.load)",
     re.compile(r"\bnew\s+ObjectInputStream\s*\(|\bBinaryFormatter\s*\(|\bpickle\.loads?\s*\(|\byaml\.load\s*\([^)\n]*(?!Loader\s*=\s*yaml\.SafeLoader)\)"),
     "Güvenilmeyen verilerin ObjectInputStream, BinaryFormatter, pickle veya SafeLoader'sız yaml.load ile çözümlenmesi uzaktan kod yürütmeye (RCE) yol açar."),
    # --- Faz 2: AI / LLM, RAG & MCP Güvenliği ---
    ("AI-SEC-006", "AI & Ajan Güvenliği", "YÜKSEK", "CWE-284", "RAG / Vector DB Sorgusunda Tenant/Kullanıcı İzolasyon Filtresi Eksik",
     re.compile(r"\.(?:similarity_search|similarity_search_with_score|max_marginal_relevance_search)\s*\(\s*[^)\n]{1,120}\)(?!.*filter\s*=)"),
     "Vektör veritabanı (RAG) sorgusunda filter/namespace tenant izolasyonu görünmüyor; çapraz kiracı (cross-tenant) hassas veri sızıntısı riski oluşabilir."),
    ("AI-SEC-007", "AI & Ajan Güvenliği", "YÜKSEK", "CWE-74", "Dolaylı Prompt Injection Riski (Dış İçeriğin Doğrudan Sistem Promptuna Eklenmesi)",
     re.compile(r"system_prompt\s*(?:\+=|=\s*f[\"'][^\"']*\{)(?:[^;\n]{0,120})(?:html|scraped|webpage|email_body|document_text|retrieved|tool_output)", re.IGNORECASE),
     "Dış kaynaklı (web/e-posta/doküman) veri sistem promptuna doğrudan gömülüyor; dolaylı prompt injection ile ajan talimatları ele geçirilebilir."),
    ("AI-SEC-008", "AI & Ajan Güvenliği", "ORTA", "CWE-835", "Sınırsız AI Ajan / Araç Yürütme Döngüsü (max_iterations Eksik/Devre Dışı)",
     re.compile(r"max_iterations\s*=\s*(?:None|0|-1)|max_steps\s*=\s*(?:None|0|-1)"),
     "Ajan döngülerinde üst adım sınırı (max_iterations) kaldırılmış; sonsuz araç çağrısı, maliyet patlaması veya hizmet aksaması (DoS) oluşabilir."),
    ("AI-SEC-009", "AI & Ajan Güvenliği", "KRİTİK", "CWE-78", "MCP / AI Araç İşleyicisinde Model Çıktısının Doğrudan Kabuk/Eval'e Verilmesi",
     re.compile(r"(?:subprocess\.(?:run|Popen|call)|os\.system|execSync|child_process\.exec)\s*\([^)\n]*(?:tool_args|tool_input|llm_output|model_response|arguments\[)", re.IGNORECASE),
     "LLM veya MCP aracından gelen argümanlar doğrulama/izin listesi olmadan işletim sistemi kabuğuna geçiriliyor (Command Injection / RCE)."),
    ("AI-SEC-010", "AI & Ajan Güvenliği", "YÜKSEK", "CWE-79", "LLM Çıktısının Temizlenmeden HTML DOM Sink'ine Yazılması",
     re.compile(r"(?:innerHTML|outerHTML|dangerouslySetInnerHTML)\s*[:=]\s*[^;\n]*(?:llm|gpt|claude|gemini|assistant|completion|aiResponse|markdown)", re.IGNORECASE),
     "LLM tarafından üretilen metin/HTML doğrudan DOM sink'ine yazılıyor; Stored/Indirect Prompt Injection üzerinden DOM XSS oluşur. Sanitizer API / DOMPurify kullanın."),
    ("AI-SEC-011", "AI & Ajan Güvenliği", "KRİTİK", "CWE-306", "CVE-2026-59726 / Strix aa66dc2: MCP Bridge veya Yardımcı Proxy'nin 0.0.0.0 / Dış Ağa Açılması",
     re.compile(r"(?i)(?:ruflo|mcp[-_]?bridge|mcp[-_]?server|ncat)[^\n]*(?:0\.0\.0\.0|--host\s+0\.0\.0\.0|-l\s+0\.0\.0\.0)|^\s*-\s*[\"']?(?:0\.0\.0\.0:)?\d{2,5}:(?:3000|3001|8080|8765|9000)\b.*(?:mcp|ruflo)", re.IGNORECASE),
     "30 Kasım 2026 Radarı (CVE-2026-59726 ruflo & usestrix/strix aa66dc2): MCP köprüleri ve ncat yardımcı proxy'leri varsayılan olarak 0.0.0.0 yerine yalnızca 127.0.0.1 (loopback) üzerinde dinlemeli; dış port yayını gerekiyorsa Bearer token veya mTLS zorunlu tutulmalıdır."),
    ("AI-SEC-012", "AI & Ajan Güvenliği", "YÜKSEK", "CWE-89", "LLM Çıktısının Doğrudan SQL Sorgusuna Geçirilmesi (AI-to-SQLi)",
     re.compile(r"(?:execute|query|raw)\s*\(\s*(?:f[\"'][^\"']*\{)?[^)\n]{0,80}(?:llm_output|ai_response|model_reply|assistant_msg|completion)\b", re.IGNORECASE),
     "LLM yanıtı doğrudan SQL sorgu yürütmesine geçirilmiş; salt-okunur parametreli sorgular ve şema/izin beyaz listesi zorunlu tutun."),
    ("AI-SEC-013", "AI & Ajan Güvenliği", "YÜKSEK", "CWE-74", "RAG Belge Metninin Temizlenmeden Prompt Şablonuna Eklenmesi (Indirect Prompt Injection)",
     re.compile(r"(?:prompt|messages)\s*[\+=].*(?:rag_chunk|retrieved_doc|context_docs|vector_result|page_content)", re.IGNORECASE),
     "Harici RAG belge parçaları sınır ayracı (untrusted-data fence) ve içerik temizleme olmadan LLM istemine birleştiriliyor."),
    ("AI-SEC-014", "AI & Ajan Güvenliği", "ORTA", "CWE-284", "Aşırı Yetkili veya Kısıtsız MCP Araç Tanımı (Unrestricted Tool Schema)",
     re.compile(r"(?:execute_shell|run_command|write_any_file|delete_all)[\"']?\s*[,:]\s*(?!.*approval|.*confirm)", re.IGNORECASE),
     "Yüksek etkili MCP/ajan araçları için insan onayı (human-in-the-loop) ve parametre beyaz listesi zorunlu kılın."),
    # --- Faz 2: Cloud IAM, IaC & Modern Protokoller ---
    ("CLOUD-001", "Bulut & IaC Güvenliği", "KRİTİK", "CWE-732", "AWS S3 Genel Erişim ACL (public-read / block_public_acls=false)",
     re.compile(r"acl\s*=\s*[\"']public-read(?:-write)?[\"']|block_public_acls\s*=\s*false|ignore_public_acls\s*=\s*false", re.IGNORECASE),
     "S3 kovası herkese açık (public) olarak yapılandırılmış; veri sızıntısına yol açar. Block Public Access ayarlarını true tutun."),
    ("CLOUD-002", "Bulut & IaC Güvenliği", "YÜKSEK", "CWE-918", "AWS EC2 IMDSv1 Etkin (http_tokens = optional)",
     re.compile(r"http_tokens\s*=\s*[\"']optional[\"']", re.IGNORECASE),
     "EC2 metadata servisinde IMDSv1'e izin verilmiş; SSRF zafiyeti ile IAM rol kimlik bilgileri çekilebilir. http_tokens = 'required' (IMDSv2) zorunlu kılın."),
    ("CLOUD-003", "Bulut & IaC Güvenliği", "KRİTİK", "CWE-269", "Bulut IAM Politikasında Aşırı Geniş Wildcard Yetki (Action: * / Resource: *)",
     re.compile(r"[\"']Action[\"']\s*:\s*[\"']\*[\"']|actions\s*=\s*\[\s*[\"']\*[\"']\s*\]"),
     "IAM politikasında Action='*' kullanımı en az ayrıcalık ilkesini ihlal eder; yalnızca gereken spesifik API aksiyonlarını tanımlayın."),
    ("CLOUD-004", "CI/CD Güvenliği", "YÜKSEK", "CWE-287", "GitHub Actions OIDC Güven Politikasında Geniş Wildcard Repo Kısıtı",
     re.compile(r"token\.actions\.githubusercontent\.com:sub[\"']?\s*[:=]\s*[\"']repo:\*(?::\*|/|\")"),
     "OIDC trust policy içinde 'repo:*' wildcard kullanımı herhangi bir GitHub deposunun bulut rolünüzü üstlenmesine izin verir; org/repo/ref kısıtı ekleyin."),
    ("CLOUD-005", "API & Protokol Güvenliği", "YÜKSEK", "CWE-319", "Şifresiz gRPC Sunucu/İstemci (createInsecure / insecure_channel) veya Reflection",
     re.compile(r"grpc\.ServerCredentials\.createInsecure\s*\(|grpc\.insecure_channel\s*\(|reflection\.enable_server_reflection\s*\("),
     "Üretim ortamında şifresiz gRPC bağlantısı (TLS/mTLS yok) veya açık server reflection tüm iç servis şemasını ifşa eder."),
    # --- Faz 2: Kriptografi & Zamanlama (Timing) ---
    ("CRYPTO-006", "Zayıf Kriptografi", "YÜKSEK", "CWE-338", "Güvenlik Token/OTP/Parola Üretiminde Kriptografik Olmayan PRNG",
     re.compile(r"(?:token|secret|otp|reset_?code|nonce|session_?id|api_?key)\s*[:=]\s*[^\n]{0,80}(?:Math\.random\s*\(|random\.(?:random|randint|choice|choices)\s*\(|\brand\s*\()", re.IGNORECASE),
     "Güvenlik belirteci üretiminde tahmin edilebilir PRNG kullanılıyor; crypto.randomBytes / secrets.token_urlsafe / random_bytes kullanın."),
    ("CRYPTO-007", "Zayıf Kriptografi", "ORTA", "CWE-208", "HMAC/İmza/API Anahtarı Doğrulamasında Sabit Zamanlı Olmayan Karşılaştırma",
     re.compile(r"\b(?:signature|hmac|digest|expected_sig|api_key|webhook_secret|reset_token)\s*(?:===?|!==?)\s*(?:req\.|request\.|header|provided|user_|input|sig|token)", re.IGNORECASE),
     "Gizli imza/anahtar doğrudan ==/=== ile karşılaştırılıyor (Timing Attack riski); hmac.compare_digest veya crypto.timingSafeEqual kullanın."),
]

# =============================================================
# Ana Entegrasyon: Derin Analiz Çağrısı
# =============================================================

def run_deep_analysis(fpath, rel_path):
    """Tek dosya için tüm derin analizcileri çalıştırır."""
    findings = []

    ext = os.path.splitext(fpath)[1].lower()
    base = os.path.basename(fpath).lower()

    # Python AST
    if ext == ".py":
        findings += analyze_python_ast(fpath, rel_path)

    # JS taint
    if ext in (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"):
        findings += analyze_js_taint(fpath, rel_path)

    # Entropy (tüm kod dosyaları)
    if ext in (".js", ".ts", ".jsx", ".tsx", ".py", ".php", ".java", ".go", ".rb", ".rs", ".cs", ".env", ".yml", ".yaml") or ".env" in base:
        findings += analyze_entropy(fpath, rel_path)

    # Genişletilmiş regex kuralları
    try:
        with open(fpath, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return findings

    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped:
            continue
        is_comment = stripped.startswith(("//", "#", "*", "/*"))
        for rule_id, category, severity, cwe, title, rx, desc in EXTRA_RULES:
            if is_comment and rule_id not in ("PHP-ADV-001", "PHP-ADV-009", "PHP-ADV-018", "PHP-ADV-021"):
                continue
            m = rx.search(line)
            if m:
                # ENT blocklist kontrolü CMD için değil; genel
                findings.append({
                    "rule_id": rule_id, "category": category, "severity": severity,
                    "cwe": cwe, "title": title,
                    "file": rel_path, "line": lineno,
                    "match": m.group(0)[:120],
                    "description": desc,
                    "fix": desc,
                    "analyzer": "extended_regex"
                })

    return findings
