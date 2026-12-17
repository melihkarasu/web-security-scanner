#!/usr/bin/env python3
"""
report_exporter.py — VRT (Bugcrowd/HackerOne) ve Yönetici (Executive) Rapor Dışa Aktarıcısı.

Bulguları 7-Soru Triage Kapısı, Savunma Risk Zinciri korelasyonu ve PII/sır kanıt hijyeni
ile zenginleştirerek denetim / ödül avcılığı / yönetim kurulu raporları üretir.
Yalnızca Python 3 standart kütüphanesi kullanır.
"""

from datetime import datetime, timezone
import re

from ai_orchestrator import evaluate_triage_gate, correlate_security_chains
from redaction import sanitize_evidence

_VRT_MAP = [
    (("sql", "sqli", "cwe-89"), ("P1", "Server-Side Injection > SQL Injection", 9.8)),
    (("rce", "command", "deserial", "cwe-78", "cwe-502", "cwe-94"), ("P1", "Server-Side Injection > Remote Code Execution", 9.8)),
    (("ssrf", "imds", "cwe-918"), ("P1", "Server-Side Request Forgery (SSRF)", 8.6)),
    (("saml", "oauth", "jwt", "auth", "cwe-287", "cwe-347"), ("P1", "Broken Authentication and Session Management", 8.8)),
    (("xss", "innerhtml", "blade", "cwe-79"), ("P2", "Cross-Site Scripting (XSS)", 7.4)),
    (("cors", "cwe-942"), ("P2", "Server Security Misconfiguration > CORS Misconfiguration", 7.5)),
    (("idor", "tenant", "rag", "cwe-284", "cwe-639"), ("P2", "Broken Access Control (IDOR / Cross-Tenant)", 7.7)),
    (("secret", "credential", "key", "cwe-798"), ("P2", "Sensitive Data Exposure > Hardcoded Credentials", 8.2)),
    (("csrf", "cwe-352"), ("P3", "Cross-Site Request Forgery (CSRF)", 6.5)),
    (("redirect", "cwe-601"), ("P4", "Unvalidated Redirects and Forwards", 4.7)),
    (("cookie", "header", "csp", "hsts", "cwe-614", "cwe-693"), ("P4", "Server Security Misconfiguration > Security Headers / Cookies", 4.3)),
]

_SEV_FALLBACK = {
    "KRİTİK": ("P1", "Critical Security Flaw", 9.1),
    "CRITICAL": ("P1", "Critical Security Flaw", 9.1),
    "YÜKSEK": ("P2", "High Severity Vulnerability", 7.5),
    "HIGH": ("P2", "High Severity Vulnerability", 7.5),
    "ORTA": ("P3", "Medium Severity Finding", 5.3),
    "MEDIUM": ("P3", "Medium Severity Finding", 5.3),
    "DÜŞÜK": ("P4", "Low Severity Hardening Note", 3.1),
    "LOW": ("P4", "Low Severity Hardening Note", 3.1),
}


def map_finding_to_vrt(finding):
    """Bulguyu Bugcrowd VRT önceliği (P1-P5), kategori ve tahmini CVSS v3.1 skoruna eşler."""
    text = " ".join(str(finding.get(k) or "") for k in ("rule_id", "category", "title", "cwe")).lower()
    for keywords, result in _VRT_MAP:
        if any(re.search(r"(?<![a-z0-9-])" + re.escape(kw) + r"(?![a-z0-9])", text) for kw in keywords):
            return {"vrt_priority": result[0], "vrt_category": result[1], "cvss_estimate": result[2]}
    sev = str(finding.get("severity") or "ORTA").upper()
    prio, cat, score = _SEV_FALLBACK.get(sev, ("P5", "Informational", 0.0))
    return {"vrt_priority": prio, "vrt_category": cat, "cvss_estimate": score}


def enrich_findings(findings, scope_policy=None):
    """Her bulguya VRT eşlemesi, 7-Soru Triage Kapısı sonucu ve temizlenmiş kanıt ekler."""
    seen_fps = set()
    enriched = []
    for raw in findings or []:
        clean = sanitize_evidence(raw)
        triage = evaluate_triage_gate(clean, scope_policy=scope_policy, seen_fingerprints=seen_fps)
        vrt = map_finding_to_vrt(clean)
        item = dict(clean)
        item["triage"] = triage
        item["vrt"] = vrt
        enriched.append(item)
    return enriched


def export_vrt_markdown(target, findings, scope_policy=None, regressions=None):
    """Bugcrowd VRT / HackerOne uyumlu, PII-maskelenmiş teknik rapor (Markdown) üretir."""
    enriched = enrich_findings(findings, scope_policy=scope_policy)
    chains = correlate_security_chains(enriched)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# 🛡️ Güvenlik Denetim & VRT Raporu — {sanitize_evidence(str(target))}",
        "",
        f"- **Tarih:** {now}",
        f"- **Toplam Bulgu:** {len(enriched)}",
        f"- **Bileşik Risk Zinciri:** {len(chains)}",
        f"- **Regresyon (Yeniden Açılan):** {len(regressions or [])}",
        "",
    ]
    if regressions:
        lines.append("## 🚨 Regresyon Alarmları (Önceden Kapatılıp Tekrar Açılanlar)")
        for r in sanitize_evidence(regressions):
            lines.append(f"- **[REGRESSION] {r.get('title', 'Bulgu')}** (`{r.get('severity', '')}`)")
        lines.append("")

    if chains:
        lines.append("## 🔗 Bileşik Risk Zincirleri (Compound Risk Chains)")
        for ch in chains:
            lines.append(f"### {ch['chain_id']} — {ch['title']} ({ch['compound_severity']})")
            lines.append(f"- **Etkilenen Bulgu Sayısı:** {ch['finding_count']}")
            lines.append(f"- **Öncelikli Düzeltme:** {ch['remediation_priority']}")
            lines.append("")

    lines.append("## 📋 Detaylı Bulgular (VRT & 7-Soru Triage Kapısı)")
    for idx, f in enumerate(enriched, 1):
        v = f["vrt"]
        t = f["triage"]
        loc = f.get("file") or f.get("url") or "-"
        if f.get("line"):
            loc = f"{loc}:{f['line']}"
        lines.extend([
            f"### {idx}. [{v['vrt_priority']} | CVSS ~{v['cvss_estimate']}] {f.get('title', 'Bulgu')}",
            f"- **VRT Kategorisi:** {v['vrt_category']}",
            f"- **Triage Kararı:** `{t['verdict']}` ({t['score']}) | **Kural/CWE:** `{f.get('rule_id', '-')}` / `{f.get('cwe', '-')}`",
            f"- **Konum:** `{loc}`",
            f"- **Maskelenmiş Kanıt:** `{str(f.get('evidence') or f.get('snippet') or '-')[:240]}`",
            f"- **Düzeltme Önerisi:** {f.get('remediation') or f.get('description') or 'Güvenli kodlama kurallarını uygulayın.'}",
            "",
        ])
    return "\n".join(lines)


def export_executive_markdown(target, findings, scope_policy=None, regressions=None):
    """Yönetici özeti ve öncelikli yama yol haritası (Markdown) üretir."""
    enriched = enrich_findings(findings, scope_policy=scope_policy)
    chains = correlate_security_chains(enriched)
    by_prio = {"P1": 0, "P2": 0, "P3": 0, "P4": 0, "P5": 0}
    confirmed = 0
    for f in enriched:
        by_prio[f["vrt"]["vrt_priority"]] = by_prio.get(f["vrt"]["vrt_priority"], 0) + 1
        if f["triage"]["verdict"] == "confirmed":
            confirmed += 1

    lines = [
        f"# 📊 Yönetici Güvenlik Özeti — {sanitize_evidence(str(target))}",
        "",
        "| Öncelik | Adet | Eylem Penceresi |",
        "| :---: | :---: | :--- |",
        f"| **P1 (Kritik)** | {by_prio['P1']} | Acil (24–48 saat) |",
        f"| **P2 (Yüksek)** | {by_prio['P2']} | Kısa Vade (7 gün) |",
        f"| **P3 (Orta)** | {by_prio['P3']} | Planlı Sprint (30 gün) |",
        f"| **P4/P5 (Düşük/Not)** | {by_prio['P4'] + by_prio['P5']} | Sürekli Sıkılaştırma |",
        "",
        f"- **Doğrulanan (Confirmed) Bulgu:** {confirmed} / {len(enriched)}",
        f"- **Tespit Edilen Bileşik Risk Zinciri:** {len(chains)}",
        f"- **Regresyon Sayısı:** {len(regressions or [])}",
        "",
        "## 🎯 Öncelikli Yama Yol Haritası",
    ]
    if chains:
        for ch in chains:
            lines.append(f"1. **[{ch['compound_severity']}] {ch['title']}:** {ch['remediation_priority']}")
    else:
        lines.append("1. Öncelikli olarak P1 ve P2 seviyesindeki bulguların düzeltilmesi önerilir.")
    lines.append("")
    return "\n".join(lines)


def export_sarif_with_fixes(target, findings, verified_patches=None):
    """SARIF 2.1.0 belgesi uretir ve dogrulanmis otomatik yamalari standart 'fixes' alanina ekler."""
    patches_by_key = {}
    for p in (verified_patches or []):
        if isinstance(p, dict) and p.get("verified") and isinstance(p.get("sarif_fix"), dict):
            key = (str(p.get("rule_id") or ""), str(p.get("file") or ""), int(p.get("patched_line") or 0))
            patches_by_key[key] = p["sarif_fix"]

    sev_map = {"KRİTİK": "error", "YÜKSEK": "error", "ORTA": "warning", "DÜŞÜK": "note", "BİLGİ": "note"}
    rules = {}
    results = []
    for raw in (findings or []):
        f = sanitize_evidence(raw)
        rid = str(f.get("rule_id") or f.get("test") or "WSS-FINDING")
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": str(f.get("title") or rid)[:120],
                "shortDescription": {"text": str(f.get("title") or rid)[:200]},
                "properties": {"cwe": str(f.get("cwe") or "-")},
            }
        uri = str(f.get("file") or f.get("url") or str(target) or "target")
        lineno = max(1, int(f.get("line") or 1)) if f.get("line") else 1
        res_entry = {
            "ruleId": rid,
            "level": sev_map.get(str(f.get("severity") or "ORTA").upper(), "warning"),
            "message": {"text": f"{f.get('title', rid)} — {str(f.get('evidence') or f.get('fix') or '')[:300]}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": lineno},
                }
            }],
        }
        fix_obj = patches_by_key.get((rid, str(f.get("file") or ""), int(f.get("line") or 0)))
        if not fix_obj and isinstance(f.get("sarif_fix"), dict):
            fix_obj = f["sarif_fix"]
        if fix_obj:
            res_entry["fixes"] = [fix_obj]
        results.append(res_entry)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Web Security Scanner",
                    "version": "2.2.0",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }
