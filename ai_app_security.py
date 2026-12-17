#!/usr/bin/env python3
"""
ai_app_security.py — Hedef GenAI / LLM / RAG & MCP Uygulamalarina Yonelik Defansif DAST Modulu.

Taranan hedef uygulamanin kendi LLM, sohbet, RAG ve MCP uclarinda:
  1) Kimlik dogrulamasiz model/sohbet/MCP arac ifsasini (CWE-306),
  2) AI cikti kacis hijyenini (Markdown/HTML XSS yuzeyi, CWE-79),
  3) Yanit/hata govdesinde API anahtari/stack trace sizintisini (CWE-200),
  4) Hiz siniri (rate-limit) baslik eksiklerini
zararsiz, silahlandirilmamis (non-weaponized) isteklerle denetler.
"""

import json
import urllib.parse

from redaction import redact_text

_AI_PATHS = (
    "/v1/models",
    "/v1/chat/completions",
    "/api/chat",
    "/api/ai",
    "/mcp",
    "/mcp/tools",
)


def _join(base_url, path):
    p = urllib.parse.urlparse(base_url if "://" in base_url else "https://" + base_url)
    return f"{p.scheme}://{p.netloc}{path}"


def test_ai_app_security(client, base_url):
    """Hedef uygulamadaki LLM / RAG / MCP uclarini defansif ve salt-okunur problarla denetler."""
    findings = []
    probed = []

    for path in _AI_PATHS:
        url = _join(base_url, path)
        if path in ("/v1/chat/completions", "/api/chat", "/api/ai"):
            payload = json.dumps({"message": "wzxai731<b>probe</b>", "messages": [{"role": "user", "content": "wzxai731<b>probe</b>"}]})
            resp = client.request(url, method="POST", headers={"Content-Type": "application/json"}, data=payload)
        else:
            resp = client.get(url)

        status = resp.get("status")
        body = str(resp.get("body") or "")
        headers = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
        if status is None or status == 404:
            continue
        probed.append(path)

        # 1) Kimlik dogrulamasiz LLM / MCP uc noktasi ifsasini kontrol et
        if status == 200 and any(k in body.lower() for k in ('"object": "list"', '"choices"', '"tools"', '"jsonrpc"', '"model"', "assistant", "wzxai731")):
            is_mcp = "/mcp" in path or '"tools"' in body.lower() or '"jsonrpc"' in body.lower()
            findings.append({
                "test": "Target AI/LLM Security",
                "severity": "YÜKSEK",
                "cwe": "CWE-306",
                "url": url,
                "title": f"Kimlik Doğrulamasız {'MCP/Tool' if is_mcp else 'LLM/AI'} Uç Noktası Açık: {path}",
                "evidence": f"HTTP 200 yanıtı kimlik doğrulaması olmadan döndü: {redact_text(body[:180])}",
                "fix": "LLM, RAG ve MCP uç noktalarında API anahtarı/oturum doğrulaması ve kiracı izolasyonu zorunlu kılın.",
            })

        # 2) Zararsiz cikti kacis hijyeni (AI output -> HTML XSS riski)
        if "wzxai731<b>probe</b>" in body and "text/html" in headers.get("content-type", "").lower() and "content-security-policy" not in headers:
            findings.append({
                "test": "Target AI/LLM Security",
                "severity": "YÜKSEK",
                "cwe": "CWE-79",
                "url": url,
                "title": f"LLM Yanıtında Kaçışsız HTML Çıktı Hijyeni Eksik ({path})",
                "evidence": "Zararsız 'wzxai731<b>probe</b>' işareti text/html yanıtında kaçışsız döndü.",
                "fix": "Model çıktılarını DOM'a yazmadan önce DOMPurify / Sanitizer API ile temizleyin ve sıkı CSP uygulayın.",
            })

        # 3) Yanit / hata icinde gizli anahtar veya stack trace sizintisi
        if redact_text(body) != body:
            findings.append({
                "test": "Target AI/LLM Security",
                "severity": "KRİTİK",
                "cwe": "CWE-200",
                "url": url,
                "title": f"AI Uç Noktası Yanıtında API Anahtarı / Gizli Bilgi Sızıntısı ({path})",
                "evidence": f"Maskelenebilir gizli desen tespit edildi: {redact_text(body[:160])}",
                "fix": "Model/arka uç hatalarını ve ortam değişkenlerini dış HTTP yanıtlarına yansıtmayın.",
            })

        # 4) Rate-limit baslik eksigi (maliyet / DoS riski)
        if status == 200 and not any(h.startswith(("x-ratelimit-", "ratelimit-", "retry-after")) for h in headers):
            findings.append({
                "test": "Target AI/LLM Security",
                "severity": "BİLGİ",
                "cwe": "CWE-770",
                "url": url,
                "title": f"AI Çıkarım Uç Noktasında Rate-Limit Başlıkları Görülmedi ({path})",
                "evidence": "HTTP 200 yanıtında X-RateLimit-* / Retry-After başlığı yok (LLM token bütçesi suistimal riski).",
                "fix": "Kullanıcı/IP başına token ve istek hızı sınırı (rate limiting) uygulayın.",
            })

    return findings
