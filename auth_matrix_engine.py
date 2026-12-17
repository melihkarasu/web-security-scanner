#!/usr/bin/env python3
"""
auth_matrix_engine.py — Coklu Rol Yetki Matrisi ve Durum Korumali Oturum Orkestrasyonu.

Admin / Kullanici-A / Kullanici-B / Anonim profillerini ayni API uclari uzerinde
tekrar oynatarak BOLA (Yatay IDOR, CWE-639) ve BFLA (Dikey Yetki Asimi, CWE-863)
zafiyetlerini yapisal JSON anahtar ve icerik benzerligi ile deterministik kanitlar.
401/403 durumunda istege bagli refresh_hook calistirir ve tum kimlik bilgilerini maskeler.
"""

from difflib import SequenceMatcher
import json

from redaction import redact_obj


class MultiActorSessionJar:
    """Birden fazla rolun (admin, user_a, user_b, anonymous) oturum baslik/cerezlerini yonetir."""

    def __init__(self, actors=None, refresh_hook=None):
        self._actors = {}
        self._refresh_hook = refresh_hook
        for name, cfg in (actors or {}).items():
            self.set_actor(name, cfg)

    def set_actor(self, name, cfg):
        if not name:
            return
        cfg = dict(cfg or {})
        hdrs = dict(cfg.get("headers") or {})
        if cfg.get("token"):
            hdrs.setdefault("Authorization", f"Bearer {cfg['token']}")
        if cfg.get("cookie"):
            hdrs.setdefault("Cookie", str(cfg["cookie"]))
        self._actors[str(name)] = hdrs

    def headers_for(self, name):
        return dict(self._actors.get(str(name), {}))

    def actor_names(self):
        return list(self._actors.keys())

    def refresh(self, name):
        if not callable(self._refresh_hook):
            return False
        updated = self._refresh_hook(name)
        if isinstance(updated, dict):
            self.set_actor(name, updated)
            return True
        return False


def _json_keys(text):
    try:
        data = json.loads(text)
    except Exception:
        return set()
    keys = set()

    def _walk(obj, prefix=""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                p = f"{prefix}.{k}" if prefix else str(k)
                keys.add(p)
                _walk(v, p)
        elif isinstance(obj, list) and obj:
            _walk(obj[0], prefix + "[]")

    _walk(data)
    return keys


def _similarity(body_a, body_b):
    ka, kb = _json_keys(body_a), _json_keys(body_b)
    text_sim = SequenceMatcher(None, (body_a or "")[:2000], (body_b or "")[:2000]).ratio()
    if ka or kb:
        union = ka | kb
        key_sim = len(ka & kb) / max(1, len(union))
        return round(0.55 * key_sim + 0.45 * text_sim, 3)
    return round(text_sim, 3)


def evaluate_auth_matrix(client, endpoints, actors):
    """Verilen uclari coklu rol profilleriyle replay edip BOLA / BFLA bulgulari uretir."""
    jar = actors if isinstance(actors, MultiActorSessionJar) else MultiActorSessionJar(actors)
    if "anonymous" not in jar.actor_names():
        jar.set_actor("anonymous", {})

    findings = []
    matrix = []
    refresh_attempts = 0

    for ep in (endpoints or [])[:25]:
        if isinstance(ep, str):
            ep = {"url": ep, "method": "GET", "owner": "user_a"}
        url = str(ep.get("url") or "").strip()
        if not url:
            continue
        method = str(ep.get("method") or "GET").upper()
        owner = str(ep.get("owner") or ("admin" if "/admin" in url.lower() else "user_a"))
        admin_only = bool(ep.get("admin_only") or owner == "admin" or "/admin" in url.lower())

        actor_results = {}
        for actor_name in jar.actor_names():
            hdrs = jar.headers_for(actor_name)
            resp = client.request(url, method=method, headers=hdrs) if hasattr(client, "request") else client.get(url, headers=hdrs)
            if resp.get("status") in (401, 403) and actor_name != "anonymous" and jar.refresh(actor_name):
                refresh_attempts += 1
                hdrs = jar.headers_for(actor_name)
                resp = client.request(url, method=method, headers=hdrs) if hasattr(client, "request") else client.get(url, headers=hdrs)
            actor_results[actor_name] = {
                "status": resp.get("status"),
                "body": str(resp.get("body") or "")[:3000],
                "error": resp.get("error"),
            }

        ref_actor = "admin" if (admin_only and "admin" in actor_results) else owner
        ref_res = actor_results.get(ref_actor) or {}
        if ref_res.get("status") != 200 or not ref_res.get("body"):
            matrix.append({"url": url, "method": method, "owner": ref_actor, "statuses": {k: v["status"] for k, v in actor_results.items()}})
            continue

        for other_name, other_res in actor_results.items():
            if other_name == ref_actor or other_res.get("status") != 200 or not other_res.get("body"):
                continue
            sim = _similarity(ref_res["body"], other_res["body"])
            if sim < 0.72:
                continue
            if admin_only and other_name != "admin":
                findings.append({
                    "test": "Auth Matrix (BFLA)",
                    "severity": "KRİTİK",
                    "cwe": "CWE-863",
                    "url": url,
                    "title": f"Dikey Yetki Aşımı (BFLA): '{other_name}' admin ucuna erişebildi ({method} {url})",
                    "evidence": f"{ref_actor}=200, {other_name}=200 (yapısal benzerlik {sim:.2f})",
                    "fix": "Yönetici uç noktalarında rol/yetki (RBAC) kontrolünü sunucu tarafında zorunlu kılın.",
                })
            elif not admin_only and other_name not in ("admin", ref_actor):
                sev = "KRİTİK" if other_name == "anonymous" else "YÜKSEK"
                findings.append({
                    "test": "Auth Matrix (BOLA/IDOR)",
                    "severity": sev,
                    "cwe": "CWE-639",
                    "url": url,
                    "title": f"Yatay Yetki Aşımı (BOLA/IDOR): '{other_name}' → '{ref_actor}' kaynağına erişti",
                    "evidence": f"owner({ref_actor})=200, {other_name}=200 (yapısal benzerlik {sim:.2f})",
                    "fix": "Kaynak sahipliğini oturumdaki kullanıcı/kiracı kimliğiyle sunucu tarafında doğrulayın.",
                })

        matrix.append({
            "url": url,
            "method": method,
            "owner": ref_actor,
            "statuses": {k: v["status"] for k, v in actor_results.items()},
        })

    return redact_obj({
        "success": True,
        "endpoints_tested": len(matrix),
        "refresh_attempts": refresh_attempts,
        "findings": findings,
        "matrix": matrix,
    })
