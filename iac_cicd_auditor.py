#!/usr/bin/env python3
"""
iac_cicd_auditor.py — Altyapi, Konteyner, Kubernetes ve CI/CD Is Akisi Statik Denetcisi.

Sifir dis bagimlilikla (stdlib) Dockerfile, docker-compose, Kubernetes YAML ve
GitHub Actions / GitLab CI dosyalarini tarar; opsiyonel DAST acik port taramasiyla
capraz dogrulama yaparak aciga cikan konteyner portlarini KRITIK seviyeye yukseltr.
"""

import os
import re

SKIP_DIRS = frozenset({
    "node_modules", ".git", ".venv", "venv", ".venv-strix", "__pycache__",
    "dist", "build", ".next", "vendor",
})
MAX_FILES = 600
_SENSITIVE_PORTS = frozenset({21, 22, 2375, 2376, 3306, 5432, 6379, 8080, 9200, 27017})
_OAUTH2_PROXY_IMG_RE = re.compile(
    r"(?i)(?:\bFROM\s+|\bimage\s*:\s*[\"']?)[^\s\"']*oauth2[-_]proxy(?:[-_/][^\s:\"']*)?:v?(7\.\d+\.\d+)(?![0-9.])"
)
_OAUTH2_PROXY_SKIP_AUTH_RE = re.compile(
    r"(?i)(?:--skip-auth-(?:route|regex)|OAUTH2_PROXY_SKIP_AUTH_(?:ROUTES|REGEX)|skip_auth_(?:routes|regex))"
)


def _extract_vulnerable_oauth2_proxy_version(line):
    """OAuth2 Proxy konteyner imaj etiketinde CVE-2026-162896 araligindaki (7.5.1-7.15.4) surumu dondurur."""
    m = _OAUTH2_PROXY_IMG_RE.search(line or "")
    if not m:
        return None
    ver = m.group(1)
    try:
        parts = tuple(int(x) for x in ver.split(".")[:3])
    except ValueError:
        return None
    if len(parts) == 3 and (7, 5, 1) <= parts <= (7, 15, 4):
        return ver
    return None


def _make_finding(rule_id, category, severity, cwe, title, rel, line, match, fix, meta=None):
    out = {
        "rule_id": rule_id,
        "category": category,
        "severity": severity,
        "cwe": cwe,
        "title": title,
        "file": rel,
        "line": line,
        "match": str(match or "")[:120],
        "description": fix,
        "fix": fix,
        "analyzer": "iac_cicd",
        "verified": True,
    }
    if meta:
        out["meta"] = meta
    return out


def audit_iac_directory(root_path):
    """Dizin altindaki CI/CD, Dockerfile, Compose ve Kubernetes dosyalarini denetler."""
    if not root_path or not os.path.isdir(root_path):
        return {"findings": [], "files_checked": 0, "summary": {}}

    root_real = os.path.realpath(root_path)
    findings = []
    files_checked = 0
    k8s_files = 0
    has_network_policy = False

    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d)))
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            if os.path.islink(full):
                continue
            try:
                if os.path.commonpath([root_real, os.path.realpath(full)]) != root_real:
                    continue
                if os.path.getsize(full) > 512 * 1024:
                    continue
            except OSError:
                continue

            rel = os.path.relpath(full, root_path).replace("\\", "/")
            low = rel.lower()
            is_ci = "/.github/workflows/" in "/" + low or low.startswith(".github/workflows/") or low.endswith(".gitlab-ci.yml")
            is_docker = os.path.basename(low).startswith("dockerfile") or "compose" in os.path.basename(low)
            is_yaml = low.endswith((".yml", ".yaml"))
            if not (is_ci or is_docker or is_yaml):
                continue

            try:
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read()
            except OSError:
                continue

            files_checked += 1
            lines = content.splitlines()
            has_skip_auth = bool(_OAUTH2_PROXY_SKIP_AUTH_RE.search(content))

            # 1) CI/CD denetimleri
            if is_ci:
                for idx, ln in enumerate(lines, 1):
                    if re.search(r"^\s*pull_request_target\s*:", ln, re.I):
                        findings.append(_make_finding(
                            "IAC-CICD-001", "CI/CD Güvenliği (IaC)", "KRİTİK", "CWE-829",
                            "GitHub Actions pull_request_target Tetikleyicisi (Pwn Request Riski)",
                            rel, idx, ln.strip(),
                            "Güvenilmeyen PR kodunu pull_request_target bağlamında checkout/build etmeyin.",
                        ))
                    m_act = re.search(r"uses\s*:\s*(?!actions/|github/)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@(?:main|master|HEAD|v\d+(?:\.\d+)?))\b", ln)
                    if m_act:
                        findings.append(_make_finding(
                            "IAC-CICD-002", "CI/CD Güvenliği (IaC)", "ORTA", "CWE-829",
                            f"Sabitlenmemiş 3. Parti Action Kullanımı: {m_act.group(1)}",
                            rel, idx, m_act.group(1),
                            "Action sürümünü dal/etiket yerine tam 40 karakterlik commit SHA değerine sabitleyin.",
                        ))
                    if re.search(r"permissions\s*:\s*(?:write-all|contents\s*:\s*write)\b", ln, re.I):
                        findings.append(_make_finding(
                            "IAC-CICD-003", "CI/CD Güvenliği (IaC)", "YÜKSEK", "CWE-250",
                            "CI/CD İş Akışında Aşırı Yetkili GITHUB_TOKEN (write-all)",
                            rel, idx, ln.strip(),
                            "En az ayrıcalık için workflow/job düzeyinde 'permissions: contents: read' tanımlayın.",
                        ))
                    if re.search(r"run\s*:.*\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit|discussion)\.", ln):
                        findings.append(_make_finding(
                            "IAC-CICD-004", "CI/CD Güvenliği (IaC)", "KRİTİK", "CWE-78",
                            "GitHub Actions run Bloğunda Script Injection Yüzeyi",
                            rel, idx, ln.strip(),
                            "Güvenilmeyen event alanlarını doğrudan run: içine yazmak yerine env: değişkeninden geçirin.",
                        ))

            # 2) Dockerfile & Compose denetimleri
            base_fn = os.path.basename(low)
            if base_fn.startswith("dockerfile"):
                if not re.search(r"(?im)^\s*USER\s+(?!root\b|0\b)\S+", content):
                    findings.append(_make_finding(
                        "IAC-DOCKER-004", "Konteyner Güvenliği (IaC)", "ORTA", "CWE-250",
                        "Dockerfile Root Olmayan USER Direktifi İçermiyor",
                        rel, 1, "missing non-root USER",
                        "Konteyneri ayrıcalıksız çalıştırmak için Dockerfile sonuna 'USER appuser' ekleyin.",
                    ))
            if is_docker and is_yaml:
                for idx, ln in enumerate(lines, 1):
                    if re.search(r"^\s*privileged\s*:\s*true\b", ln, re.I):
                        findings.append(_make_finding(
                            "IAC-DOCKER-001", "Konteyner Güvenliği (IaC)", "KRİTİK", "CWE-250",
                            "Docker Compose Ayrıcalıklı Mod (privileged: true)",
                            rel, idx, ln.strip(),
                            "privileged: true yerine yalnızca gereken Linux capability değerlerini cap_add ile tanımlayın.",
                        ))
                    if "/var/run/docker.sock" in ln:
                        findings.append(_make_finding(
                            "IAC-DOCKER-002", "Konteyner Güvenliği (IaC)", "KRİTİK", "CWE-250",
                            "Compose İçinde Host Docker Soketi (/var/run/docker.sock) Bağlanmış",
                            rel, idx, ln.strip(),
                            "Host docker.sock montajı doğrudan host root erişimi sağlar; TLS izole dind veya soketsiz tasarım kullanın.",
                        ))
                    if re.search(r"^\s*network_mode\s*:\s*[\"']?host[\"']?\b", ln, re.I):
                        findings.append(_make_finding(
                            "IAC-DOCKER-003", "Konteyner Güvenliği (IaC)", "YÜKSEK", "CWE-284",
                            "Compose network_mode: host Ağ İzolasyonunu Devre Dışı Bırakıyor",
                            rel, idx, ln.strip(),
                            "Özel bridge ağları kullanın; zorunlu olmadıkça host ağını paylaşmayın.",
                        ))
                    m_port = re.search(r"[\"']?(?:0\.0\.0\.0:)?(\d{2,5}):(\d{2,5})[\"']?", ln)
                    if m_port and "127.0.0.1:" not in ln:
                        hport = int(m_port.group(1))
                        if hport in _SENSITIVE_PORTS:
                            findings.append(_make_finding(
                                "IAC-DOCKER-005", "Konteyner Güvenliği (IaC)", "YÜKSEK", "CWE-284",
                                f"Hassas Veritabanı/Yönetim Portu Tüm Arayüzlere Açık ({hport})",
                                rel, idx, m_port.group(0),
                                f"Hassas portları '{hport}' için 127.0.0.1:{hport}:{m_port.group(2)} biçiminde loopback'e kısıtlayın.",
                                meta={"ports": [hport]},
                            ))

            # 2b) OAuth2 Proxy konteyner imaji CVE-2026-162896 denetimi (Dockerfile / Compose / K8s YAML)
            if base_fn.startswith("dockerfile") or is_docker or is_yaml:
                for idx, ln in enumerate(lines, 1):
                    op_ver = _extract_vulnerable_oauth2_proxy_version(ln)
                    if op_ver:
                        suffix = " [skip-auth aktif]" if has_skip_auth else ""
                        findings.append(_make_finding(
                            "IAC-PROXY-001", "Konteyner Güvenliği (IaC)", "KRİTİK", "CWE-180",
                            f"CVE-2026-162896 (CVSS 9.3): Yamasız OAuth2 Proxy İmajı (v{op_ver}){suffix}",
                            rel, idx, ln.strip(),
                            "OAuth2 Proxy imajını v7.15.5 veya üstüne yükseltin (GHSA-63jm-59jj-478j) ve --skip-auth-route / --skip-auth-regex muafiyetlerini arka uç yol normalizasyonuyla doğrulayın.",
                        ))

            # 3) Kubernetes YAML denetimleri
            if is_yaml and re.search(r"(?m)^\s*apiVersion\s*:", content) and re.search(r"(?m)^\s*kind\s*:", content):
                k8s_files += 1
                if re.search(r"(?m)^\s*kind\s*:\s*NetworkPolicy\b", content):
                    has_network_policy = True
                for idx, ln in enumerate(lines, 1):
                    if re.search(r"^\s*(?:privileged\s*:\s*true|runAsUser\s*:\s*0)\b", ln, re.I):
                        findings.append(_make_finding(
                            "IAC-K8S-001", "Kubernetes Güvenliği (IaC)", "KRİTİK", "CWE-250",
                            "Kubernetes Pod Root / Privileged Çalıştırma Ayarı",
                            rel, idx, ln.strip(),
                            "securityContext içinde runAsNonRoot: true ve allowPrivilegeEscalation: false zorunlu kılın.",
                        ))
                    if re.search(r"^\s*(?:hostPID|hostNetwork|hostIPC)\s*:\s*true\b", ln, re.I):
                        findings.append(_make_finding(
                            "IAC-K8S-002", "Kubernetes Güvenliği (IaC)", "YÜKSEK", "CWE-250",
                            "Kubernetes Host Ad Alanı Paylaşımı (hostPID/hostNetwork/hostIPC)",
                            rel, idx, ln.strip(),
                            "Node düzeyinde izolasyon için hostPID, hostNetwork ve hostIPC değerlerini false tutun.",
                        ))
                    if "cluster-admin" in ln:
                        findings.append(_make_finding(
                            "IAC-K8S-003", "Kubernetes Güvenliği (IaC)", "YÜKSEK", "CWE-269",
                            "Kubernetes RBAC cluster-admin Yetki Bağlaması",
                            rel, idx, ln.strip(),
                            "cluster-admin yerine ad alanı kapsamlı dar Role tanımları kullanın.",
                        ))

            if files_checked >= MAX_FILES:
                break

    if k8s_files > 0 and not has_network_policy:
        findings.append(_make_finding(
            "IAC-K8S-004", "Kubernetes Güvenliği (IaC)", "ORTA", "CWE-284",
            "Kubernetes Manifestolarında NetworkPolicy Tanımı Bulunamadı",
            "(k8s-manifests)", 1, "missing kind: NetworkPolicy",
            "Pod'lar arası yatay hareketi sınırlamak için varsayılan-reddeden (default-deny) NetworkPolicy tanımlayın.",
        ))

    summary = {"KRİTİK": 0, "YÜKSEK": 0, "ORTA": 0, "DÜŞÜK": 0}
    for f in findings:
        summary[f["severity"]] = summary.get(f["severity"], 0) + 1

    return {"findings": findings, "files_checked": files_checked, "summary": summary}


def cross_correlate_iac_with_ports(iac_findings, open_ports):
    """IaC'de 0.0.0.0'a bagli portlarla DAST acik port taramasi bulgularini capraz dogrular."""
    port_set = {int(p) for p in (open_ports or []) if str(p).isdigit()}
    out = []
    for f in (iac_findings or []):
        item = dict(f)
        ports = [int(p) for p in ((f.get("meta") or {}).get("ports") or [])]
        confirmed = [p for p in ports if p in port_set]
        if confirmed:
            item["severity"] = "KRİTİK"
            item["dast_port_confirmed"] = True
            item["title"] = f"{item['title']} [CANLI PORT AÇIK: {','.join(map(str, confirmed))}]"
        out.append(item)
    return out
