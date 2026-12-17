#!/usr/bin/env python3
"""
reachability_engine.py — SAST–SCA–DAST Ulasilabilirlik (Reachability) ve Rota Korelasyon Motoru.

Python 3 standart kutuphanesiyle Flask, FastAPI, Django, Express, Next.js (App/Pages Router),
Laravel/Symfony ve Spring Boot rotalarini cikarir; statik bulgulari ve bagimliliklari
disa acik HTTP uclariyla esleyerek REACHABLE / INTERNAL_ONLY / UNREACHABLE_LEAD
siniflandirmasi ve AI/DAST oncelikli hedef listesi uretir.
"""

import os
import re

SKIP_DIRS = frozenset({
    "node_modules", ".git", ".venv", "venv", ".venv-strix", "__pycache__",
    "dist", "build", ".next", "vendor", "target", ".pytest_cache",
})
CODE_EXTS = (".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".php", ".java")
MAX_FILES = 800

_FLASK_ROUTE_RE = re.compile(
    r"@(?:\w+\.)?route\(\s*[\"']([^\"']+)[\"'](?:[^)]*methods\s*=\s*\[([^\]]+)\])?", re.I
)
_FASTAPI_ROUTE_RE = re.compile(
    r"@(?:\w+\.)?(get|post|put|delete|patch|options)\(\s*[\"']([^\"']+)[\"']", re.I
)
_DJANGO_PATH_RE = re.compile(
    r"(?:re_)?path\(\s*[r]?[\"']([^\"']+)[\"']\s*,\s*([A-Za-z0-9_.]+)", re.I
)
_EXPRESS_ROUTE_RE = re.compile(
    r"\b(?:app|router)\.(get|post|put|delete|patch|all|use)\(\s*[\"']([^\"']+)[\"']", re.I
)
_LARAVEL_ROUTE_RE = re.compile(
    r"Route::(get|post|put|delete|patch|any)\(\s*[\"']([^\"']+)[\"']", re.I
)
_SYMFONY_ROUTE_RE = re.compile(
    r"#\[Route\(\s*[\"']([^\"']+)[\"'](?:[^]]*methods\s*:\s*\[([^\]]+)\])?", re.I
)
_SPRING_MAP_RE = re.compile(
    r"@(Get|Post|Put|Delete|Patch|Request)Mapping\((?:[^)]*(?:value|path)\s*=\s*)?[\"']([^\"']+)[\"']",
    re.I,
)
_NEXT_HANDLER_RE = re.compile(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)\b")
_PARAM_PATH_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}|<(?:\w+:)?([A-Za-z_][A-Za-z0-9_]*)>|:([A-Za-z_][A-Za-z0-9_]*)")
_PY_IMPORT_RE = re.compile(r"^(?:from\s+([A-Za-z0-9_.]+)\s+import|import\s+([A-Za-z0-9_.]+))", re.M)
_JS_IMPORT_RE = re.compile(r"(?:require\(|from\s+)[\"'](\.[^\"']+)[\"']")


def _path_params(route_path):
    params = []
    for g1, g2, g3 in _PARAM_PATH_RE.findall(route_path or ""):
        name = g1 or g2 or g3
        if name and name not in params:
            params.append(name)
    return params


def _walk_code_files(root_path):
    root_real = os.path.realpath(root_path)
    out = []
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d)))
        for fn in sorted(filenames):
            if not fn.lower().endswith(CODE_EXTS):
                continue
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
            out.append((full, rel))
            if len(out) >= MAX_FILES:
                return out
    return out


def extract_routes_from_directory(root_path):
    """Kaynak kod dizininden HTTP rotalarini ve cagri/import kenarlarini cikarir."""
    if not root_path or not os.path.isdir(root_path):
        return []
    routes = []
    files = _walk_code_files(root_path)
    for full, rel in files:
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError:
            continue

        # Next.js App Router & Pages API
        if re.match(r"(?:src/)?app/(.*/)?route\.(?:[jt]sx?|mjs)$", rel):
            sub = re.sub(r"^(?:src/)?app", "", rel)
            sub = re.sub(r"/route\.(?:[jt]sx?|mjs)$", "", sub) or "/"
            methods = _NEXT_HANDLER_RE.findall(content) or ["GET"]
            for m in methods:
                routes.append({
                    "method": m.upper(), "path": sub, "params": _path_params(sub),
                    "file": rel, "line": 1, "framework": "Next.js App Router",
                })
        elif re.match(r"(?:src/)?pages/api/.+\.(?:[jt]sx?|mjs)$", rel):
            sub = re.sub(r"^(?:src/)?pages", "", rel)
            sub = re.sub(r"\.(?:[jt]sx?|mjs)$", "", sub)
            routes.append({
                "method": "ANY", "path": sub, "params": _path_params(sub),
                "file": rel, "line": 1, "framework": "Next.js Pages API",
            })

        lines = content.splitlines()
        for lineno, line in enumerate(lines, 1):
            for rx, fw, mode in (
                (_FASTAPI_ROUTE_RE, "FastAPI", "m_p"),
                (_EXPRESS_ROUTE_RE, "Express", "m_p"),
                (_LARAVEL_ROUTE_RE, "Laravel", "m_p"),
                (_SPRING_MAP_RE, "Spring Boot", "m_p"),
            ):
                m = rx.search(line)
                if m:
                    verb = m.group(1).upper()
                    verb = "ANY" if verb in ("ALL", "USE", "REQUEST") else verb
                    rpath = m.group(2)
                    routes.append({
                        "method": verb, "path": rpath, "params": _path_params(rpath),
                        "file": rel, "line": lineno, "framework": fw,
                    })

            m_fl = _FLASK_ROUTE_RE.search(line)
            if m_fl:
                rpath = m_fl.group(1)
                methods_raw = m_fl.group(2) or "GET"
                for verb in re.findall(r"[A-Za-z]+", methods_raw):
                    routes.append({
                        "method": verb.upper(), "path": rpath, "params": _path_params(rpath),
                        "file": rel, "line": lineno, "framework": "Flask",
                    })

            m_dj = _DJANGO_PATH_RE.search(line)
            if m_dj and ("urls.py" in rel.lower() or "urlpatterns" in content):
                rpath = "/" + m_dj.group(1).lstrip("/^").rstrip("$")
                routes.append({
                    "method": "ANY", "path": rpath, "params": _path_params(rpath),
                    "file": rel, "line": lineno, "framework": "Django",
                })

            m_sy = _SYMFONY_ROUTE_RE.search(line)
            if m_sy:
                rpath = m_sy.group(1)
                methods_raw = m_sy.group(2) or "GET"
                for verb in re.findall(r"[A-Za-z]+", methods_raw):
                    routes.append({
                        "method": verb.upper(), "path": rpath, "params": _path_params(rpath),
                        "file": rel, "line": lineno, "framework": "Symfony",
                    })
    return routes


def _build_import_parents(root_path):
    """Bir dosyayi ice aktaran (import eden) rota/ebeveyn dosyalarini esler."""
    files = _walk_code_files(root_path)
    rel_set = {rel for _, rel in files}
    parents = {}
    for full, rel in files:
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError:
            continue
        base_dir = os.path.dirname(rel)
        for g1, g2 in _PY_IMPORT_RE.findall(content):
            mod = (g1 or g2).replace(".", "/")
            for cand in (f"{mod}.py", f"{mod}/__init__.py"):
                if cand in rel_set:
                    parents.setdefault(cand, set()).add(rel)
        for imp in _JS_IMPORT_RE.findall(content):
            norm = os.path.normpath(os.path.join(base_dir, imp)).replace("\\", "/")
            for ext in ("", ".js", ".ts", ".jsx", ".tsx", "/index.js", "/index.ts"):
                if (norm + ext) in rel_set:
                    parents.setdefault(norm + ext, set()).add(rel)
    return parents


def correlate_reachability(root_path, sast_findings, deps_result=None, dast_urls=None):
    """SAST bulgulari ve bagimliliklari HTTP rotalariyla korele ederek REACHABLE skoru ve oncelikli DAST hedefleri uretir."""
    routes = extract_routes_from_directory(root_path)
    routes_by_file = {}
    for r in routes:
        routes_by_file.setdefault(r["file"], []).append(r)

    parents = _build_import_parents(root_path)
    dast_set = {str(u or "").strip() for u in (dast_urls or []) if u}

    annotated = []
    priority_targets = []
    seen_targets = set()
    reachable_count = 0
    internal_count = 0
    unreachable_count = 0

    for f in (sast_findings or []):
        item = dict(f)
        fpath = str(f.get("file") or "").replace("\\", "/")
        direct_routes = list(routes_by_file.get(fpath, []))
        indirect_routes = []
        if not direct_routes:
            visited = {fpath}
            queue = list(parents.get(fpath, ()))
            while queue and len(indirect_routes) < 10:
                cur = queue.pop(0)
                if cur in visited:
                    continue
                visited.add(cur)
                if cur in routes_by_file:
                    indirect_routes.extend(routes_by_file[cur])
                queue.extend(parents.get(cur, ()))

        matched = direct_routes or indirect_routes
        if matched:
            status = "REACHABLE"
            delta = 1.0
            reachable_count += 1
            for mr in matched[:3]:
                key = (mr["method"], mr["path"])
                if key not in seen_targets:
                    seen_targets.add(key)
                    priority_targets.append({
                        "method": mr["method"],
                        "path": mr["path"],
                        "params": mr.get("params") or [],
                        "file": fpath,
                        "line": f.get("line"),
                        "framework": mr.get("framework", ""),
                        "reason": f"{f.get('rule_id', 'SAST')}: {f.get('title', '')[:80]}",
                    })
        elif fpath and any(k in fpath.lower() for k in ("test", "spec", "fixture", "mock", "docs")):
            status = "UNREACHABLE_LEAD"
            delta = -1.5
            unreachable_count += 1
        else:
            status = "INTERNAL_ONLY"
            delta = 0.0
            internal_count += 1

        dast_confirmed = any(
            mr["path"] and any(mr["path"] in u for u in dast_set)
            for mr in matched
        ) if (matched and dast_set) else False

        item["reachability"] = status
        item["matched_routes"] = [
            {"method": r["method"], "path": r["path"], "framework": r["framework"]} for r in matched[:5]
        ]
        item["reachability_score_delta"] = delta
        if dast_confirmed:
            item["dast_endpoint_matched"] = True
        annotated.append(item)

    dep_summary = []
    for pkg in ((deps_result or {}).get("vulnerable") or []):
        name = str(pkg.get("name") or "")
        if not name:
            continue
        used_in_route_files = [r["file"] for r in routes if name.lower() in r.get("file", "").lower()]
        dep_summary.append({
            "name": name,
            "version": pkg.get("version"),
            "ecosystem": pkg.get("ecosystem"),
            "reachability": "REACHABLE" if (routes or used_in_route_files) else "NEEDS_USAGE_CHECK",
        })

    return {
        "routes_found": len(routes),
        "routes": routes[:200],
        "reachable_count": reachable_count,
        "internal_count": internal_count,
        "unreachable_count": unreachable_count,
        "priority_dast_targets": priority_targets[:30],
        "dependency_reachability": dep_summary[:50],
        "findings": annotated,
    }
