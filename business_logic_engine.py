from concurrent.futures import ThreadPoolExecutor

# =============================================================
# Faz 6F: İş Mantığı Test Motoru (Business Logic Engine)
# =============================================================

class BusinessLogicEngine:
    """
    Uygulamanın mantıksal akışındaki zafiyetleri (Race Condition, 
    Numerik Manipülasyon, Workflow Bypass) tespit eden motordur.
    """

    def __init__(self, client):
        self.client = client
        # Numerik Manipülasyon için test değerleri (Boundary Values)
        self.numeric_payloads = {
            "negative": ["-1", "-0.01", "-999999"],
            "overflow": ["2147483647", "4294967295", "9223372036854775807"],
            "zero": ["0", "0.00"],
            "large_float": ["1e10", "NaN", "Infinity"]
        }
        # Workflow Bypass için yaygın parametreler
        self.bypass_params = {
            "step": ["final", "done", "success", "payment_complete"],
            "role": ["admin", "superadmin", "root", "moderator"],
            "access": ["full", "authorized", "granted"],
            "is_admin": ["true", "1", "yes"],
            "debug": ["true", "1"]
        }

    def run(self, url):
        findings = []
        base_resp = self.client.get(url)
        base_body = (base_resp.get("body") or "").lower() if not base_resp.get("error") else ""

        # 1. Numerik Manipülasyon Testi
        findings += self._test_numeric_manipulation(url, baseline_body=base_body)

        # 2. İş Akışı Bypass Testi
        findings += self._test_workflow_bypass(url, baseline_body=base_body)

        # 3. Race Condition Analizi (Sadece belirli kritik uç noktalarda)
        findings += self._test_race_condition(url)

        return findings

    def _test_numeric_manipulation(self, url, baseline_body=""):
        findings = []
        # Bütçe dostu temel numerik parametre × sınır değeri seti
        numeric_keywords = ["price", "amount", "qty"]
        boundary_probes = [("negative", "-1"), ("zero", "0"), ("overflow", "999999999")]
        indicators = ("success", "başarılı", "complete", "done")

        for key in numeric_keywords:
            for category, val in boundary_probes:
                params = {key: val}
                resp = self.client.get(url, params=params)
                if resp.get("error"):
                    continue
                if resp.get("status") == 200:
                    body = (resp.get("body") or "").lower()
                    new_hits = [w for w in indicators if w in body and w not in baseline_body]
                    if new_hits:
                        findings.append({
                            "severity": "YÜKSEK",
                            "test": "Numerik Manipülasyon",
                            "title": f"Potansiyel {category} manipülasyonu ({key}={val})",
                            "url": url,
                            "evidence": f"Parametre {key}={val} baseline dışı başarı göstergesi üretti ({', '.join(new_hits)})."
                        })
                        break
        return findings

    def _test_workflow_bypass(self, url, baseline_body=""):
        findings = []
        indicators = ("admin", "dashboard", "root", "authorized", "panel")
        for param, values in self.bypass_params.items():
            for val in values[:2]:
                params = {param: val}
                resp = self.client.get(url, params=params)
                if resp.get("error"):
                    continue
                if resp.get("status") == 200:
                    body = (resp.get("body") or "").lower()
                    new_hits = [w for w in indicators if w in body and w not in baseline_body]
                    if new_hits:
                        findings.append({
                            "severity": "KRİTİK",
                            "test": "İş Akışı Bypass",
                            "title": f"Yetki Yükseltme / Bypass ({param}={val})",
                            "url": url,
                            "evidence": f"Sistem {param}={val} parametresiyle baseline dışı yetkili gösterge döndürdü ({', '.join(new_hits)})."
                        })
                        break
        return findings

    def _test_race_condition(self, url):
        findings = []
        # Race condition genellikle POST isteklerinde (örn: bakiye transferi) olur.
        # Ancak GET üzerinden simülasyon yapmak için '/race' veya '/transfer' içeren URL'ler aranır.
        if "race" not in url.lower() and "transfer" not in url.lower():
            return findings

        # Aynı isteği çok kısa aralıkla paralel gönder
        results = []
        def send_req():
            # Rate limit'e takılmamak için client üzerinden gönderiyoruz
            res = self.client.get(url)
            results.append(res)

        with ThreadPoolExecutor(max_workers=5) as executor:
            for _ in range(5):
                executor.submit(send_req)

        # Yanıtlar arasındaki tutarsızlıkları kontrol et
        # Örn: 5 isteğin hepsinin 'başarılı' dönmesi ama toplamda sadece 1 kez işlem yapılması gerekmesi
        success_count = sum(1 for r in results if r.get("status") == 200 and "success" in r.get("body", "").lower())
        
        if success_count > 1:
            findings.append({
                "severity": "YÜKSEK",
                "test": "Race Condition",
                "title": "Potansiyel Yarış Durumu Zafiyeti",
                "url": url,
                "evidence": f"{success_count} adet paralel istek aynı anda başarıyla tamamlandı."
            })
            
        return findings

def run_business_logic_scan(url, client):
    engine = BusinessLogicEngine(client)
    return engine.run(url)
