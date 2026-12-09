"""Fase 6 - Correlação informativa com vulnerabilidades conhecidas.

Para cada tecnologia com CPE e versão, consulta a API 2.0 do NVD e marca as CVEs
que constam no catálogo KEV da CISA (vulnerabilidades sabidamente exploradas).
É uma correlação por versão anunciada: falsos positivos são esperados (backports,
banners alterados). Valide manualmente antes de reportar.

Defina NVD_API_KEY para limites maiores (https://nvd.nist.gov/developers/request-an-api-key)."""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import requests

from c4duceus.core.context import Context
from c4duceus.core.logger import result
from c4duceus.modules.base import Module

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE = Path(os.environ.get("C4DUCEUS_CACHE", "~/.cache/c4duceus")).expanduser()
SEV_MAP = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


class CveCorrelate(Module):
    name = "cve_correlate"
    phase = "analysis"
    order = 60
    description = "Correlaciona versões com CVEs (NVD) e marca exploradas ativamente (CISA KEV)"

    def run(self, ctx: Context) -> None:
        if ctx.options.get("offline"):
            self.log.info("modo offline: correlação de CVE desativada")
            return
        CACHE.mkdir(parents=True, exist_ok=True)
        self.api_key = os.environ.get("NVD_API_KEY")
        self.delay = 0.7 if self.api_key else 6.5
        kev = self._kev()
        inventory = ctx.data.get("fingerprint") or {}
        max_per_cpe = ctx.options.get("max_cves", 15)
        results = {}
        for host, techs in inventory.items():
            for t in techs:
                for cpe in t.get("cpe", []):
                    if cpe.count(":") < 5 or cpe.split(":")[5] in ("", "*", "-"):
                        continue  # sem versão, correlação seria ruído
                    cves = self._query(cpe)[:max_per_cpe]
                    if not cves:
                        continue
                    for c in cves:
                        c["kev"] = c["id"] in kev
                    result(self.log, "%s %s (%s): %d CVEs, maior CVSS %s", t["name"], t["version"], host,
                           len(cves), max((c["score"] or 0) for c in cves))
                    results.setdefault(host, []).append({"tech": t["name"], "version": t["version"],
                                                         "port": t["port"], "cpe": cpe, "cves": cves})
                    top = sorted(cves, key=lambda c: (c["kev"], c["score"] or 0), reverse=True)[:5]
                    worst = top[0]
                    sev = "critical" if worst["kev"] else SEV_MAP.get(worst["severity"], "info")
                    ctx.add_finding(
                        title=f"{t['name']} {t['version']}: {len(cves)} CVE(s) associadas à versão",
                        severity=sev, host=host, port=t["port"], module=self.name,
                        detail="; ".join(f"{c['id']} (CVSS {c['score']}{', KEV' if c['kev'] else ''})"
                                         for c in top) + ". Correlação por versão: validar manualmente.",
                        references=[f"https://nvd.nist.gov/vuln/detail/{c['id']}" for c in top])
        ctx.data[self.name] = results

    def _cached(self, key: str, ttl: int):
        p = CACHE / (hashlib.sha1(key.encode()).hexdigest() + ".json")
        if p.exists() and time.time() - p.stat().st_mtime < ttl:
            return p, json.loads(p.read_text())
        return p, None

    def _kev(self) -> set[str]:
        p, data = self._cached(KEV_URL, 86400)
        if data is None:
            try:
                data = requests.get(KEV_URL, timeout=30).json()
                p.write_text(json.dumps(data))
            except (requests.RequestException, ValueError):
                self.log.warning("catálogo KEV indisponível")
                return set()
        return {v["cveID"] for v in data.get("vulnerabilities", [])}

    def _query(self, cpe: str) -> list[dict]:
        p, data = self._cached("nvd:" + cpe, 7 * 86400)
        if data is None and getattr(self, "nvd_down", False):
            return []
        if data is None:
            headers = {"apiKey": self.api_key} if self.api_key else {}
            try:
                time.sleep(self.delay)
                r = requests.get(NVD_URL, params={"virtualMatchString": cpe, "resultsPerPage": 100},
                                 headers=headers, timeout=60)
                if r.status_code != 200:
                    self.log.warning("NVD respondeu %s para %s", r.status_code, cpe)
                    return []
                data = r.json()
                p.write_text(json.dumps(data))
            except (requests.RequestException, ValueError) as e:
                self.log.warning("NVD indisponível (%s); correlação de CVE pulada", type(e).__name__)
                self.nvd_down = True
                return []
        out = []
        for v in data.get("vulnerabilities", []):
            c = v.get("cve", {})
            m = c.get("metrics", {})
            metric = (m.get("cvssMetricV31") or m.get("cvssMetricV30") or m.get("cvssMetricV2") or [{}])[0]
            cv = metric.get("cvssData", {})
            out.append({
                "id": c.get("id"),
                "score": cv.get("baseScore"),
                "severity": cv.get("baseSeverity") or metric.get("baseSeverity", ""),
                "summary": next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")[:300],
            })
        return sorted(out, key=lambda c: c["score"] or 0, reverse=True)
