"""Descoberta de APIs e checagens de segurança específicas de API.

Encadeia-se com as fases web: parte dos serviços web, dos caminhos descobertos e do
robots/sitemap para identificar superfícies de API (REST, GraphQL, SOAP/WSDL) e
documentação (Swagger/OpenAPI). Dos documentos OpenAPI/Swagger extrai os endpoints
reais. Roda ANTES do web_scan (ordem 44), e injeta os endpoints encontrados em
ctx.data["_discovered_paths"] para que o crawler/XSS/SQLi e o sqlmap também os testem.

Checagens próprias de API (detecção, não exploração):
  - Introspection de GraphQL habilitada
  - CORS mal configurado (Access-Control-Allow-Origin reflete origem arbitrária / '*')
  - Métodos HTTP perigosos habilitados (PUT/DELETE/TRACE/PATCH) via OPTIONS
  - Endpoint de dados acessível sem autenticação (heurística, informativo)
  - Mensagens de erro verbosas (stack trace / framework) em JSON
"""
from __future__ import annotations

import json
import re

import requests
import urllib3

from c4duceus.core.context import Context
from c4duceus.core.logger import result
from c4duceus.modules.base import Module

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

API_PROBES = ["api", "api/v1", "api/v2", "api/v3", "v1", "v2", "rest", "graphql", "graphiql",
              "api/graphql", "query", "swagger.json", "openapi.json", "swagger/v1/swagger.json",
              "api-docs", "api/swagger.json", "v2/api-docs", "v3/api-docs", "swagger-ui.html",
              "api/docs", "redoc", ".well-known/openapi", "wsdl", "services", "soap"]
GRAPHQL_INTROSPECT = {"query": "{__schema{queryType{name}}}"}
ERROR_SIGNS = re.compile(r"stack trace|traceback|exception|at [\w.$]+\([\w.]+:\d+\)|"
                         r"\"stack\"|syntaxerror|nosuchmethod|undefined index|fatal error", re.I)
EVIL_ORIGIN = "https://c4du-cors-probe.example.com"


class ApiDiscovery(Module):
    name = "api_discovery"
    phase = "enum"
    order = 44
    active = True
    description = "Descobre APIs (REST/GraphQL/Swagger) e faz checagens de segurança de API"
    profiles = ("normal", "full")

    def __init__(self):
        super().__init__()
        self.sess = requests.Session()
        self.sess.verify = False

    def run(self, ctx: Context) -> None:
        self.sess.headers["User-Agent"] = ctx.options.get("user_agent", "Mozilla/5.0 (c4duceus-scanner)")
        results = {}
        for host, port, scheme in list(ctx.web_services()):
            base = f"{scheme}://{host}" + ("" if (scheme, port) in (("http", 80), ("https", 443)) else f":{port}")
            info = self._discover(ctx, base, host, port)
            if info["endpoints"] or info["graphql"] or info["swagger"] or info["soap"]:
                results[base] = info
                result(self.log, "%s: %d endpoints de API (%s)", base, len(info["endpoints"]),
                       ", ".join(t for t in ("REST", "GraphQL", "Swagger/OpenAPI", "SOAP")
                                 if t.split("/")[0].lower() in info["types"]) or "REST")
        ctx.data[self.name] = results

    # ------------------------------------------------------------------
    def _discover(self, ctx, base, host, port):
        info = {"endpoints": [], "types": set(), "swagger": None, "graphql": False, "soap": False,
                "checks": {}}
        candidates = set()
        # caminhos já descobertos que parecem API
        for url, paths in (ctx.data.get("_discovered_paths") or {}).items():
            if url.startswith(base):
                for p in paths:
                    if re.search(r"(^|/)(api|v\d|rest|graphql|swagger|openapi|soap|wsdl)", p, re.I) or p.endswith(".json"):
                        candidates.add(p.lstrip("/"))
        candidates.update(API_PROBES)

        for path in sorted(candidates):
            url = f"{base}/{path}"
            try:
                r = self.sess.get(url, timeout=10, allow_redirects=True)
            except requests.RequestException:
                continue
            ct = r.headers.get("Content-Type", "").lower()
            if r.status_code >= 400 and r.status_code != 401 and r.status_code != 403:
                continue
            # Swagger/OpenAPI
            if ("json" in ct and r.status_code == 200) and ('"swagger"' in r.text[:2000] or '"openapi"' in r.text[:2000] or '"paths"' in r.text[:4000]):
                eps = self._parse_openapi(base, r.text)
                if eps:
                    info["swagger"] = url
                    info["types"].add("swagger")
                    info["endpoints"].extend(eps)
                    result(self.log, "OpenAPI/Swagger em %s: %d endpoints", url, len(eps))
                    ctx.add_finding(title="Documentação de API exposta (Swagger/OpenAPI)", severity="low",
                                    host=host, port=port, module=self.name,
                                    detail=f"{url} expõe {len(eps)} endpoints da API.", poc=f"curl -s '{url}'")
                    continue
            # GraphQL
            if "graphql" in path.lower():
                if self._check_graphql(ctx, url, host, port):
                    info["graphql"] = True
                    info["types"].add("graphql")
                    info["endpoints"].append(path)
                    continue
            # SOAP / WSDL
            if ("xml" in ct or "wsdl" in path.lower()) and ("wsdl" in r.text[:2000].lower() or "soap:envelope" in r.text[:2000].lower()):
                info["soap"] = True
                info["types"].add("soap")
                info["endpoints"].append(path)
                continue
            # REST: JSON genérico num caminho de API
            if "json" in ct and r.status_code in (200, 401, 403):
                info["types"].add("rest")
                info["endpoints"].append(path)
                self._api_checks(ctx, url, host, port, r, info)

        # normaliza e injeta no pool de caminhos para o web_scan/sqlmap testarem
        info.pop("_reported", None)
        info["endpoints"] = sorted(set(info["endpoints"]))
        info["types"] = sorted(info["types"])
        if info["endpoints"]:
            disc = ctx.data.setdefault("_discovered_paths", {}).setdefault(base, [])
            for ep in info["endpoints"]:
                ep = ep.split("?")[0].lstrip("/")
                if ep not in disc:
                    disc.append(ep)
        return info

    def _parse_openapi(self, base, text):
        try:
            spec = json.loads(text)
        except json.JSONDecodeError:
            return []
        paths = spec.get("paths")
        if not isinstance(paths, dict):
            return []
        server = ""
        if isinstance(spec.get("basePath"), str):
            server = spec["basePath"]
        return [f"{server}{p}".lstrip("/") for p in paths][:500]

    def _check_graphql(self, ctx, url, host, port):
        try:
            r = self.sess.post(url, json=GRAPHQL_INTROSPECT, timeout=10)
        except requests.RequestException:
            return False
        if r.status_code == 200 and '"__schema"' in r.text:
            result(self.log, "GraphQL com introspection habilitada: %s", url)
            ctx.add_finding(title="GraphQL com introspection habilitada", severity="medium", host=host,
                            port=port, module=self.name,
                            detail=f"{url} responde à query de introspection, expondo todo o schema da API.",
                            poc=f"curl -s -X POST '{url}' -H 'Content-Type: application/json' "
                                f"--data '{{\"query\":\"{{__schema{{queryType{{name}}}}}}\"}}'",
                            references=["https://owasp.org/www-project-api-security/"])
            return True
        return "graphql" in (r.headers.get("Content-Type", "") + r.text[:200]).lower()

    def _api_checks(self, ctx, url, host, port, r, info):
        once = info.setdefault("_reported", set())
        # CORS mal configurado
        try:
            c = self.sess.get(url, timeout=10, headers={"Origin": EVIL_ORIGIN})
            acao = c.headers.get("Access-Control-Allow-Origin", "")
            acac = c.headers.get("Access-Control-Allow-Credentials", "")
            if acao == "*" or EVIL_ORIGIN in acao:
                sev = "high" if acac.lower() == "true" and EVIL_ORIGIN in acao else "medium" if EVIL_ORIGIN in acao else "low"
                info["checks"].setdefault("cors", []).append(url)
                result(self.log, "CORS mal configurado: %s (ACAO=%s)", url, acao)
                if "cors" not in once:
                    once.add("cors")
                    ctx.add_finding(title="CORS mal configurado", severity=sev, host=host, port=port,
                                module=self.name, detail=f"{url} devolve Access-Control-Allow-Origin={acao!r}"
                                + (" com Allow-Credentials=true" if acac.lower() == "true" else ""),
                                poc=f"curl -s -i '{url}' -H 'Origin: {EVIL_ORIGIN}'",
                                references=["https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny"])
        except requests.RequestException:
            pass
        # métodos perigosos
        try:
            o = self.sess.options(url, timeout=10)
            allow = o.headers.get("Allow", "")
            risky = [m for m in ("PUT", "DELETE", "PATCH", "TRACE") if m in allow.upper()]
            if risky:
                info["checks"].setdefault("methods", []).append(f"{url}: {','.join(risky)}")
                result(self.log, "Métodos HTTP habilitados em %s: %s", url, ", ".join(risky))
                if "methods" not in once:
                    once.add("methods")
                    ctx.add_finding(title="Métodos HTTP potencialmente perigosos habilitados", severity="low",
                                host=host, port=port, module=self.name,
                                detail=f"{url} permite: {allow}", poc=f"curl -s -i -X OPTIONS '{url}'")
        except requests.RequestException:
            pass
        # erro verboso
        if r.status_code >= 500 or ERROR_SIGNS.search(r.text[:3000]):
            if ERROR_SIGNS.search(r.text[:3000]) and "verbose_error" not in once:
                once.add("verbose_error")
                info["checks"].setdefault("verbose_error", []).append(url)
                ctx.add_finding(title="Mensagem de erro verbosa em API", severity="low", host=host, port=port,
                                module=self.name, detail=f"{url} retorna detalhes internos (stack trace/exceção).",
                                poc=f"curl -s '{url}'")
        # acesso sem autenticação (heurístico/informativo)
        if r.status_code == 200 and "json" in r.headers.get("Content-Type", "").lower() and len(r.text) > 2:
            info["checks"].setdefault("no_auth", []).append(url)
