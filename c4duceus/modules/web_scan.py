"""Fase de testes web ativos (DAST de detecção).

Encadeia-se com as fases anteriores: parte das URLs dos serviços web, dos caminhos
descobertos pela descoberta de conteúdo (http_enum) e do robots/sitemap, faz um
crawl limitado no mesmo host (e em escopo), coleta parâmetros de GET e formulários,
e aplica testes de DETECÇÃO:

  - XSS refletido: injeta um marcador único e verifica reflexão sem codificação
  - SQLi (error-based e boolean-based leve): injeta aspas/payloads e procura erros de SGBD
  - Open redirect: parâmetros de redirecionamento que aceitam host externo

Tudo é detecção, não exploração: payloads inofensivos, poucas requisições por parâmetro,
nada de brute force de credenciais nem automação destrutiva. Respeita escopo e perfil."""
from __future__ import annotations

import re
import urllib.parse as up
from collections import deque
from html.parser import HTMLParser

import requests
import urllib3

from c4duceus.core.context import Context
from c4duceus.core.logger import result
from c4duceus.modules.base import Module

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

XSS_MARK = "c4duxss7731"
XSS_PAYLOAD = f"<{XSS_MARK}>"
SQL_PAYLOADS = ["'", '"', "')", "';"]
SQL_ERRORS = [
    r"you have an error in your sql syntax", r"warning: mysqli?", r"unclosed quotation mark after",
    r"quoted string not properly terminated", r"pg_query\(\)", r"psql:", r"sqlite3?\.",
    r"ora-\d{5}", r"odbc sql server driver", r"microsoft ole db provider", r"sqlstate\[",
    r"supplied argument is not a valid mysql", r"syntax error at or near", r"mysql_fetch",
]
SQL_RX = re.compile("|".join(SQL_ERRORS), re.I)
REDIRECT_PARAMS = ("url", "redirect", "redir", "next", "return", "returnurl", "goto", "dest", "destination", "continue")
EVIL_HOST = "c4du-redir.example.com"

LFI_PAYLOADS = ["../../../../../../../../etc/passwd", "....//....//....//....//etc/passwd",
                "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "/etc/passwd",
                "..\\..\\..\\..\\..\\windows\\win.ini"]
LFI_RX = re.compile(r"root:.*:0:0:|\[fonts\]|\[extensions\]|for 16-bit app support", re.I)
RFI_HOST = "c4du-rfi-probe.example.com"
RFI_RX = re.compile(r"failed to open stream|getaddrinfo failed|URL file-access|allow_url_(include|fopen)|"
                    r"php_network_getaddresses|SimpleXMLElement|file_get_contents\(", re.I)
IDOR_PARAMS = ("id", "uid", "user", "user_id", "userid", "account", "acc", "doc", "document", "file",
               "fileid", "order", "orderid", "invoice", "no", "num", "pid", "cid", "gid", "key")


class _LinkForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.forms = [], []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("script", "img", "iframe") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": []}
        elif tag in ("input", "textarea", "select") and self._form is not None:
            if a.get("name"):
                self._form["inputs"].append({"name": a["name"], "type": a.get("type", "text"),
                                             "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


class WebScan(Module):
    name = "web_scan"
    phase = "enum"
    order = 45
    active = True
    description = "Crawler + testes ativos de XSS, SQLi e open redirect (detecção)"
    profiles = ("normal", "full")

    def __init__(self):
        super().__init__()
        self.sess = requests.Session()
        self.sess.verify = False

    def run(self, ctx: Context) -> None:
        self.sess.headers["User-Agent"] = ctx.options.get("user_agent", "Mozilla/5.0 (c4duceus-scanner)")
        max_pages = int(ctx.opt("crawl_max_pages", 60 if ctx.options.get("profile") == "full" else 25))
        results = {}
        for host, port, scheme in list(ctx.web_services()):
            base = f"{scheme}://{host}" + ("" if (scheme, port) in (("http", 80), ("https", 443)) else f":{port}")
            self.log.info("crawl %s", base)
            pages, params, forms = self._crawl(ctx, base, host, max_pages)
            surface = self._attack_surface(params, forms)
            # guarda a superfície de ataque ANTES de testar, para não se perder se o scan parar
            results[base] = {"pages": sorted(pages)[:300], "param_endpoints": sorted(params)[:200],
                             "forms": [{"action": f["action"], "method": f["method"],
                                        "inputs": [i["name"] for i in f["inputs"]]} for f in forms[:120]],
                             "attack_surface": surface, "tests": {}}
            ctx.data[self.name] = results
            ctx.workspace.save_state(ctx.to_dict())
            self._print_surface(base, pages, surface)
            results[base]["tests"] = self._test(ctx, host, port, base, params, forms)
            ctx.data[self.name] = results
        ctx.data[self.name] = results

    def _attack_surface(self, params, forms):
        """Lista de vetores de input (candidatos a XSS/SQLi/etc.): URL + método + parâmetros."""
        surface = []
        for url in sorted(params):
            import urllib.parse as _up
            qs = list(_up.parse_qs(_up.urlparse(url).query).keys())
            surface.append({"url": url.split("?")[0], "method": "GET", "params": qs, "via": "query"})
        for f in forms:
            names = [i["name"] for i in f["inputs"] if i.get("type") not in ("submit", "button")]
            if names:
                surface.append({"url": f["action"], "method": f["method"].upper(), "params": names, "via": "form"})
        return surface

    def _print_surface(self, base, pages, surface):
        from c4duceus.core.logger import get_logger
        log = get_logger("c4duceus.results")
        result(log, "%s: %d páginas rastreadas, %d vetores de input", base, len(pages), len(surface))
        if surface:
            result(log, "--- superfície de ataque (candidatos a XSS/SQLi/LFI/etc.) ---")
            for v in surface[:50]:
                result(log, "  %-4s %s  ?%s", v["method"], v["url"], ",".join(v["params"]))

    # ------------------------------------------------------------------ crawl
    def _crawl(self, ctx, base, host, max_pages):
        seen, pages = set(), set()
        params: set[str] = set()
        forms: list[dict] = []
        seeds = [base + "/"]
        # aproveita caminhos já descobertos pela descoberta de conteúdo e robots
        for url, paths in (ctx.data.get("_discovered_paths") or {}).items():
            if url.startswith(base):
                seeds += [f"{base}/{p}" for p in paths[:100]]
        enum = (ctx.data.get("http_enum") or {}).get(base) or {}
        for line in (enum.get("robots.txt") or "").splitlines():
            if line.lower().startswith(("disallow:", "allow:")):
                path = line.split(":", 1)[1].strip()
                if path.startswith("/"):
                    seeds.append(base + path)

        q = deque(dict.fromkeys(seeds))
        while q and len(pages) < max_pages:
            url = q.popleft()
            if url in seen:
                continue
            seen.add(url)
            try:
                r = self.sess.get(url, timeout=12, allow_redirects=True)
            except requests.RequestException:
                continue
            if "text/html" not in r.headers.get("Content-Type", "") and not r.text:
                continue
            pages.add(url.split("#")[0])
            # parâmetros de GET nesta URL
            if up.urlparse(url).query:
                params.add(url.split("#")[0])
            p = _LinkForm()
            try:
                p.feed(r.text[:400000])
            except Exception:
                pass
            for f in p.forms:
                action = up.urljoin(url, f["action"] or url)
                if self._same_scope(ctx, action, host):
                    f["action"] = action
                    forms.append(f)
            for href in p.links:
                nxt = up.urljoin(url, href).split("#")[0]
                if not nxt.startswith(("http://", "https://")):
                    continue
                if not self._same_scope(ctx, nxt, host):
                    continue
                if up.urlparse(nxt).query:
                    params.add(nxt)
                if nxt not in seen and len(seen) < max_pages * 4:
                    q.append(nxt)
        return pages, params, forms

    def _same_scope(self, ctx, url, host):
        h = up.urlparse(url).hostname or ""
        return h == host and ctx.scope.host_in_scope(h)

    # ------------------------------------------------------------------ testes
    def _test(self, ctx, host, port, base, param_urls, forms):
        tested = {"xss": [], "sqli": [], "open_redirect": [], "lfi": [], "rfi": [], "idor": []}
        targets = []  # (method, action, params_dict, param_name)
        for url in list(param_urls)[:120]:
            parsed = up.urlparse(url)
            qs = up.parse_qs(parsed.query)
            action = url.split("?")[0]
            for name in qs:
                targets.append(("get", action, {k: v[0] for k, v in qs.items()}, name))
        for f in forms[:60]:
            data = {i["name"]: i.get("value") or "1" for i in f["inputs"] if i["type"] not in ("submit", "button", "file")}
            for name in data:
                targets.append((f["method"], f["action"], dict(data), name))

        seen_param = set()
        for method, action, data, name in targets:
            key = (method, action, name)
            if key in seen_param:
                continue
            seen_param.add(key)
            self._test_xss(ctx, host, port, method, action, data, name, tested)
            self._test_sqli(ctx, host, port, method, action, data, name, tested)
            self._test_lfi(ctx, host, port, method, action, data, name, tested)
            self._test_rfi(ctx, host, port, method, action, data, name, tested)
            if name.lower() in REDIRECT_PARAMS:
                self._test_redirect(ctx, host, port, method, action, data, name, tested)
            if name.lower() in IDOR_PARAMS and str(data.get(name, "")).strip().lstrip("-").isdigit():
                self._test_idor(ctx, host, port, method, action, data, name, tested)
        return tested

    @staticmethod
    def _poc(method, action, data, name, value):
        """Monta uma prova de conceito reproduzível (URL completa para GET, curl para POST)."""
        d = dict(data, **{name: value})
        if method == "post":
            body = "&".join(f"{k}={up.quote(str(v))}" for k, v in d.items())
            return f"curl -i -X POST '{action}' --data '{body}'"
        qs = up.urlencode(d)
        return f"{action}?{qs}"

    def _send(self, method, action, data, name, value):
        d = dict(data, **{name: value})
        try:
            if method == "post":
                return self.sess.post(action, data=d, timeout=12, allow_redirects=False)
            return self.sess.get(action, params=d, timeout=12, allow_redirects=False)
        except requests.RequestException:
            return None

    def _test_xss(self, ctx, host, port, method, action, data, name, tested):
        r = self._send(method, action, data, name, XSS_PAYLOAD)
        if r is not None and XSS_PAYLOAD in r.text:
            where = f"{action} [{method.upper()} {name}]"
            poc = self._poc(method, action, data, name, XSS_PAYLOAD)
            tested["xss"].append(where)
            result(self.log, "XSS refletido: %s", where)
            result(self.log, "  PoC: %s", poc)
            ctx.add_finding(title="Possível XSS refletido", severity="high", host=host, port=port,
                            module=self.name, poc=poc,
                            detail=f"Parâmetro '{name}' reflete '{XSS_PAYLOAD}' sem codificação em {action} ({method.upper()}).",
                            references=["https://owasp.org/www-community/attacks/xss/"])

    def _test_sqli(self, ctx, host, port, method, action, data, name, tested):
        try:
            baseline = self._send(method, action, data, name, "1")
            base_txt = baseline.text if baseline is not None else ""
        except Exception:
            base_txt = ""
        if SQL_RX.search(base_txt):
            return  # já tem erro sem injeção: ruído
        for payload in SQL_PAYLOADS:
            r = self._send(method, action, data, name, "1" + payload)
            if r is not None and SQL_RX.search(r.text) and not SQL_RX.search(base_txt):
                where = f"{action} [{method.upper()} {name}]"
                poc = self._poc(method, action, data, name, "1" + payload)
                tested["sqli"].append(where)
                result(self.log, "SQLi (erro de SGBD): %s  payload=%s", where, payload)
                result(self.log, "  PoC: %s", poc)
                ctx.add_finding(title="Possível SQL injection (error-based)", severity="high", host=host, port=port,
                                module=self.name, poc=poc,
                                detail=f"Parâmetro '{name}' gerou erro de SGBD com o payload {payload!r} em {action} ({method.upper()}).",
                                references=["https://owasp.org/www-community/attacks/SQL_Injection"])
                return

    def _test_redirect(self, ctx, host, port, method, action, data, name, tested):
        for val in (f"https://{EVIL_HOST}", f"//{EVIL_HOST}"):
            r = self._send(method, action, data, name, val)
            if r is None:
                continue
            loc = r.headers.get("Location", "")
            if r.status_code in (301, 302, 303, 307, 308) and EVIL_HOST in loc:
                where = f"{action} [{name}]"
                poc = self._poc(method, action, data, name, val)
                tested["open_redirect"].append(where)
                result(self.log, "Open redirect: %s -> %s", where, loc)
                result(self.log, "  PoC: %s", poc)
                ctx.add_finding(title="Possível open redirect", severity="medium", host=host, port=port,
                                module=self.name, poc=poc,
                                detail=f"Parâmetro '{name}' redireciona para host externo ({loc}) em {action}.",
                                references=["https://owasp.org/www-community/attacks/Unvalidated_Redirects_and_Forwards_Cheat_Sheet"])
                return

    def _test_lfi(self, ctx, host, port, method, action, data, name, tested):
        for payload in LFI_PAYLOADS:
            r = self._send(method, action, data, name, payload)
            if r is not None and LFI_RX.search(r.text):
                where = f"{action} [{method.upper()} {name}]"
                poc = self._poc(method, action, data, name, payload)
                tested["lfi"].append(where)
                result(self.log, "LFI / path traversal: %s  payload=%s", where, payload)
                result(self.log, "  PoC: %s", poc)
                ctx.add_finding(title="Possível LFI / path traversal", severity="high", host=host, port=port,
                                module=self.name, poc=poc,
                                detail=f"Parâmetro '{name}' retornou conteúdo de arquivo do sistema com {payload!r} em {action}.",
                                references=["https://owasp.org/www-community/attacks/Path_Traversal"])
                return

    def _test_rfi(self, ctx, host, port, method, action, data, name, tested):
        for val in (f"http://{RFI_HOST}/x", f"https://{RFI_HOST}/x"):
            r = self._send(method, action, data, name, val)
            if r is not None and RFI_RX.search(r.text):
                where = f"{action} [{method.upper()} {name}]"
                poc = self._poc(method, action, data, name, val)
                tested["rfi"].append(where)
                result(self.log, "RFI/SSRF (tentativa de busca remota): %s", where)
                result(self.log, "  PoC: %s", poc)
                ctx.add_finding(title="Possível RFI / SSRF", severity="high", host=host, port=port,
                                module=self.name, poc=poc,
                                detail=f"Parâmetro '{name}' tentou buscar uma URL externa ({val}) em {action} (erro de inclusão/stream remoto).",
                                references=["https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"])
                return

    def _test_idor(self, ctx, host, port, method, action, data, name, tested):
        """Heurística de IDOR: parâmetro de identificador numérico cujo vizinho (id±1)
        retorna outro recurso válido (200, corpo diferente, sem erro de autorização).
        É um indício para checagem manual, não uma confirmação."""
        try:
            cur = int(str(data.get(name)).strip())
        except (TypeError, ValueError):
            return
        base = self._send(method, action, data, name, str(cur))
        if base is None or base.status_code != 200:
            return
        hits = []
        for other in (cur - 1, cur + 1):
            if other < 0:
                continue
            r = self._send(method, action, data, name, str(other))
            if r is None or r.status_code != 200:
                continue
            low = r.text.lower()
            if "unauthor" in low or "forbidden" in low or "acesso negado" in low or "no record" in low:
                continue
            if r.text and r.text != base.text and abs(len(r.text) - len(base.text)) < max(2000, len(base.text)):
                hits.append(other)
        if hits:
            where = f"{action} [{method.upper()} {name}]"
            tested["idor"].append(where)
            poc = self._poc(method, action, data, name, str(hits[0]))
            result(self.log, "Possível IDOR: %s  (ids vizinhos acessíveis: %s)", where, hits)
            result(self.log, "  PoC: %s", poc)
            ctx.add_finding(title="Possível IDOR (referência direta a objeto)", severity="medium", host=host, port=port,
                            module=self.name, poc=poc,
                            detail=f"Parâmetro de ID '{name}' em {action}: valores vizinhos ({', '.join(map(str, hits))}) retornam outros recursos sem bloqueio aparente. Validar manualmente.",
                            references=["https://owasp.org/www-community/attacks/Insecure_Direct_Object_References"])
