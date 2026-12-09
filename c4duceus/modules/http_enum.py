"""Fase 4a - Enumeração HTTP/HTTPS: título, cabeçalhos, cabeçalhos de segurança,
certificado TLS, robots/sitemap, caminhos comuns expostos, e ferramentas opcionais
(whatweb, nikto em modo não intrusivo, ffuf/gobuster com wordlist do usuário)."""
from __future__ import annotations

import re
import socket
import ssl
from datetime import datetime, timezone

import requests
import urllib3
from concurrent.futures import ThreadPoolExecutor

from c4duceus.core.context import Context
from c4duceus.core.logger import result
from c4duceus.core.runner import have, run_tool
from c4duceus.modules.base import Module

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def default_wordlist() -> str:
    """Wordlist de caminhos comum empacotada com o C4duceus."""
    try:
        from importlib.resources import files
        return str(files("c4duceus").joinpath("data/wordlist-common.txt"))
    except Exception:
        import os
        return os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "wordlist-common.txt")

SECURITY_HEADERS = {
    "strict-transport-security": "low",
    "content-security-policy": "low",
    "x-frame-options": "info",
    "x-content-type-options": "info",
    "referrer-policy": "info",
    "permissions-policy": "info",
}
# Arquivos/rotas comumente expostos por descuido. Só GET, sem parâmetros.
INTERESTING_PATHS = [
    "/.git/HEAD", "/.env", "/.DS_Store", "/server-status", "/phpinfo.php",
    "/.well-known/security.txt", "/swagger.json", "/openapi.json", "/api/swagger-ui.html",
    "/actuator/health", "/actuator/env", "/admin/", "/wp-login.php", "/backup.zip",
    "/web.config", "/crossdomain.xml", "/.svn/entries",
]
SENSITIVE = {"/.git/HEAD": ("high", "ref:"), "/.env": ("high", "="), "/.svn/entries": ("medium", ""),
             "/actuator/env": ("high", "propert"), "/phpinfo.php": ("medium", "phpinfo"),
             "/server-status": ("low", "Apache"), "/backup.zip": ("high", ""),
             "/.DS_Store": ("low", "")}


class HttpEnum(Module):
    name = "http_enum"
    phase = "enum"
    order = 40
    active = True
    description = "Enumeração de serviços web (headers, TLS, caminhos expostos, whatweb/nikto)"
    optional_tools = ("whatweb", "nikto", "ffuf", "gobuster")

    def run(self, ctx: Context) -> None:
        results = {}
        sess = requests.Session()
        sess.headers["User-Agent"] = ctx.options.get("user_agent", "Mozilla/5.0 (c4duceus-scanner)")
        sess.verify = False
        for host, port, scheme in list(ctx.web_services()):
            url = f"{scheme}://{host}" + ("" if (scheme, port) in (("http", 80), ("https", 443)) else f":{port}")
            self.log.info("HTTP enum: %s", url)
            info = self._probe(sess, url)
            if info is None:
                continue
            server = info["headers"].get("Server") or info["headers"].get("server") or ""
            result(self.log, "%s  [%s]  %s%s", url, info["status"], info["title"][:70] or "(sem título)",
                   f"  ({server})" if server else "")
            if scheme == "https":
                info["tls"] = self._tls_info(host, port)
                self._tls_findings(ctx, host, port, info["tls"])
            self._header_findings(ctx, host, port, info)
            if ctx.options.get("profile") != "quick":
                info["exposed_paths"] = self._paths(ctx, sess, url, host, port)
            info["external"] = self._external(ctx, url, host, port)
            results[url] = info
        ctx.data[self.name] = results

    # ------------------------------------------------------------------
    def _probe(self, sess, url):
        try:
            r = sess.get(url, timeout=15, allow_redirects=True)
        except requests.RequestException as e:
            self.log.debug("falha em %s: %s", url, e)
            return None
        m = re.search(r"<title[^>]*>(.*?)</title>", r.text[:20000], re.I | re.S)
        info = {
            "final_url": r.url,
            "status": r.status_code,
            "title": (m.group(1).strip()[:200] if m else ""),
            "headers": dict(r.headers),
            "redirects": [h.url for h in r.history],
            "body_sample": r.text[:5000],
            "cookies": [{"name": c.name, "secure": c.secure,
                         "httponly": c.has_nonstandard_attr("HttpOnly") or c.has_nonstandard_attr("httponly")}
                        for c in r.cookies],
        }
        for robots in ("/robots.txt", "/sitemap.xml"):
            try:
                rr = sess.get(url + robots, timeout=10)
                if rr.status_code == 200 and len(rr.text) < 200000:
                    info[robots.strip("/")] = rr.text[:3000]
            except requests.RequestException:
                pass
        return info

    def _header_findings(self, ctx, host, port, info):
        hdrs = {k.lower(): v for k, v in info["headers"].items()}
        missing = [h for h in SECURITY_HEADERS if h not in hdrs]
        if not info["final_url"].startswith("https") and "strict-transport-security" in missing:
            missing.remove("strict-transport-security")
        if missing:
            sev = "low" if any(SECURITY_HEADERS[h] == "low" for h in missing) else "info"
            ctx.add_finding(title="Cabeçalhos de segurança ausentes", severity=sev, host=host, port=port,
                            module=self.name, detail=", ".join(missing),
                            references=["https://owasp.org/www-project-secure-headers/"])
        for h in ("server", "x-powered-by", "x-aspnet-version"):
            if h in hdrs and re.search(r"\d", hdrs[h]):
                ctx.add_finding(title=f"Divulgação de versão no cabeçalho {h}", severity="info",
                                host=host, port=port, module=self.name, detail=hdrs[h])
        for c in info["cookies"]:
            if info["final_url"].startswith("https") and not c["secure"]:
                ctx.add_finding(title="Cookie sem flag Secure", severity="low", host=host, port=port,
                                module=self.name, detail=c["name"])

    def _tls_info(self, host, port):
        try:
            ctx_ssl = ssl.create_default_context()
            ctx_ssl.check_hostname = False
            ctx_ssl.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=10) as raw:
                with ctx_ssl.wrap_socket(raw, server_hostname=host) as s:
                    der = s.getpeercert(binary_form=True)
                    proto = s.version()
                    cipher = s.cipher()
            info = {"protocol": proto, "cipher": cipher[0] if cipher else None}
            try:
                from cryptography import x509
                cert = x509.load_der_x509_certificate(der)
                info.update(subject=cert.subject.rfc4514_string(), issuer=cert.issuer.rfc4514_string(),
                            not_after=cert.not_valid_after_utc.isoformat(),
                            self_signed=cert.subject == cert.issuer)
                try:
                    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                    info["san"] = san.value.get_values_for_type(x509.DNSName)[:100]
                except x509.ExtensionNotFound:
                    info["san"] = []
            except ImportError:
                pass
            return info
        except (OSError, ssl.SSLError) as e:
            return {"error": str(e)}

    def _tls_findings(self, ctx, host, port, tls):
        if tls.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
            ctx.add_finding(title=f"Protocolo TLS obsoleto ({tls['protocol']})", severity="medium",
                            host=host, port=port, module=self.name)
        na = tls.get("not_after")
        if na and datetime.fromisoformat(na) < datetime.now(timezone.utc):
            ctx.add_finding(title="Certificado TLS expirado", severity="medium", host=host, port=port,
                            module=self.name, detail=na)
        if tls.get("self_signed"):
            ctx.add_finding(title="Certificado autoassinado", severity="low", host=host, port=port,
                            module=self.name)
        # SANs podem revelar novos hosts — só entram se estiverem no escopo
        for name in tls.get("san", []):
            if "*" not in name:
                from c4duceus.core.scope import resolve
                ctx.add_host(name.lower(), resolve(name), source="tls-san")

    def _paths(self, ctx, sess, url, host, port):
        found = []
        try:
            baseline = sess.get(url + "/c4duceus-404-check-a8f3", timeout=10, allow_redirects=False)
            base_len = len(baseline.content)
        except requests.RequestException:
            base_len = -1
        for path in INTERESTING_PATHS:
            try:
                r = sess.get(url + path, timeout=10, allow_redirects=False)
            except requests.RequestException:
                continue
            if r.status_code == 200 and abs(len(r.content) - base_len) > 32:
                found.append({"path": path, "status": r.status_code, "length": len(r.content)})
                result(self.log, "caminho encontrado: %s%s [200, %d bytes]", url, path, len(r.content))
                if path in SENSITIVE:
                    sev, marker = SENSITIVE[path]
                    if not marker or marker.lower() in r.text[:4000].lower():
                        ctx.add_finding(title=f"Arquivo/rota sensível exposto: {path}", severity=sev,
                                        host=host, port=port, module=self.name, detail=url + path,
                                        poc=f"curl -i '{url}{path}'")
            elif r.status_code in (401, 403):
                found.append({"path": path, "status": r.status_code})
        return found

    def _external(self, ctx, url, host, port):
        ext = {}
        safe = url.replace("://", "_").replace(":", "_").replace("/", "_")
        if have("whatweb"):
            def ww(line):
                if line.startswith("http"):
                    plugins = re.findall(r"(\w[\w .-]*)\[([^\]]+)\]", line.split("]", 1)[-1])
                    keep = [f"{n.strip()} {v}" for n, v in plugins
                            if n.strip() not in ("Country", "IP", "Title", "UncommonHeaders", "HTTPServer")]
                    if keep:
                        result(self.log, "whatweb %s: %s", url, ", ".join(keep[:12]))
            r = run_tool(["whatweb", "--color=never", "-a", "1", url], timeout=120, on_line=ww)
            ctx.workspace.save_raw(self.name, f"whatweb_{safe}.txt", r.stdout)
            ext["whatweb"] = r.stdout.strip()[:2000]
        # nikto roda nos perfis normal e full (antes só no full, por isso não aparecia)
        if have("nikto") and ctx.options.get("profile") in ("normal", "full"):
            noise = ("Target IP", "Target Hostname", "Target Port", "Start Time", "End Time", "host(s) tested",
                     "Server:", "requests:", "No CGI Directories", "Scan terminated", "SSL Info", "Ciphers",
                     "Issuer", "Subject", "Root page")

            def nk(line):
                if line.startswith("+ ") and not any(n in line for n in noise):
                    text = line[2:].strip()
                    result(self.log, "nikto %s: %s", url, text[:180])
                    ext.setdefault("nikto_findings", []).append(text)
            # Tuning abrangente, sem a categoria 6 (DoS): 1 arquivos interessantes, 2 misconfig,
            # 3 info disclosure, 4 injection/XSS, 5 RFI no webroot, 7 RFI server-wide, 8 cmd exec,
            # 9 SQLi, a bypass de auth, b identificação de software, c inclusão de fonte remota.
            tuning = "1234578abc" if ctx.options.get("profile") != "full" else "123457890abc"
            maxtime = "1200s" if ctx.options.get("profile") == "full" else "420s"
            r = run_tool(["nikto", "-h", url, "-Tuning", tuning, "-nointeractive", "-maxtime", maxtime],
                         timeout=int(maxtime[:-1]) + 60, on_line=nk)
            ctx.workspace.save_raw(self.name, f"nikto_{safe}.txt", r.stdout)
            for text in ext.get("nikto_findings", [])[:40]:
                ctx.add_finding(title=f"nikto: {text[:90]}", severity="info", host=host, port=port,
                                module=self.name, detail=text)
        # descoberta de conteúdo: roda por padrão (wordlist embutida se o usuário não passar uma)
        if ctx.options.get("profile") != "quick":
            ext["content_discovery"] = self._content_discovery(ctx, url, host, port, safe)
        return ext

    def _content_discovery(self, ctx, url, host, port, safe):
        wordlist = ctx.options.get("wordlist") or default_wordlist()
        found = []
        if have("ffuf"):
            def ff(line):
                if line and " " not in line.strip():
                    result(self.log, "conteúdo: %s/%s", url, line.strip())
                    found.append(line.strip())
            r = run_tool(["ffuf", "-u", url + "/FUZZ", "-w", wordlist, "-mc", "200,204,301,302,307,401,403",
                          "-rate", str(ctx.options.get("http_rate", 50)), "-s", "-noninteractive"],
                         timeout=1800, on_line=ff)
            ctx.workspace.save_raw(self.name, f"ffuf_{safe}.txt", r.stdout)
        elif have("gobuster"):
            def gb(line):
                m = re.match(r"^(/\S*)\s+\(Status:\s*(\d+)\)", line)
                if m:
                    result(self.log, "conteúdo: %s%s [%s]", url, m.group(1), m.group(2))
                    found.append(f"{m.group(1)} [{m.group(2)}]")
            r = run_tool(["gobuster", "dir", "-u", url, "-w", wordlist, "-q", "--no-color", "-k",
                          "-t", "10", "-s", "200,204,301,302,307,401,403", "-b", ""],
                         timeout=1800, on_line=gb)
            ctx.workspace.save_raw(self.name, f"gobuster_{safe}.txt", r.stdout)
        else:
            found = self._builtin_dirbrute(ctx, url, wordlist)
            ctx.workspace.save_raw(self.name, f"dirbrute_{safe}.txt", "\n".join(found))
        if found:
            ctx.data.setdefault("_discovered_paths", {}).setdefault(url, []).extend(
                p.split()[0].lstrip("/") for p in found)
        return found

    def _builtin_dirbrute(self, ctx, url, wordlist_path):
        """Força bruta de diretórios em Python quando não há ffuf/gobuster.
        Compara contra uma resposta de baseline para evitar falsos positivos (soft-404)."""
        try:
            words = [w.strip() for w in open(wordlist_path, encoding="utf-8") if w.strip()]
        except OSError:
            return []
        sess = requests.Session()
        sess.headers["User-Agent"] = ctx.options.get("user_agent", "Mozilla/5.0 (c4duceus-scanner)")
        sess.verify = False
        try:
            base = sess.get(url + "/c4du-nope-837af2", timeout=10, allow_redirects=False)
            base_len, base_code = len(base.content), base.status_code
        except requests.RequestException:
            base_len, base_code = -1, 404
        found = []

        def probe(word):
            try:
                r = sess.get(f"{url}/{word}", timeout=8, allow_redirects=False)
            except requests.RequestException:
                return None
            if r.status_code in (200, 204, 301, 302, 307, 401, 403):
                if r.status_code == base_code and abs(len(r.content) - base_len) < 48:
                    return None
                return word, r.status_code, len(r.content)
            return None

        with ThreadPoolExecutor(max_workers=ctx.options.get("threads", 20)) as ex:
            for res in ex.map(probe, words):
                if res:
                    word, code, length = res
                    result(self.log, "conteúdo: %s/%s [%s, %d bytes]", url, word, code, length)
                    found.append(f"{word} [{code}]")
        return found
