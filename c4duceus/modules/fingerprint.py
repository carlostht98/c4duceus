"""Fase 5 - Fingerprinting de tecnologias e versões.

Consolida versões vindas do nmap (-sV/CPE) e assinaturas HTTP (cabeçalhos, cookies,
HTML) num inventário único por host, que alimenta a correlação de CVEs."""
from __future__ import annotations

import re

from c4duceus.core.context import Context
from c4duceus.core.logger import result
from c4duceus.modules.base import Module

# assinatura: (nome, vendor_cpe, product_cpe, fonte, regex com grupo opcional de versão)
SIGNATURES = [
    ("Apache httpd", "apache", "http_server", "header:server", r"Apache(?:/([\d.]+))?"),
    ("nginx", "f5", "nginx", "header:server", r"nginx(?:/([\d.]+))?"),
    ("Microsoft IIS", "microsoft", "internet_information_services", "header:server", r"Microsoft-IIS(?:/([\d.]+))?"),
    ("LiteSpeed", "litespeedtech", "litespeed_web_server", "header:server", r"LiteSpeed"),
    ("OpenResty", "openresty", "openresty", "header:server", r"openresty(?:/([\d.]+))?"),
    ("Caddy", "caddyserver", "caddy", "header:server", r"Caddy"),
    ("Cloudflare", None, None, "header:server", r"cloudflare"),
    ("PHP", "php", "php", "header:x-powered-by", r"PHP(?:/([\d.]+))?"),
    ("ASP.NET", "microsoft", "asp.net", "header:x-powered-by", r"ASP\.NET"),
    ("Express", "expressjs", "express", "header:x-powered-by", r"Express"),
    ("Next.js", "vercel", "next.js", "header:x-powered-by", r"Next\.js(?: ([\d.]+))?"),
    ("WordPress", "wordpress", "wordpress", "body", r"<meta name=\"generator\" content=\"WordPress ?([\d.]+)?"),
    ("WordPress", "wordpress", "wordpress", "body", r"/wp-content/"),
    ("Drupal", "drupal", "drupal", "body", r"<meta name=\"Generator\" content=\"Drupal ?(\d+)?"),
    ("Joomla", "joomla", "joomla\\!", "body", r"<meta name=\"generator\" content=\"Joomla"),
    ("Jenkins", "jenkins", "jenkins", "header:x-jenkins", r"([\d.]+)"),
    ("Grafana", "grafana", "grafana", "body", r"grafana"),
    ("GitLab", "gitlab", "gitlab", "body", r"gitlab"),
    ("Tomcat", "apache", "tomcat", "body", r"Apache Tomcat/?([\d.]+)?"),
    ("Spring Boot", "vmware", "spring_boot", "body", r"Whitelabel Error Page"),
    ("jQuery", "jquery", "jquery", "body", r"jquery[.-]?([\d.]+)?(?:\.min)?\.js"),
    ("React", "facebook", "react", "body", r"data-reactroot|__NEXT_DATA__"),
    ("Laravel", "laravel", "laravel", "cookie", r"laravel_session"),
    ("PHP session", None, None, "cookie", r"PHPSESSID"),
    ("Java servlet", None, None, "cookie", r"JSESSIONID"),
    ("ASP.NET session", None, None, "cookie", r"ASP\.NET_SessionId"),
]


class Fingerprint(Module):
    name = "fingerprint"
    phase = "analysis"
    order = 50
    description = "Inventário de tecnologias/versões (nmap + assinaturas HTTP)"

    def run(self, ctx: Context) -> None:
        inventory: dict[str, list[dict]] = {}
        # 1) serviços do nmap
        for host in ctx.hosts:
            for port, svc in ctx.open_ports(host).items():
                if svc.get("product"):
                    inventory.setdefault(host, []).append({
                        "name": svc["product"], "version": svc.get("version", ""), "port": port,
                        "source": "nmap", "cpe": [_cpe23(c, svc.get("version")) for c in svc.get("cpe", [])],
                    })
        # 2) HTTP
        for url, info in (ctx.data.get("http_enum") or {}).items():
            host = re.sub(r"^https?://", "", url).split(":")[0].split("/")[0]
            port = int(url.rsplit(":", 1)[1]) if url.count(":") == 2 else (443 if url.startswith("https") else 80)
            hdrs = {k.lower(): v for k, v in info.get("headers", {}).items()}
            cookies = " ".join(c["name"] for c in info.get("cookies", []))
            body = info.get("body_sample", "")
            seen = set()
            for name, vendor, product, src, rx in SIGNATURES:
                if src.startswith("header:"):
                    hay = hdrs.get(src.split(":", 1)[1], "")
                elif src == "cookie":
                    hay = cookies
                else:
                    hay = body
                m = re.search(rx, hay, re.I) if hay else None
                if not m or name in seen:
                    continue
                seen.add(name)
                version = (m.group(1) if m.groups() and m.group(1) else "") or ""
                cpe = [f"cpe:2.3:a:{vendor}:{product}:{version}"] if vendor and version else []
                inventory.setdefault(host, []).append(
                    {"name": name, "version": version, "port": port, "source": f"http:{src}", "cpe": cpe})
        for host in list(inventory):
            seen, uniq = set(), []
            for t in inventory[host]:
                key = (t["name"], t.get("version", ""))
                if key not in seen:
                    seen.add(key); uniq.append(t)
            inventory[host] = uniq
        for host, items in inventory.items():
            techs = sorted({f"{t['name']} {t['version']}".strip() for t in items})
            result(self.log, "%s: %s", host, ", ".join(techs))
        ctx.data[self.name] = inventory
        n = sum(len(v) for v in inventory.values())
        self.log.info("%d tecnologias identificadas em %d hosts", n, len(inventory))


def _cpe23(cpe22: str, version: str | None) -> str:
    """Converte 'cpe:/a:apache:http_server:2.4.49' em 'cpe:2.3:a:apache:http_server:2.4.49'."""
    if cpe22.startswith("cpe:2.3:"):
        return cpe22
    parts = cpe22.replace("cpe:/", "").split(":")
    if len(parts) == 3 and version:
        parts.append(version.split()[0])
    return "cpe:2.3:" + ":".join(parts)
