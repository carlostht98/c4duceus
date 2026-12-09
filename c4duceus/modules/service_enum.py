"""Fase 4b - Enumeração por serviço ("porta por porta").

Para cada porta aberta, aplica checagens específicas do serviço. Todas são de
leitura/configuração: não há força bruta de credenciais nem exploração.
  - NSE do nmap restritos a scripts das categorias 'safe'/'discovery'
  - Checagens nativas de acesso sem autenticação (Redis, MongoDB, Elasticsearch,
    Memcached, Docker API, FTP anônimo) e AXFR em DNS
  - Ferramentas opcionais: enum4linux-ng (SMB), ssh-audit (SSH)
"""
from __future__ import annotations

import ftplib
import socket

import requests

from c4duceus.core.context import Context
import re

from c4duceus.core.logger import result
from c4duceus.core.runner import have, run_tool
from c4duceus.modules.base import Module
from c4duceus.modules.portscan import parse_nmap_xml

NSE_BY_SERVICE = {
    "ftp": ["ftp-syst"],
    "ssh": ["ssh2-enum-algos", "ssh-hostkey"],
    "smtp": ["smtp-commands"],
    "microsoft-ds": ["smb-os-discovery", "smb-security-mode", "smb2-security-mode", "smb-protocols"],
    "netbios-ssn": ["smb-os-discovery", "smb2-security-mode"],
    "ms-wbt-server": ["rdp-enum-encryption", "rdp-ntlm-info"],
    "ldap": ["ldap-rootdse"],
    "mysql": ["mysql-info"],
    "ms-sql-s": ["ms-sql-info", "ms-sql-ntlm-info"],
    "vnc": ["vnc-info"],
    "nfs": ["nfs-showmount"],
    "rpcbind": ["rpcinfo"],
    "imap": ["imap-capabilities"],
    "pop3": ["pop3-capabilities"],
}


PORT_HINTS = {445: "microsoft-ds", 6379: "redis", 11211: "memcache", 27017: "mongodb",
              9200: "elasticsearch", 2375: "docker", 53: "domain", 21: "ftp", 22: "ssh"}


def _svc_key(port: int, svc: dict) -> str:
    name = (svc.get("service") or "").lower()
    product = (svc.get("product") or "").lower()
    if "elasticsearch" in product:
        return "elasticsearch"
    if "docker" in product:
        return "docker"
    if port in PORT_HINTS and name in ("", "unknown", "http", "tcpwrapped", PORT_HINTS[port]):
        return PORT_HINTS[port]
    return name


class ServiceEnum(Module):
    name = "service_enum"
    phase = "enum"
    order = 35
    active = True
    description = "Checagens por serviço: SMB, SSH, FTP, DNS, bancos/caches expostos, RDP..."
    optional_tools = ("nmap", "enum4linux-ng", "ssh-audit")
    profiles = ("normal", "full")

    def run(self, ctx: Context) -> None:
        results: dict = {}
        for host in list(ctx.hosts):
            ports = ctx.open_ports(host)
            if not ports:
                continue
            ip = ctx.hosts[host]["ips"][0]
            hres = results.setdefault(host, {})
            for port, svc in ports.items():
                key = _svc_key(port, svc)
                handler = getattr(self, f"_check_{key.replace('-', '_')}", None)
                try:
                    if handler:
                        hres[port] = handler(ctx, host, ip, port, svc) or {}
                except Exception as e:  # um serviço com erro não derruba o módulo
                    self.log.debug("%s:%s %s falhou: %s", host, port, key, e)
            if have("nmap"):
                self._nse(ctx, host, ip, ports, hres)
        ctx.data[self.name] = results

    # ---------------- NSE ----------------
    def _nse(self, ctx, host, ip, ports, hres):
        scripts, plist = set(), []
        for port, svc in ports.items():
            s = NSE_BY_SERVICE.get(_svc_key(port, svc))
            if s:
                scripts.update(s)
                plist.append(str(port))
        if not scripts:
            return
        r = run_tool(["nmap", "-Pn", "-sV", "-p", ",".join(plist), "--script", ",".join(sorted(scripts)),
                      "--script-args", "safe=1", "-oX", "-", ip], timeout=900)
        ctx.workspace.save_raw(self.name, f"nse_{ip}.xml", r.stdout)
        for port, entry in parse_nmap_xml(r.stdout).get(ip, {}).items():
            for sid, out in (entry.get("scripts") or {}).items():
                first = next((l.strip() for l in (out or "").splitlines() if l.strip()), "")
                if first:
                    result(self.log, "%s:%s %s: %s", host, port, sid, first[:140])
            if entry.get("scripts"):
                hres.setdefault(port, {})["nse"] = entry["scripts"]
                out = " ".join(entry["scripts"].values()).lower()
                if "message signing" in out and ("disabled" in out or "not required" in out):
                    ctx.add_finding(title="Assinatura SMB não exigida", severity="medium", host=host,
                                    port=port, module=self.name,
                                    detail="Permite ataques de relay NTLM.",
                                    references=["https://learn.microsoft.com/windows-server/storage/file-server/smb-signing"])
                if "smbv1" in out or "nt lm 0.12" in out:
                    ctx.add_finding(title="SMBv1 habilitado", severity="high", host=host, port=port,
                                    module=self.name)

    # ---------------- checagens nativas ----------------
    def _check_ftp(self, ctx, host, ip, port, svc):
        try:
            ftp = ftplib.FTP()
            ftp.connect(ip, port, timeout=10)
            banner = ftp.getwelcome()
            result(self.log, "FTP %s:%s banner: %s", host, port, banner[:100])
            try:
                ftp.login("anonymous", "anonymous@example.com")
                listing = ftp.nlst()[:50]
                ctx.add_finding(title="FTP com login anônimo", severity="medium", host=host, port=port,
                                module=self.name, detail=f"{len(listing)} entradas na raiz")
                return {"banner": banner, "anonymous": True, "listing": listing}
            except ftplib.error_perm:
                return {"banner": banner, "anonymous": False}
            finally:
                try:
                    ftp.quit()
                except Exception:
                    pass
        except (OSError, ftplib.Error) as e:
            return {"error": str(e)}

    def _check_ssh(self, ctx, host, ip, port, svc):
        out = {"banner": svc.get("banner") or f"{svc.get('product','')} {svc.get('version','')}".strip()}
        if have("ssh-audit"):
            def sa(line):
                if "[fail]" in line or "[warn]" in line:
                    result(self.log, "ssh-audit %s:%s %s", host, port, re.sub(r"\s+", " ", line.strip())[:160])
            r = run_tool(["ssh-audit", "-n", "-p", str(port), ip], timeout=120, on_line=sa)
            ctx.workspace.save_raw(self.name, f"ssh-audit_{ip}_{port}.txt", r.stdout)
            out["ssh_audit"] = "ver raw/service_enum"
        return out

    def _check_domain(self, ctx, host, ip, port, svc):
        from c4duceus.modules.recon_passive import ZoneTransferCheck
        doms = ctx.scope.domains
        res = {}
        for d in doms:
            # testa AXFR diretamente contra este servidor DNS em escopo
            try:
                import dns.query, dns.zone
                z = dns.zone.from_xfr(dns.query.xfr(ip, d, lifetime=10))
                names = [str(n) for n in z.nodes.keys()][:200]
                res[d] = names
                ctx.add_finding(title=f"Transferência de zona (AXFR) permitida para {d}", severity="high",
                                host=host, port=port, module=self.name, detail=f"{len(names)} registros")
            except Exception:
                continue
        return {"axfr": res}

    def _check_microsoft_ds(self, ctx, host, ip, port, svc):
        if have("enum4linux-ng"):
            def e4(line):
                if line.lstrip().startswith("[+]"):
                    result(self.log, "enum4linux-ng %s: %s", host, line.strip()[4:][:160])
            r = run_tool(["enum4linux-ng", "-A", ip], timeout=600, on_line=e4)
            ctx.workspace.save_raw(self.name, f"enum4linux-ng_{ip}.txt", r.stdout)
            return {"enum4linux_ng": "ver raw/service_enum"}
        return {}

    def _check_redis(self, ctx, host, ip, port, svc):
        resp = _tcp_exchange(ip, port, b"INFO server\r\n")
        if resp.startswith("$") and "redis_version" in resp:
            ver = next((l.split(":", 1)[1] for l in resp.splitlines() if l.startswith("redis_version")), "")
            ctx.add_finding(title="Redis acessível sem autenticação", severity="high", host=host, port=port,
                            module=self.name, detail=f"redis_version={ver}")
            return {"unauthenticated": True, "version": ver}
        return {"unauthenticated": False, "response": resp[:100]}

    def _check_memcache(self, ctx, host, ip, port, svc):
        resp = _tcp_exchange(ip, port, b"version\r\n")
        if resp.startswith("VERSION"):
            ctx.add_finding(title="Memcached exposto sem autenticação", severity="medium", host=host,
                            port=port, module=self.name, detail=resp.strip())
            return {"unauthenticated": True, "version": resp.strip()}
        return {}

    def _check_mongodb(self, ctx, host, ip, port, svc):
        try:
            import pymongo  # opcional
        except ImportError:
            return {"note": "instale pymongo para checar acesso sem autenticação"}
        try:
            c = pymongo.MongoClient(ip, port, serverSelectionTimeoutMS=5000)
            dbs = c.list_database_names()
            ctx.add_finding(title="MongoDB acessível sem autenticação", severity="high", host=host, port=port,
                            module=self.name, detail=f"bancos: {', '.join(dbs[:10])}")
            return {"unauthenticated": True, "databases": dbs}
        except Exception as e:
            return {"unauthenticated": False, "error": str(e)[:200]}

    def _check_elasticsearch(self, ctx, host, ip, port, svc):
        try:
            r = requests.get(f"http://{ip}:{port}/", timeout=8)
            if r.ok and "cluster_name" in r.text:
                ctx.add_finding(title="Elasticsearch acessível sem autenticação", severity="high", host=host,
                                port=port, module=self.name, detail=r.json().get("version", {}).get("number", ""))
                return {"unauthenticated": True}
        except (requests.RequestException, ValueError):
            pass
        return {}

    def _check_docker(self, ctx, host, ip, port, svc):
        try:
            r = requests.get(f"http://{ip}:{port}/version", timeout=8)
            if r.ok and "ApiVersion" in r.text:
                ctx.add_finding(title="API do Docker exposta sem autenticação", severity="critical", host=host,
                                port=port, module=self.name, detail=r.text[:200])
                return {"unauthenticated": True}
        except requests.RequestException:
            pass
        return {}



def _tcp_exchange(ip, port, payload, timeout=6) -> str:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(payload)
            return s.recv(4096).decode(errors="replace")
    except OSError:
        return ""
