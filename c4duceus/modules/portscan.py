"""Fase 3 - Varredura de portas e detecção de serviços/versões.

Usa nmap (-sV) quando disponível e interpreta o XML. Com o perfil 'full' e masscan
instalado, faz descoberta rápida de todas as portas e depois -sV só nas abertas.
Sem nmap, recorre a um TCP connect scan em Python com captura de banner."""
from __future__ import annotations

import socket
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

from c4duceus.core.context import Context
import re

from c4duceus.core.logger import result
from c4duceus.core.runner import have, run_tool
from c4duceus.modules.base import Module

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 636,
             993, 995, 1433, 1521, 2049, 2375, 3000, 3306, 3389, 5000, 5432, 5900, 5985, 6379,
             8000, 8008, 8080, 8443, 8888, 9000, 9200, 11211, 27017]
PROFILE_ARGS = {"quick": ["--top-ports", "100"], "normal": ["--top-ports", "1000"], "full": ["-p-"]}
GUESS = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3",
         139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https", 445: "microsoft-ds",
         1433: "ms-sql-s", 3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql",
         5900: "vnc", 6379: "redis", 8080: "http-proxy", 8443: "https-alt", 9200: "http",
         11211: "memcache", 27017: "mongodb"}


class PortScan(Module):
    name = "portscan"
    phase = "scan"
    order = 30
    active = True
    description = "Varredura de portas TCP e detecção de versão (nmap/masscan/fallback)"
    optional_tools = ("nmap", "masscan")

    def run(self, ctx: Context) -> None:
        ip_to_hosts: dict[str, list[str]] = {}
        for host, h in ctx.hosts.items():
            if h.get("alive") is False:
                continue
            for ip in h["ips"][:1]:   # varre o primeiro IP de cada nome
                ip_to_hosts.setdefault(ip, []).append(host)
        if not ip_to_hosts:
            self.log.warning("nenhum host ativo para varrer")
            return

        profile = ctx.options.get("profile", "normal")
        results: dict[str, dict] = {}
        if have("nmap"):
            ports_hint = None
            if profile == "full" and have("masscan") and ctx.options.get("use_masscan"):
                ports_hint = self._masscan(ctx, list(ip_to_hosts))
            for ip in ip_to_hosts:
                results[ip] = self._nmap(ctx, ip, profile, ports_hint.get(ip) if ports_hint else None)
        else:
            self.log.warning("nmap ausente: fallback TCP connect em %d portas comuns", len(TOP_PORTS))
            for ip in ip_to_hosts:
                results[ip] = self._connect_scan(ctx, ip)

        total = 0
        for ip, ports in results.items():
            for host in ip_to_hosts[ip]:
                ctx.hosts[host]["ports"] = ports
                if any(p["state"] == "open" for p in ports.values()):
                    ctx.hosts[host]["alive"] = True
            total += sum(1 for p in ports.values() if p["state"] == "open")
        self.log.info("%d portas abertas em %d IPs", total, len(results))

    # ------------------------------------------------------------------
    def _nmap(self, ctx, ip, profile, ports=None):
        xml_path = ctx.workspace.raw_path(self.name, f"nmap_{ip}.xml")
        intensity = "7" if profile == "normal" else "9"
        # detecção de versão mais agressiva para evitar "tcpwrapped": intensidade alta e banner
        cmd = ["nmap", "-Pn", "-sV", "--version-intensity", intensity, "-T4", "--open",
               "--max-retries", "2", "-oX", str(xml_path)]
        if ports:
            cmd += ["-p", ",".join(map(str, sorted(ports)))]
        else:
            cmd += PROFILE_ARGS.get(profile, PROFILE_ARGS["normal"])
        if profile != "quick":
            # 'vulners' é rápido (baseado na versão); a categoria pesada 'vuln' vai para a
            # fase final nmap_vuln, para não atrasar o fluxo principal.
            cmd += ["--script", "default,banner,vulners", "--script-args", "mincvss=0.0"]
        cmd.append(ip)
        self.log.info("nmap em %s (%s)", ip, "portas do masscan" if ports else profile)
        r = run_tool(cmd, timeout=ctx.options.get("scan_timeout", 3600), on_line=self._nmap_line(ip))
        ctx.workspace.save_raw(self.name, f"nmap_{ip}.txt", r.stdout)
        xml = xml_path.read_text(encoding="utf-8", errors="replace") if xml_path.exists() else ""
        ports = parse_nmap_xml(xml).get(ip, {})
        ports = self._rescan_tcpwrapped(ctx, ip, ports)
        self._vuln_findings(ctx, ip, ports)
        return ports

    def _rescan_tcpwrapped(self, ctx, ip, ports):
        """Segunda passada direcionada nas portas que vieram como tcpwrapped/unknown, com
        detecção de versão no máximo e todas as sondas (--version-all), para identificar o serviço real."""
        suspect = [p for p, s in ports.items()
                   if s.get("state") == "open" and (s.get("service") in ("tcpwrapped", "unknown", "") or not s.get("product"))]
        if not suspect:
            return ports
        self.log.info("reexaminando %d porta(s) sem identificação clara em %s", len(suspect), ip)
        xml_path = ctx.workspace.raw_path(self.name, f"nmap_{ip}_rescan.xml")
        cmd = ["nmap", "-Pn", "-sV", "--version-all", "--version-intensity", "9", "-T4",
               "-p", ",".join(map(str, sorted(suspect))), "--script", "banner",
               "--host-timeout", "300s", "-oX", str(xml_path), ip]
        r = run_tool(cmd, timeout=ctx.options.get("scan_timeout", 1200), on_line=self._nmap_line(ip))
        ctx.workspace.save_raw(self.name, f"nmap_{ip}_rescan.txt", r.stdout)
        xml = xml_path.read_text(encoding="utf-8", errors="replace") if xml_path.exists() else ""
        rescanned = parse_nmap_xml(xml).get(ip, {})
        for p, s in rescanned.items():
            # mantém o melhor resultado (o que trouxe serviço/produto real)
            if s.get("state") == "open" and s.get("service") not in ("tcpwrapped", ""):
                ports[p] = s
        return ports

    def _vuln_findings(self, ctx, ip, ports):
        host = next((h for h, d in ctx.hosts.items() if ip in d.get("ips", [])), ip)
        cve_rx = re.compile(r"(CVE-\d{4}-\d+)\s+([\d.]+)")
        for port, svc in ports.items():
            for sid, out in (svc.get("scripts") or {}).items():
                if sid not in ("vulners", "vuln") and "vuln" not in sid:
                    continue
                cves = {}
                for m in cve_rx.finditer(out or ""):
                    cves[m.group(1)] = max(cves.get(m.group(1), 0.0), float(m.group(2)))
                if not cves:
                    continue
                top = sorted(cves.items(), key=lambda kv: kv[1], reverse=True)
                worst = top[0][1]
                sev = "critical" if worst >= 9 else "high" if worst >= 7 else "medium" if worst >= 4 else "low"
                prod = f"{svc.get('product', '')} {svc.get('version', '')}".strip() or svc.get("service", "")
                result(self.log, "nmap vulners %s:%s %s -> %d CVEs (máx CVSS %.1f)", host, port, prod, len(cves), worst)
                ctx.add_finding(title=f"{prod or 'serviço'}: {len(cves)} CVE(s) pelo nmap (vulners)",
                                severity=sev, host=host, port=port, module=self.name,
                                detail="; ".join(f"{c} (CVSS {v})" for c, v in top[:8]) + ". Correlação por versão: validar.",
                                references=[f"https://nvd.nist.gov/vuln/detail/{c}" for c, _ in top[:6]])

    def _nmap_line(self, ip):
        rx = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$")

        def cb(line):
            m = rx.match(line)
            if m:
                port, proto, svc, ver = m.groups()
                result(self.log, "%s  %s/%s  %-14s %s", ip, port, proto, svc, ver.strip())
        return cb

    def _masscan(self, ctx, ips):
        rate = str(ctx.options.get("masscan_rate", 1000))
        def cb(line):
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "open":
                result(self.log, "masscan: %s  %s/%s", parts[3], parts[2], parts[1])
        r = run_tool(["masscan", "-p1-65535", "--rate", rate, "-oL", "-", *ips], timeout=3600, on_line=cb)
        ctx.workspace.save_raw(self.name, "masscan.txt", r.stdout)
        found: dict[str, set[int]] = {}
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "open":
                found.setdefault(parts[3], set()).add(int(parts[2]))
        return found

    def _connect_scan(self, ctx, ip):
        def probe(port):
            try:
                with socket.create_connection((ip, port), timeout=2) as s:
                    s.settimeout(2)
                    banner = ""
                    try:
                        banner = s.recv(256).decode(errors="replace").strip()
                    except OSError:
                        pass
                    return port, banner
            except OSError:
                return None
        ports = {}
        with ThreadPoolExecutor(max_workers=ctx.options.get("threads", 32)) as ex:
            for res in ex.map(probe, TOP_PORTS):
                if res:
                    port, banner = res
                    result(self.log, "%s  %s/tcp  %-14s %s", ip, port, GUESS.get(port, "?"), banner[:60])
                    ports[port] = {"state": "open", "protocol": "tcp", "service": GUESS.get(port, ""),
                                   "product": "", "version": "", "banner": banner, "cpe": [],
                                   "tunnel": "ssl" if port in (443, 8443, 993, 995, 465) else ""}
        return ports


def parse_nmap_xml(xml_text: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if not xml_text.strip():
        return out
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for h in root.findall("host"):
        addr = h.find("address[@addrtype='ipv4']")
        if addr is None:
            addr = h.find("address")
        if addr is None:
            continue
        ports = {}
        for p in h.findall("ports/port"):
            state = p.find("state")
            svc = p.find("service")
            entry = {
                "state": state.get("state") if state is not None else "unknown",
                "protocol": p.get("protocol"),
                "service": svc.get("name", "") if svc is not None else "",
                "product": svc.get("product", "") if svc is not None else "",
                "version": svc.get("version", "") if svc is not None else "",
                "extrainfo": svc.get("extrainfo", "") if svc is not None else "",
                "tunnel": svc.get("tunnel", "") if svc is not None else "",
                "cpe": [c.text for c in svc.findall("cpe")] if svc is not None else [],
                "scripts": {s.get("id"): s.get("output") for s in p.findall("script")},
            }
            ports[int(p.get("portid"))] = entry
        out[addr.get("addr")] = ports
    return out
