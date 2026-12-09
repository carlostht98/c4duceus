"""Fase final de scripts de vulnerabilidade do nmap (categoria 'vuln' + vulners).

É a ÚLTIMA fase do pipeline de propósito: os scripts 'vuln' do nmap são lentos, então
rodam só no fim, quando todo o resto do relatório já foi coletado e salvo. Assim o fluxo
rápido não é prejudicado. Reexamina apenas as portas abertas já encontradas (não varre
tudo de novo) e transforma as CVEs achadas em achados, casando com as CVEs das demais fases.

Desative com --remove nmap_vuln (ou --no-nmap-vuln) se quiser pular essa etapa."""
from __future__ import annotations

import re

from c4duceus.core.context import Context
from c4duceus.core.logger import result
from c4duceus.core.runner import have, run_tool
from c4duceus.modules.base import Module
from c4duceus.modules.portscan import parse_nmap_xml

CVE_RX = re.compile(r"(CVE-\d{4}-\d+)(?:\s+([\d.]+))?")


class NmapVuln(Module):
    name = "nmap_vuln"
    phase = "analysis"
    order = 62   # depois de cve_correlate (60), antes de hooks (90) — última fase pesada
    active = True
    description = "Scripts de vulnerabilidade do nmap (categoria vuln) nas portas abertas"
    optional_tools = ("nmap",)
    profiles = ("normal", "full")

    def should_run(self, ctx: Context) -> bool:
        if ctx.options.get("no_nmap_vuln"):
            return False
        return super().should_run(ctx)

    def run(self, ctx: Context) -> None:
        if not have("nmap"):
            self.log.info("nmap ausente; pulando scripts de vulnerabilidade")
            return
        # agrupa portas abertas por IP (reexamina só o que já está aberto)
        ip_ports: dict[str, set[int]] = {}
        ip_host: dict[str, str] = {}
        for host, h in ctx.hosts.items():
            open_ports = ctx.open_ports(host)
            if not open_ports:
                continue
            for ip in h.get("ips", [])[:1]:
                ip_ports.setdefault(ip, set()).update(open_ports)
                ip_host[ip] = host
        if not ip_ports:
            self.log.info("nenhuma porta aberta para os scripts de vulnerabilidade")
            return

        self.log.info("fase final: scripts 'vuln' do nmap (pode demorar; o resto do relatório já está pronto)")
        total = 0
        for ip, ports in ip_ports.items():
            total += self._scan(ctx, ip, ip_host.get(ip, ip), sorted(ports))
        ctx.data[self.name] = {"cve_findings": total}

    def _scan(self, ctx, ip, host, ports):
        xml_path = ctx.workspace.raw_path(self.name, f"nmapvuln_{ip}.xml")
        cmd = ["nmap", "-Pn", "-sV", "-T4", "-p", ",".join(map(str, ports)),
               "--script", "vuln,vulners", "--script-args", "mincvss=0.0",
               "--host-timeout", ctx.opt("nmap_vuln_host_timeout", "1200s"),
               "-oX", str(xml_path), ip]
        self.log.info("nmap vuln em %s (%d portas)", ip, len(ports))
        r = run_tool(cmd, timeout=ctx.opt("nmap_vuln_timeout", 2400), on_line=self._line(ip))
        ctx.workspace.save_raw(self.name, f"nmapvuln_{ip}.txt", r.stdout)
        xml = xml_path.read_text(encoding="utf-8", errors="replace") if xml_path.exists() else ""
        found = 0
        for port, svc in parse_nmap_xml(xml).get(ip, {}).items():
            for sid, out in (svc.get("scripts") or {}).items():
                cves = {}
                for m in CVE_RX.finditer(out or ""):
                    cves[m.group(1)] = max(cves.get(m.group(1), 0.0), float(m.group(2) or 0))
                # achados sem CVE mas com indício de vulnerabilidade
                state = "VULNERABLE" in (out or "")
                if not cves and not state:
                    continue
                prod = f"{svc.get('product', '')} {svc.get('version', '')}".strip() or svc.get("service", "")
                top = sorted(cves.items(), key=lambda kv: kv[1], reverse=True)
                worst = top[0][1] if top else 0
                sev = ("critical" if worst >= 9 else "high" if worst >= 7 else "medium" if worst >= 4
                       else "high" if state and not cves else "low")
                title = (f"{prod or 'serviço'}: {len(cves)} CVE(s) pelo nmap (script {sid})" if cves
                         else f"nmap {sid}: possível vulnerabilidade em {prod or svc.get('service','')}")
                detail = ("; ".join(f"{c} (CVSS {v})" for c, v in top[:10]) if cves
                          else (out or "")[:400].strip())
                result(self.log, "nmap vuln %s:%s %s -> %s", host, port, sid,
                       f"{len(cves)} CVEs (máx {worst})" if cves else "VULNERABLE")
                ctx.add_finding(title=title, severity=sev, host=host, port=port, module=self.name,
                                detail=detail + (". Correlação por versão: validar." if cves else ""),
                                poc=f"nmap -sV -p{port} --script {sid} {ip}",
                                references=[f"https://nvd.nist.gov/vuln/detail/{c}" for c, _ in top[:6]])
                found += 1
        return found

    def _line(self, ip):
        def cb(line):
            if "VULNERABLE" in line or re.search(r"CVE-\d{4}-\d+", line):
                result(self.log, "%s  %s", ip, line.strip()[:160])
        return cb
