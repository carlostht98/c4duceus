"""Fase 2 - Descoberta de hosts ativos (nmap -sn, ou fallback TCP connect em portas comuns)."""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

from c4duceus.core.context import Context
from c4duceus.core.logger import result
from c4duceus.core.runner import have, run_tool
from c4duceus.modules.base import Module

PROBE_PORTS = (80, 443, 22, 445, 3389, 25, 53, 8080)


class HostDiscovery(Module):
    name = "host_discovery"
    phase = "discovery"
    order = 20
    active = True
    description = "Identifica hosts ativos no escopo"
    optional_tools = ("nmap",)

    def run(self, ctx: Context) -> None:
        targets = {}
        for host, h in ctx.hosts.items():
            for ip in h["ips"]:
                targets.setdefault(ip, []).append(host)
        if not targets:
            self.log.warning("nenhum host em escopo para descobrir")
            return

        if have("nmap"):
            alive = self._nmap(ctx, list(targets))
        else:
            self.log.info("nmap ausente: usando TCP connect em %s", PROBE_PORTS)
            with ThreadPoolExecutor(max_workers=ctx.options.get("threads", 32)) as ex:
                alive = {ip for ip, up in zip(targets, ex.map(self._tcp_alive, targets)) if up}
            for ip in sorted(alive):
                result(self.log, "host ativo: %s", ip)

        for ip, names in targets.items():
            for host in names:
                h = ctx.hosts[host]
                h["alive"] = bool(h.get("alive")) or ip in alive
        n = sum(1 for h in ctx.hosts.values() if h["alive"])
        self.log.info("%d/%d hosts ativos", n, len(ctx.hosts))
        ctx.data[self.name] = {"alive_ips": sorted(alive)}

    def _nmap(self, ctx, ips):
        def cb(line):
            if line.startswith("Host:") and "Status: Up" in line:
                result(self.log, "host ativo: %s", line.split()[1])
        r = run_tool(["nmap", "-sn", "-n", "-oG", "-", *ips], timeout=900, on_line=cb)
        ctx.workspace.save_raw(self.name, "nmap_sn.gnmap", r.stdout)
        alive = {l.split()[1] for l in r.stdout.splitlines() if l.startswith("Host:") and "Status: Up" in l}
        # hosts que bloqueiam ICMP: considerar ativos se nmap não confirmou (fase de portas decide)
        return alive or set(ips)

    @staticmethod
    def _tcp_alive(ip, timeout=1.5):
        for port in PROBE_PORTS:
            try:
                with socket.create_connection((ip, port), timeout=timeout):
                    return True
            except ConnectionRefusedError:
                return True     # RST = host está vivo
            except OSError:
                continue
        return False
