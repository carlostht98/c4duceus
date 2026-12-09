"""Contexto compartilhado entre os módulos de uma execução."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from c4duceus.core.logger import finding, get_logger, result
from c4duceus.core.scope import Scope
from c4duceus.core.workspace import Workspace

_log = get_logger("c4duceus.results")


@dataclass
class Finding:
    title: str
    severity: str           # info | low | medium | high | critical
    host: str
    module: str
    detail: str = ""
    port: int | None = None
    references: list[str] = field(default_factory=list)
    poc: str = ""   # prova de conceito: como reproduzir (URL+payload, request, etc.)

    def to_dict(self):
        return self.__dict__.copy()


@dataclass
class Context:
    target: str
    scope: Scope
    workspace: Workspace
    options: dict = field(default_factory=dict)
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    # dados acumulados pelos módulos
    hosts: dict = field(default_factory=dict)        # host -> {"ips": [...], "alive": bool, "ports": {port: {...}}}
    data: dict = field(default_factory=dict)         # módulo -> dados livres
    findings: list[Finding] = field(default_factory=list)
    module_status: dict = field(default_factory=dict)

    def opt(self, key: str, default=None):
        """Como options.get, mas trata None como ausente (uma flag opcional não passada
        chega como None e não deve sobrescrever o default do módulo)."""
        v = self.options.get(key)
        return default if v is None else v

    def add_host(self, host: str, ips: list[str] | None = None, source: str = "") -> bool:
        """Adiciona host somente se estiver no escopo. Retorna True se adicionado."""
        if not self.scope.host_in_scope(host, ips):
            return False
        if host not in self.hosts and source not in ("target", "scope"):
            result(_log, "host em escopo: %s (%s) via %s", host, ", ".join(ips or []) or "sem IP", source)
        h = self.hosts.setdefault(host, {"ips": [], "alive": None, "ports": {}, "sources": []})
        for ip in ips or []:
            if ip not in h["ips"]:
                h["ips"].append(ip)
        if source and source not in h["sources"]:
            h["sources"].append(source)
        return True

    def add_finding(self, **kw) -> None:
        f = Finding(**kw)
        self.findings.append(f)
        where = f"{f.host}:{f.port}" if f.port else f.host
        finding(_log, f.severity, "%-8s %s  (%s)", f.severity.upper(), f.title, where)

    def open_ports(self, host: str) -> dict:
        return {int(p): v for p, v in self.hosts.get(host, {}).get("ports", {}).items()
                if v.get("state") == "open"}

    def web_services(self):
        """Gera (host, port, scheme) para cada serviço HTTP(S) aberto."""
        for host in self.hosts:
            for port, svc in self.open_ports(host).items():
                name = (svc.get("service") or "").lower()
                tunnel = (svc.get("tunnel") or "").lower()
                if "http" in name or port in (80, 443, 8000, 8008, 8080, 8443, 8888):
                    https = "https" in name or tunnel == "ssl" or port in (443, 8443)
                    yield host, port, "https" if https else "http"

    def to_dict(self):
        return {
            "target": self.target,
            "started_at": self.started_at,
            "options": {k: v for k, v in self.options.items() if k != "scope_obj"},
            "engagement": self.scope.engagement,
            "hosts": self.hosts,
            "data": self.data,
            "findings": [f.to_dict() for f in self.findings],
            "module_status": self.module_status,
        }
