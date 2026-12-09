"""Controle de escopo e autorização.

O C4duceus só roda contra alvos explicitamente autorizados. Há duas formas:
  1. Arquivo de escopo (YAML) listando domínios/CIDRs/IPs permitidos e excluídos.
  2. Flag --i-have-authorization com confirmação interativa (alvo único).

Todo host/subdomínio descoberto durante a execução é filtrado pelo escopo
antes de ser repassado para fases ativas (varredura/enumeração).
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from pathlib import Path

import yaml

# Limite de segurança contra varreduras em massa sem arquivo de escopo.
MAX_HOSTS_WITHOUT_SCOPE_FILE = 256
MAX_HOSTS_HARD_LIMIT = 65536


class ScopeError(Exception):
    pass


@dataclass
class Scope:
    domains: list[str] = field(default_factory=list)      # inclui subdomínios
    networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    exclude_domains: list[str] = field(default_factory=list)
    exclude_networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    engagement: dict = field(default_factory=dict)
    from_file: bool = False

    # ---------- construção ----------
    @classmethod
    def from_yaml(cls, path: str | Path) -> "Scope":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        if not data.get("authorization", {}).get("confirmed"):
            raise ScopeError(
                "O arquivo de escopo precisa conter 'authorization: {confirmed: true, ...}' "
                "confirmando que você tem autorização por escrito para testar estes alvos.")
        s = cls(engagement=data.get("authorization", {}), from_file=True)
        inc = data.get("in_scope", {}) or {}
        exc = data.get("out_of_scope", {}) or {}
        s.domains = [d.lower().strip(".") for d in inc.get("domains", []) or []]
        s.networks = [ipaddress.ip_network(n, strict=False) for n in inc.get("networks", []) or []]
        s.exclude_domains = [d.lower().strip(".") for d in exc.get("domains", []) or []]
        s.exclude_networks = [ipaddress.ip_network(n, strict=False) for n in exc.get("networks", []) or []]
        s._check_size(MAX_HOSTS_HARD_LIMIT)
        return s

    @classmethod
    def from_cli(cls, targets: list[str], excludes: list[str] | None = None) -> "Scope":
        """Monta o escopo em memória a partir de --host/--exclude (sem arquivo YAML)."""
        s = cls()
        for t in targets:
            kind, value = classify_target(t)
            (s.domains if kind == "domain" else s.networks).append(value)
        for t in excludes or []:
            kind, value = classify_target(t)
            (s.exclude_domains if kind == "domain" else s.exclude_networks).append(value)
        if not s.domains and not s.networks:
            raise ScopeError("nenhum alvo informado")
        s._check_size(MAX_HOSTS_WITHOUT_SCOPE_FILE)
        return s

    @classmethod
    def single_target(cls, target: str) -> "Scope":
        return cls.from_cli([target])

    def contains_target(self, target: str) -> bool:
        """O alvo pedido está inteiramente dentro do escopo (e fora das exclusões)?"""
        kind, value = classify_target(target)
        if kind == "domain":
            return self.host_in_scope(value, resolve(value))
        inside = any(value.subnet_of(n) for n in self.networks if n.version == value.version)
        excluded = any(value.subnet_of(n) for n in self.exclude_networks if n.version == value.version)
        return inside and not excluded

    def _check_size(self, limit: int) -> None:
        total = sum(n.num_addresses for n in self.networks)
        if total > limit:
            raise ScopeError(
                f"Escopo contém {total} endereços (limite {limit}). "
                "Para faixas grandes use um arquivo de escopo; faixas acima do limite rígido "
                "devem ser divididas em engajamentos menores.")

    # ---------- verificação ----------
    def domain_in_scope(self, name: str) -> bool:
        name = name.lower().strip(".")
        if any(name == d or name.endswith("." + d) for d in self.exclude_domains):
            return False
        return any(name == d or name.endswith("." + d) for d in self.domains)

    def ip_in_scope(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if any(addr in n for n in self.exclude_networks):
            return False
        return any(addr in n for n in self.networks)

    def host_in_scope(self, host: str, resolved_ips: list[str] | None = None) -> bool:
        """Um nome está no escopo se o domínio estiver listado. Um IP, se estiver numa rede listada.
        IPs resolvidos de um domínio em escopo que caiam numa rede excluída são rejeitados."""
        kind, _ = classify_target(host)
        if kind == "domain":
            if not self.domain_in_scope(host):
                return False
            for ip in resolved_ips or []:
                if any(ipaddress.ip_address(ip) in n for n in self.exclude_networks):
                    return False
            return True
        return self.ip_in_scope(host)

    def assert_in_scope(self, host: str) -> None:
        if not self.host_in_scope(host):
            raise ScopeError(f"Alvo fora do escopo autorizado: {host}")

    def ip_targets(self) -> list[str]:
        out = []
        for n in self.networks:
            if n.num_addresses == 1:
                out.append(str(n.network_address))
            else:
                out.extend(str(h) for h in n.hosts())
        return [ip for ip in out if self.ip_in_scope(ip)]


def classify_target(target: str):
    t = target.strip().lower()
    for prefix in ("http://", "https://"):
        if t.startswith(prefix):
            t = t[len(prefix):].split("/")[0].split(":")[0]
    try:
        return "network", ipaddress.ip_network(t, strict=False)
    except ValueError:
        pass
    if not t or " " in t or "." not in t:
        raise ScopeError(f"Alvo inválido: {target!r}")
    return "domain", t.strip(".")


def resolve(host: str) -> list[str]:
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
    except socket.gaierror:
        return []
