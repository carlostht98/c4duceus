"""Registro de módulos. Para adicionar um módulo novo, crie uma subclasse de Module
num arquivo deste pacote e inclua-a em ALL_MODULES (ou use plugins externos em ./plugins)."""
from __future__ import annotations

import importlib.util
from pathlib import Path

from c4duceus.modules.base import Module
from c4duceus.modules.recon_passive import PassiveRecon
from c4duceus.modules.host_discovery import HostDiscovery
from c4duceus.modules.portscan import PortScan
from c4duceus.modules.http_enum import HttpEnum
from c4duceus.modules.service_enum import ServiceEnum
from c4duceus.modules.web_scan import WebScan
from c4duceus.modules.api_discovery import ApiDiscovery
from c4duceus.modules.sqlmap_scan import SqlmapScan
from c4duceus.modules.nmap_vuln import NmapVuln
from c4duceus.modules.nuclei_scan import NucleiScan
from c4duceus.modules.fingerprint import Fingerprint
from c4duceus.modules.cve_correlate import CveCorrelate
from c4duceus.modules.hooks import UserHooks

ALL_MODULES: list[type[Module]] = [
    PassiveRecon, HostDiscovery, PortScan, ServiceEnum, HttpEnum, ApiDiscovery, WebScan,
    SqlmapScan, Fingerprint, NucleiScan, CveCorrelate, NmapVuln, UserHooks,
]


def load_plugins(plugin_dir: str | Path | None) -> list[type[Module]]:
    """Carrega subclasses de Module de arquivos .py num diretório de plugins do usuário."""
    found: list[type[Module]] = []
    if not plugin_dir or not Path(plugin_dir).is_dir():
        return found
    for f in sorted(Path(plugin_dir).glob("*.py")):
        spec = importlib.util.spec_from_file_location(f"c4duceus_plugin_{f.stem}", f)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for obj in vars(mod).values():
            if isinstance(obj, type) and issubclass(obj, Module) and obj is not Module:
                found.append(obj)
    return found


def get_modules(plugin_dir=None) -> list[Module]:
    classes = ALL_MODULES + load_plugins(plugin_dir)
    return sorted((c() for c in classes), key=lambda m: m.order)
