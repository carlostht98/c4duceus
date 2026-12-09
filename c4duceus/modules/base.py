"""Classe base de módulos. Cada módulo é uma fase/etapa plugável do pipeline."""
from __future__ import annotations

from c4duceus.core.context import Context
from c4duceus.core.logger import get_logger
from c4duceus.core.runner import have


class Module:
    name: str = "base"
    phase: str = "recon"            # recon | discovery | scan | enum | analysis | hooks
    description: str = ""
    order: int = 100                # ordem de execução dentro do pipeline
    active: bool = False            # True = envia tráfego ao alvo
    optional_tools: tuple[str, ...] = ()   # ferramentas externas usadas se presentes
    profiles: tuple[str, ...] = ("quick", "normal", "full")
    pro: bool = False               # reservado para recursos "pro" / extensões

    def __init__(self):
        self.log = get_logger(f"c4duceus.{self.name}")

    def available_tools(self) -> dict[str, bool]:
        return {t: have(t) for t in self.optional_tools}

    def should_run(self, ctx: Context) -> bool:
        if ctx.options.get("profile") not in self.profiles:
            return False
        if self.active and ctx.options.get("passive_only"):
            return False
        only = ctx.options.get("only_modules")
        if only and self.name not in only:
            return False
        if self.name in (ctx.options.get("skip_modules") or []):
            return False
        return True

    def run(self, ctx: Context) -> None:  # pragma: no cover - interface
        raise NotImplementedError
