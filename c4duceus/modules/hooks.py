"""Fase 7 - Hooks do usuário (integração opcional).

O C4duceus NÃO inclui módulos de exploração. Esta fase é o ponto de extensão para
que você integre, dentro do seu engajamento autorizado, as ferramentas que já usa
(validação manual, scanners de vulnerabilidade, plataformas internas, tickets, etc.).

Como funciona: cada executável em ./hooks/ (ou --hooks-dir) é chamado com
    <hook> <caminho_do_state.json>
O hook lê o JSON com hosts/portas/tecnologias/achados e faz o que quiser com ele.
A saída padrão de cada hook é salva em raw/hooks/. Hooks só rodam com --run-hooks."""
from __future__ import annotations

import os
from pathlib import Path

from c4duceus.core.context import Context
from c4duceus.core.runner import run_tool
from c4duceus.modules.base import Module


class UserHooks(Module):
    name = "hooks"
    phase = "hooks"
    order = 90
    description = "Executa scripts do usuário em ./hooks com o resultado da varredura"

    def should_run(self, ctx: Context) -> bool:
        return bool(ctx.options.get("run_hooks")) and super().should_run(ctx)

    def run(self, ctx: Context) -> None:
        hooks_dir = Path(ctx.options.get("hooks_dir") or "hooks")
        if not hooks_dir.is_dir():
            self.log.info("diretório de hooks %s não existe", hooks_dir)
            return
        ctx.workspace.save_state(ctx.to_dict())
        ran = []
        for f in sorted(hooks_dir.iterdir()):
            if f.is_file() and os.access(f, os.X_OK) and not f.name.startswith((".", "_")):
                self.log.info("hook: %s", f.name)
                r = run_tool([str(f.resolve()), str(ctx.workspace.state_file)],
                             timeout=ctx.options.get("hook_timeout", 1800))
                ctx.workspace.save_raw(self.name, f"{f.name}.out", r.stdout + "\n" + r.stderr)
                ran.append({"hook": f.name, "returncode": r.returncode})
        ctx.data[self.name] = ran
