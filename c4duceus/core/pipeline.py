"""Orquestrador: executa os módulos em ordem, isola falhas e persiste o estado."""
from __future__ import annotations

import time

from c4duceus.core.context import Context
from c4duceus.core.logger import get_logger
from c4duceus.modules import get_modules

log = get_logger("c4duceus.pipeline")


def run_pipeline(ctx: Context) -> Context:
    modules = get_modules(ctx.options.get("plugins_dir"))
    for m in modules:
        if not m.should_run(ctx):
            ctx.module_status[m.name] = {"status": "skipped"}
            continue
        tools = m.available_tools()
        missing = [t for t, ok in tools.items() if not ok]
        log.info("== [%s] %s%s", m.phase, m.name,
                 f" (ferramentas ausentes: {', '.join(missing)})" if missing else "")
        t0 = time.monotonic()
        try:
            m.run(ctx)
            status = "ok"
        except KeyboardInterrupt:
            ctx.module_status[m.name] = {"status": "interrupted", "tools": tools}
            ctx.workspace.save_state(ctx.to_dict())
            raise
        except Exception as e:  # um módulo nunca derruba a execução inteira
            log.exception("módulo %s falhou: %s", m.name, e)
            status = f"error: {e}"
        ctx.module_status[m.name] = {"status": status, "seconds": round(time.monotonic() - t0, 1),
                                     "tools": tools}
        ctx.workspace.save_state(ctx.to_dict())
    return ctx
