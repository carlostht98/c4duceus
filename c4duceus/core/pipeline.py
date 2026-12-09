"""Orquestrador: executa os módulos em ordem, isola falhas e persiste o estado."""
from __future__ import annotations

import time

from c4duceus.core.context import Context
from c4duceus.core.logger import get_logger, phase_banner, sev_counts_line, summary_table
from c4duceus.modules import get_modules

log = get_logger("c4duceus.pipeline")
SEV = ("critical", "high", "medium", "low", "info")


def run_pipeline(ctx: Context) -> Context:
    modules = get_modules(ctx.options.get("plugins_dir"))
    for m in modules:
        if not m.should_run(ctx):
            ctx.module_status[m.name] = {"status": "skipped"}
            continue
        tools = m.available_tools()
        missing = [t for t, ok in tools.items() if not ok]
        phase_banner(m.phase, m.name, m.description, missing)
        n_find, n_hosts = len(ctx.findings), len(ctx.hosts)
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
        dt = round(time.monotonic() - t0, 1)
        ctx.module_status[m.name] = {"status": status, "seconds": dt, "tools": tools}
        # resumo curto da fase
        extra = []
        if len(ctx.hosts) > n_hosts:
            extra.append(f"+{len(ctx.hosts) - n_hosts} hosts")
        if len(ctx.findings) > n_find:
            extra.append(f"+{len(ctx.findings) - n_find} achados")
        log.info("fim de %s em %ss%s", m.name, dt, f" ({', '.join(extra)})" if extra else "")
        ctx.workspace.save_state(ctx.to_dict())

    _final_summary(ctx)
    return ctx


def _final_summary(ctx: Context) -> None:
    counts = {s: sum(1 for f in ctx.findings if f.severity == s) for s in SEV}
    n_ports = sum(len(ctx.open_ports(h)) for h in ctx.hosts)
    web = len(ctx.data.get("http_enum") or {})
    rows = [
        ("Alvo(s)", ctx.target),
        ("Hosts em escopo", str(len(ctx.hosts))),
        ("Hosts ativos", str(sum(1 for h in ctx.hosts.values() if h.get("alive")))),
        ("Portas abertas", str(n_ports)),
        ("Serviços web", str(web)),
        ("Tecnologias", str(sum(len(v) for v in (ctx.data.get("fingerprint") or {}).values()))),
        ("Achados", f"{len(ctx.findings)}  ({sev_counts_line(counts)})"),
    ]
    summary_table(rows, "═══ RESUMO DA EXECUÇÃO ═══")
