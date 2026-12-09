"""Geração de relatórios: JSON (máquina), Markdown e HTML (leitura humana)."""
from __future__ import annotations

import html
import json
from pathlib import Path

from c4duceus.core.context import Context

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_COLOR = {"critical": "#7b1fa2", "high": "#c62828", "medium": "#ef6c00", "low": "#f9a825", "info": "#546e7a"}


def _sorted_findings(ctx: Context):
    return sorted(ctx.findings, key=lambda f: (SEV_ORDER.index(f.severity) if f.severity in SEV_ORDER else 9,
                                               f.host, f.port or 0))


def write_json(ctx: Context, path: Path) -> Path:
    path.write_text(json.dumps(ctx.to_dict(), indent=2, default=str, ensure_ascii=False), encoding="utf-8")
    return path


def write_markdown(ctx: Context, path: Path) -> Path:
    L = [f"# Relatório C4duceus: {ctx.target}", "",
         f"- Início: {ctx.started_at}", f"- Perfil: {ctx.options.get('profile')}"]
    eng = ctx.scope.engagement or {}
    if eng:
        L.append(f"- Engajamento: {eng.get('client', '')} / {eng.get('reference', '')} "
                 f"(autorizado por {eng.get('authorized_by', 'n/d')})")
    counts = {s: sum(1 for f in ctx.findings if f.severity == s) for s in SEV_ORDER}
    L += ["", "## Resumo", "", "| Severidade | Qtde |", "|---|---|"]
    L += [f"| {s} | {counts[s]} |" for s in SEV_ORDER]
    L += ["", "## Hosts e portas", ""]
    for host, h in sorted(ctx.hosts.items()):
        ports = ctx.open_ports(host)
        L.append(f"### {host} ({', '.join(h['ips'])}) {'ativo' if h.get('alive') else ''}")
        if ports:
            L += ["", "| Porta | Serviço | Produto | Versão |", "|---|---|---|---|"]
            for p, s in sorted(ports.items()):
                L.append(f"| {p}/{s.get('protocol', 'tcp')} | {s.get('service', '')} | "
                         f"{s.get('product', '')} | {s.get('version', '')} |")
        L.append("")
    techs = ctx.data.get("fingerprint") or {}
    if techs:
        L += ["## Tecnologias", ""]
        for host, items in techs.items():
            L.append(f"- **{host}**: " + ", ".join(sorted({f"{t['name']} {t['version']}".strip() for t in items})))
        L.append("")
    L += ["## Achados", ""]
    for f in _sorted_findings(ctx):
        where = f"{f.host}:{f.port}" if f.port else f.host
        L.append(f"### [{f.severity.upper()}] {f.title} ({where})")
        if f.detail:
            L.append(f"\n{f.detail}")
        for r in f.references:
            L.append(f"- {r}")
        L.append("")
    status = ctx.module_status
    L += ["## Execução dos módulos", "", "| Módulo | Status | Duração (s) | Ferramentas |", "|---|---|---|---|"]
    for m, s in status.items():
        tools = ", ".join(f"{t}{'' if ok else ' (ausente)'}" for t, ok in s.get("tools", {}).items())
        L.append(f"| {m} | {s['status']} | {s.get('seconds', '')} | {tools} |")
    L += ["", "---", "_Gerado por C4duceus. Use somente em sistemas com autorização por escrito._"]
    path.write_text("\n".join(L), encoding="utf-8")
    return path


def write_html(ctx: Context, path: Path) -> Path:
    e = html.escape
    counts = {s: sum(1 for f in ctx.findings if f.severity == s) for s in SEV_ORDER}
    cards = "".join(f'<div class="c" style="border-color:{SEV_COLOR[s]}"><b>{counts[s]}</b><span>{s}</span></div>'
                    for s in SEV_ORDER)
    rows = ""
    for host, h in sorted(ctx.hosts.items()):
        for p, s in sorted(ctx.open_ports(host).items()):
            rows += (f"<tr><td>{e(host)}</td><td>{e(', '.join(h['ips']))}</td><td>{p}</td>"
                     f"<td>{e(s.get('service', ''))}</td><td>{e(s.get('product', ''))} {e(s.get('version', ''))}</td></tr>")
    finds = ""
    for f in _sorted_findings(ctx):
        refs = "".join(f'<li><a href="{e(r)}">{e(r)}</a></li>' for r in f.references)
        finds += (f'<details><summary><span class="s" style="background:{SEV_COLOR.get(f.severity, "#999")}">'
                  f'{e(f.severity)}</span> {e(f.title)} <small>{e(f.host)}{":" + str(f.port) if f.port else ""}'
                  f'</small></summary><p>{e(f.detail)}</p><ul>{refs}</ul></details>')
    doc = f"""<!DOCTYPE html><html lang="pt-br"><head><meta charset="utf-8">
<title>C4duceus: {e(ctx.target)}</title><style>
body{{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#222}}
.cards{{display:flex;gap:.8rem}}.c{{border-left:6px solid;padding:.6rem 1rem;background:#f6f6f6;min-width:90px}}
.c b{{font-size:1.6rem;display:block}}table{{border-collapse:collapse;width:100%}}
td,th{{border-bottom:1px solid #ddd;padding:.35rem;text-align:left;font-size:.9rem}}
details{{border:1px solid #ddd;margin:.4rem 0;padding:.5rem;border-radius:4px}}
.s{{color:#fff;padding:.1rem .45rem;border-radius:3px;font-size:.8rem;text-transform:uppercase}}
footer{{margin-top:2rem;color:#777;font-size:.8rem}}</style></head><body>
<h1>Relatório C4duceus: {e(ctx.target)}</h1><p>Início {e(ctx.started_at)} · perfil {e(str(ctx.options.get('profile')))}</p>
<div class="cards">{cards}</div><h2>Portas abertas</h2>
<table><tr><th>Host</th><th>IP</th><th>Porta</th><th>Serviço</th><th>Produto/versão</th></tr>{rows}</table>
<h2>Achados ({len(ctx.findings)})</h2>{finds}
<footer>Gerado por C4duceus. Correlação de CVEs é baseada em versão anunciada e precisa de validação manual.
Use somente em sistemas com autorização por escrito.</footer></body></html>"""
    path.write_text(doc, encoding="utf-8")
    return path


def write_all(ctx: Context) -> dict[str, Path]:
    d = ctx.workspace.reports
    return {"json": write_json(ctx, d / "report.json"),
            "markdown": write_markdown(ctx, d / "report.md"),
            "html": write_html(ctx, d / "report.html")}
