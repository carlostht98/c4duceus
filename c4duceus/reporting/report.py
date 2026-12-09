"""Geração de relatórios: JSON (máquina), Markdown e HTML (leitura humana)."""
from __future__ import annotations

import json
from pathlib import Path

from c4duceus.core.context import Context
from c4duceus.reporting.html_report import write_html

SEV_ORDER = ["critical", "high", "medium", "low", "info"]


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
    apis = ctx.data.get("api_discovery") or {}
    if apis:
        L += ["## APIs identificadas", ""]
        for base, d in apis.items():
            L.append(f"### {base} ({', '.join(d.get('types', [])) or 'rest'})")
            if d.get("swagger"):
                L.append(f"- Swagger/OpenAPI: {d['swagger']}")
            if d.get("graphql"):
                L.append("- GraphQL detectado")
            if d.get("soap"):
                L.append("- SOAP/WSDL detectado")
            eps = d.get("endpoints", [])
            if eps:
                L.append(f"- {len(eps)} endpoints: " + ", ".join(f"/{x}" for x in eps[:80]))
            L.append("")
    disc = ctx.data.get("_discovered_paths") or {}
    if disc:
        L += ["## Descoberta de conteúdo", ""]
        for base, paths in disc.items():
            L.append(f"- **{base}**: " + ", ".join(f"/{p}" for p in sorted(set(paths))[:60]))
        L.append("")
    ws = ctx.data.get("web_scan") or {}
    if ws:
        L += ["## Testes web ativos", ""]
        for base, d in ws.items():
            t = d.get("tests", {})
            L.append(f"### {base}")
            nforms = d.get('forms', 0)
            nforms = len(nforms) if isinstance(nforms, list) else nforms
            L.append(f"- {len(d.get('pages', []))} páginas, {len(d.get('param_endpoints', []))} endpoints com parâmetro, {nforms} formulários")
            for v in d.get("attack_surface", [])[:40]:
                L.append(f"  - vetor: {v['method']} {v['url']} ?{','.join(v['params'])}")
            for k, lab in (("xss", "XSS refletido"), ("sqli", "SQL injection"), ("lfi", "LFI/path traversal"),
                           ("rfi", "RFI/SSRF"), ("idor", "IDOR"), ("open_redirect", "Open redirect")):
                if t.get(k):
                    L.append(f"- **{lab}**: " + "; ".join(t[k]))
            L.append("")
    L += ["## Achados", ""]
    for f in _sorted_findings(ctx):
        where = f"{f.host}:{f.port}" if f.port else f.host
        L.append(f"### [{f.severity.upper()}] {f.title} ({where})")
        if f.detail:
            L.append(f"\n{f.detail}")
        if getattr(f, "poc", ""):
            L.append(f"\n**PoC:** `{f.poc}`")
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


def write_all(ctx: Context) -> dict[str, Path]:
    d = ctx.workspace.reports
    return {"json": write_json(ctx, d / "report.json"),
            "markdown": write_markdown(ctx, d / "report.md"),
            "html": write_html(ctx, d / "report.html")}
