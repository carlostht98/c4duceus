"""Relatório HTML do C4duceus: arquivo único, sem dependências externas, pronto para
abrir offline, enviar ao cliente ou imprimir em PDF."""
from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path

from c4duceus import __version__
from c4duceus.core.context import Context

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_LABEL = {"critical": "Crítico", "high": "Alto", "medium": "Médio", "low": "Baixo", "info": "Info"}
MISSING_HDRS = "Cabeçalhos de segurança ausentes"

e = lambda v: html.escape("" if v is None else str(v))  # noqa: E731

LOGO = """<svg viewBox="0 0 64 64" width="42" height="42" aria-hidden="true">
<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#38f9d7"/>
<stop offset="1" stop-color="#7c4dff"/></linearGradient></defs>
<path d="M32 3 57 17.5v29L32 61 7 46.5v-29z" fill="none" stroke="url(#g)" stroke-width="3"/>
<path d="M32 14v38" stroke="url(#g)" stroke-width="3" stroke-linecap="round"/>
<path d="M22 22c10 0 20 6 0 12s10 12 20 12M42 22c-10 0-20 6 0 12s-10 12-20 12" fill="none"
stroke="url(#g)" stroke-width="2.4" stroke-linecap="round"/><circle cx="32" cy="12" r="3.5" fill="url(#g)"/></svg>"""

CSS = """
:root{--bg:#0b0f17;--panel:#121826;--panel2:#182033;--line:#243049;--txt:#d7deea;--mut:#8a96ad;
--acc:#38f9d7;--acc2:#7c4dff;--critical:#d500f9;--high:#ff4d4f;--medium:#ffa940;--low:#fadb14;--info:#69c0ff}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--txt);font:14px/1.55 "Segoe UI",system-ui,-apple-system,Roboto,sans-serif}
a{color:var(--acc)}code,.mono{font-family:"JetBrains Mono","Fira Code",Consolas,monospace;font-size:12.5px}
header{display:flex;align-items:center;gap:16px;padding:22px 32px;border-bottom:1px solid var(--line);
background:linear-gradient(120deg,#0e1424,#151034)}
.brand{font-size:26px;font-weight:800;letter-spacing:.5px;background:linear-gradient(90deg,var(--acc),var(--acc2));
-webkit-background-clip:text;background-clip:text;color:transparent}
.brand small{display:block;font-size:11px;font-weight:500;letter-spacing:2px;color:var(--mut);-webkit-text-fill-color:var(--mut);text-transform:uppercase}
.meta{margin-left:auto;text-align:right;color:var(--mut);font-size:12.5px}.meta b{color:var(--txt)}
.wrap{display:grid;grid-template-columns:220px 1fr;min-height:calc(100vh - 90px)}
nav{position:sticky;top:0;align-self:start;padding:24px 14px;height:100vh;border-right:1px solid var(--line)}
nav a{display:flex;justify-content:space-between;padding:7px 12px;margin:2px 0;border-radius:6px;color:var(--mut);text-decoration:none}
nav a:hover{background:var(--panel2);color:var(--txt)}nav a span{font-size:11px;background:var(--panel2);padding:0 7px;border-radius:10px}
main{padding:28px 36px 60px;max-width:1250px}
section{margin-bottom:38px}h2{font-size:18px;margin:0 0 14px;padding-bottom:8px;border-bottom:1px solid var(--line);
display:flex;align-items:center;gap:10px}h2 .n{color:var(--acc);font-family:monospace;font-size:13px}
h3{font-size:15px;margin:0 0 8px}
.grid{display:grid;gap:12px}.g6{grid-template-columns:repeat(6,1fr)}.g5{grid-template-columns:repeat(5,1fr)}
.g2{grid-template-columns:1fr 1fr}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.stat b{display:block;font-size:26px;font-weight:700}.stat span{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:1px}
.sev{border-top:3px solid}.sev.critical{border-color:var(--critical)}.sev.high{border-color:var(--high)}
.sev.medium{border-color:var(--medium)}.sev.low{border-color:var(--low)}.sev.info{border-color:var(--info)}
.bar{display:flex;height:10px;border-radius:5px;overflow:hidden;background:var(--panel2);margin-top:14px}
.bar i{display:block}
.badge{display:inline-block;padding:1px 8px;border-radius:4px;font-size:11px;font-weight:700;text-transform:uppercase;color:#0b0f17}
.b-critical{background:var(--critical);color:#fff}.b-high{background:var(--high);color:#fff}.b-medium{background:var(--medium)}
.b-low{background:var(--low)}.b-info{background:var(--info)}.b-kev{background:#ff4d4f;color:#fff}.b-ok{background:#52c41a}
.b-skip{background:#5b6478;color:#fff}.b-err{background:#ff4d4f;color:#fff}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th{background:var(--panel2);color:var(--mut);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.6px}
th,td{padding:8px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}
.host{margin-bottom:16px}.host h3 small{color:var(--mut);font-weight:400;margin-left:8px}
.chips span{display:inline-block;background:var(--panel2);border:1px solid var(--line);border-radius:14px;padding:2px 10px;margin:3px 4px 3px 0;font-size:12.5px}
.filters{margin-bottom:12px}.filters button{background:var(--panel);border:1px solid var(--line);color:var(--txt);
padding:5px 12px;border-radius:16px;margin-right:6px;cursor:pointer}.filters button.on{border-color:var(--acc);color:var(--acc)}
.finding{background:var(--panel);border:1px solid var(--line);border-left:4px solid;border-radius:8px;margin-bottom:10px}
.finding.critical{border-left-color:var(--critical)}.finding.high{border-left-color:var(--high)}
.finding.medium{border-left-color:var(--medium)}.finding.low{border-left-color:var(--low)}.finding.info{border-left-color:var(--info)}
.finding summary{padding:11px 14px;cursor:pointer;display:flex;gap:10px;align-items:center;list-style:none}
.finding summary::-webkit-details-marker{display:none}.finding .where{margin-left:auto;color:var(--mut)}
.finding .body{padding:0 14px 12px 14px;color:var(--mut)}.finding .body p{margin:4px 0;color:var(--txt)}.poc{margin:6px 0}.poc pre{margin:3px 0;max-height:none;color:#9ef}
.mut{color:var(--mut)}.empty{color:var(--mut);font-style:italic;padding:10px 0}
pre{background:#070a10;border:1px solid var(--line);border-radius:8px;padding:10px;white-space:pre-wrap;max-height:260px;overflow:auto}
footer{border-top:1px solid var(--line);padding:18px 32px;color:var(--mut);font-size:12px}
@media(max-width:900px){.wrap{grid-template-columns:1fr}nav{display:none}.g6,.g5{grid-template-columns:repeat(2,1fr)}.g2{grid-template-columns:1fr}}
@media print{:root{--bg:#fff;--panel:#fff;--panel2:#f2f4f8;--line:#d9dee8;--txt:#111;--mut:#555}
nav,.filters{display:none}.wrap{display:block}header{background:#fff}details{break-inside:avoid}details>*{display:block}
.finding .body{display:block}}
"""

JS = """
document.querySelectorAll('.filters button').forEach(b=>b.onclick=()=>{
 document.querySelectorAll('.filters button').forEach(x=>x.classList.remove('on'));b.classList.add('on');
 const s=b.dataset.s;document.querySelectorAll('.finding').forEach(f=>{f.style.display=(s==='all'||f.classList.contains(s))?'':'none'})});
document.getElementById('expand').onclick=()=>document.querySelectorAll('.finding').forEach(d=>d.open=!d.open);
"""


def _duration(ctx: Context) -> str:
    try:
        start = datetime.fromisoformat(ctx.started_at)
        end = datetime.fromisoformat(ctx.data.get("_finished_at") or datetime.now(timezone.utc).isoformat())
        secs = int((end - start).total_seconds())
        return f"{secs // 3600}h{secs % 3600 // 60:02d}m{secs % 60:02d}s" if secs >= 3600 else f"{secs // 60}m{secs % 60:02d}s"
    except (ValueError, TypeError):
        return "-"


def _fmt_date(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%d/%m/%Y %H:%M")
    except (ValueError, TypeError):
        return iso


def _table(headers, rows, empty="Nada encontrado.") -> str:
    if not rows:
        return f'<p class="empty">{e(empty)}</p>'
    th = "".join(f"<th>{e(h)}</th>" for h in headers)
    trs = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table>"


def render(ctx: Context) -> str:
    findings = sorted(ctx.findings, key=lambda f: (SEV_ORDER.index(f.severity) if f.severity in SEV_ORDER else 9,
                                                   f.host, f.port or 0))
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEV_ORDER}
    open_ports = {h: ctx.open_ports(h) for h in ctx.hosts}
    n_ports = sum(len(p) for p in open_ports.values())
    web = ctx.data.get("http_enum") or {}
    techs = ctx.data.get("fingerprint") or {}
    cves = ctx.data.get("cve_correlate") or {}
    n_cves = sum(len(x["cves"]) for items in cves.values() for x in items)
    n_kev = sum(1 for items in cves.values() for x in items for c in x["cves"] if c.get("kev"))
    alive = sum(1 for h in ctx.hosts.values() if h.get("alive"))

    # ---------------- 1. resumo
    total = max(len(findings), 1)
    bar = "".join(f'<i style="width:{counts[s] * 100 / total:.2f}%;background:var(--{s})" title="{SEV_LABEL[s]}: {counts[s]}"></i>'
                  for s in SEV_ORDER if counts[s])
    sev_cards = "".join(f'<div class="card stat sev {s}"><b>{counts[s]}</b><span>{SEV_LABEL[s]}</span></div>' for s in SEV_ORDER)
    stats = [("Hosts", len(ctx.hosts)), ("Ativos", alive), ("Portas abertas", n_ports),
             ("Serviços web", len(web)), ("Tecnologias", sum(len(v) for v in techs.values())),
             ("CVEs" + (f" · {n_kev} KEV" if n_kev else ""), n_cves)]
    stat_cards = "".join(f'<div class="card stat"><b>{v}</b><span>{e(k)}</span></div>' for k, v in stats)
    resumo = f"""<div class="grid g5">{sev_cards}</div><div class="bar">{bar}</div>
<div class="grid g6" style="margin-top:14px">{stat_cards}</div>"""

    # ---------------- 2. escopo
    sc, eng = ctx.scope, ctx.scope.engagement or {}
    inc = [*sc.domains, *map(str, sc.networks)]
    exc = [*sc.exclude_domains, *map(str, sc.exclude_networks)]
    eng_rows = "".join(f"<tr><th>{e(k)}</th><td>{e(eng.get(v))}</td></tr>" for k, v in
                       (("Cliente", "client"), ("Referência", "reference"), ("Autorizado por", "authorized_by"),
                        ("Janela", "window")) if eng.get(v))
    escopo = f"""<div class="grid g2"><div class="card"><h3>Em escopo</h3><div class="chips mono">
{''.join(f'<span>{e(x)}</span>' for x in inc) or '<span class="mut">-</span>'}</div>
<h3 style="margin-top:12px">Fora do escopo</h3><div class="chips mono">{''.join(f'<span>{e(x)}</span>' for x in exc) or '<span class="mut">nenhuma exclusão</span>'}</div></div>
<div class="card"><h3>Engajamento</h3>{f'<table>{eng_rows}</table>' if eng_rows else '<p class="mut">Autorização confirmada pela linha de comando (--i-have-authorization ou confirmação digitada).</p>'}
<p class="mut" style="margin-top:10px">Perfil <b>{e(ctx.options.get('profile'))}</b>{' · somente passivo' if ctx.options.get('passive_only') else ''}</p></div></div>"""

    # ---------------- 3. achados
    fcards = ""
    for f in findings:
        refs = "".join(f'<li><a href="{e(r)}" target="_blank" rel="noopener">{e(r)}</a></li>' for r in f.references)
        where = f"{f.host}:{f.port}" if f.port else f.host
        poc = getattr(f, "poc", "")
        poc_html = f'<div class="poc"><span class="mut">PoC (reproduzir):</span><pre>{e(poc)}</pre></div>' if poc else ''
        fcards += f"""<details class="finding {e(f.severity)}"><summary><span class="badge b-{e(f.severity)}">{e(SEV_LABEL.get(f.severity, f.severity))}</span>
<b>{e(f.title)}</b><span class="where mono">{e(where)}</span></summary><div class="body">
{f'<p>{e(f.detail)}</p>' if f.detail else ''}{poc_html}<div>Módulo: <code>{e(f.module)}</code></div>{f'<ul>{refs}</ul>' if refs else ''}</div></details>"""
    btns = '<button class="on" data-s="all">Todos</button>' + "".join(
        f'<button data-s="{s}">{SEV_LABEL[s]} ({counts[s]})</button>' for s in SEV_ORDER if counts[s])
    achados = (f'<div class="filters">{btns}<button id="expand">Expandir/recolher</button></div>{fcards}'
               if findings else '<p class="empty">Nenhum achado.</p>')

    # ---------------- 4. hosts e portas
    hosts_html = ""
    for host in sorted(ctx.hosts, key=lambda h: (-len(open_ports[h]), h)):
        h = ctx.hosts[host]
        rows = [(f'<span class="mono">{p}/{e(s.get("protocol", "tcp"))}</span>', e(s.get("service")),
                 e(f"{s.get('product', '')} {s.get('version', '')} {s.get('extrainfo', '')}".strip()) or '<span class="mut">-</span>',
                 f'<span class="mono mut">{e(", ".join(s.get("cpe", [])))}</span>')
                for p, s in sorted(open_ports[host].items())]
        state = '<span class="badge b-ok">ativo</span>' if h.get("alive") else '<span class="badge b-skip">sem resposta</span>'
        hosts_html += f"""<div class="host card"><h3>{e(host)} {state}<small class="mono">{e(', '.join(h['ips']))}</small>
<small>origem: {e(', '.join(h.get('sources', [])) or 'alvo')}</small></h3>
{_table(['Porta', 'Serviço', 'Produto / versão', 'CPE'], rows, 'Nenhuma porta aberta encontrada.')}</div>"""
    hosts_html = hosts_html or '<p class="empty">Nenhum host em escopo.</p>'

    # ---------------- 5. web
    missing_by = {(f.host, f.port): f.detail for f in findings if f.title == MISSING_HDRS}
    wrows = []
    for url, info in web.items():
        tls = info.get("tls") or {}
        tls_txt = (f'{e(tls.get("protocol"))}<br><span class="mut">expira {e(_fmt_date(tls.get("not_after", "")))}</span>'
                   if tls.get("protocol") else '<span class="mut">-</span>')
        host = url.split("://", 1)[1].split(":")[0].split("/")[0]
        port = int(url.rsplit(":", 1)[1]) if url.count(":") == 2 else (443 if url.startswith("https") else 80)
        paths = ", ".join(f'{p["path"]} ({p["status"]})' for p in info.get("exposed_paths", []))
        server = info.get("headers", {}).get("Server") or info.get("headers", {}).get("server") or ""
        wrows.append((f'<a href="{e(url)}" class="mono" target="_blank" rel="noopener">{e(url)}</a>',
                      f'<span class="badge b-{"ok" if info.get("status", 0) < 400 else "skip"}">{e(info.get("status"))}</span>',
                      e(info.get("title")) or '<span class="mut">-</span>', e(server) or '<span class="mut">-</span>', tls_txt,
                      f'<span class="mut">{e(missing_by.get((host, port), "-"))}</span>',
                      f'<span class="mono">{e(paths) or "-"}</span>'))
    web_html = _table(["URL", "Status", "Título", "Servidor", "TLS", "Headers ausentes", "Caminhos"], wrows,
                      "Nenhum serviço web enumerado.")

    # ---------------- descoberta de conteúdo
    disc = ctx.data.get("_discovered_paths") or {}
    disc_rows = []
    for base, paths in disc.items():
        uniq = sorted(set(paths))
        disc_rows.append((f'<a class="mono" href="{e(base)}" target="_blank" rel="noopener">{e(base)}</a>',
                          '<div class="chips mono">' + "".join(f'<span>/{e(x)}</span>' for x in uniq[:120]) + '</div>'))
    disc_html = _table(["Base", "Caminhos encontrados"], disc_rows, "Nenhum caminho descoberto (ou perfil quick).")

    # ---------------- testes web ativos
    ws = ctx.data.get("web_scan") or {}
    wa_cards = surf_cards = ""
    def _lst(items):
        return ("<ul>" + "".join(f'<li class="mono">{e(x)}</li>' for x in items) + "</ul>") if items else '<span class="mut">nenhum</span>'
    labels = [("xss", "XSS refletido"), ("sqli", "SQL injection"), ("lfi", "LFI / path traversal"),
              ("rfi", "RFI / SSRF"), ("idor", "IDOR"), ("open_redirect", "Open redirect")]
    for base, d in ws.items():
        t = d.get("tests", {})
        forms = d.get("forms", [])
        nforms = len(forms) if isinstance(forms, list) else forms
        cells = "".join(f"<div><b>{lab}</b>{_lst(t.get(k, []))}</div>" for k, lab in labels)
        wa_cards += f"""<div class="card host"><h3>{e(base)}</h3>
<p class="mut">{len(d.get('pages', []))} páginas rastreadas · {len(d.get('param_endpoints', []))} endpoints com parâmetro · {nforms} formulários</p>
<div class="grid g2">{cells}</div></div>"""
        rows = [(f'<span class="badge b-{"info" if v["via"]=="query" else "ok"}">{e(v["method"])}</span>',
                 f'<span class="mono">{e(v["url"])}</span>',
                 f'<span class="mono">{e(", ".join(v["params"]))}</span>', e(v["via"]))
                for v in d.get("attack_surface", [])]
        surf_cards += f'<div class="card host"><h3>{e(base)}</h3>' + _table(["Método", "URL", "Parâmetros", "Origem"], rows, "Nenhum vetor de input encontrado.") + "</div>"
    wa_html = wa_cards or '<p class="empty">Fase de testes web ativos não executada (perfil quick ou sem serviço web).</p>'
    surf_html = surf_cards or '<p class="empty">Nenhuma superfície de ataque mapeada.</p>'

    # ---------------- 6. tecnologias
    tech_html = "".join(
        f'<div class="card host"><h3>{e(host)}</h3><div class="chips">'
        + "".join(f'<span>{e(t["name"])} <b>{e(t["version"])}</b> <small class="mut">:{e(t["port"])}</small></span>'
                  for t in items) + "</div></div>" for host, items in techs.items()) \
        or '<p class="empty">Nenhuma tecnologia identificada.</p>'

    # ---------------- 7. CVEs
    crows = []
    for host, items in cves.items():
        for x in items:
            for c in sorted(x["cves"], key=lambda c: (c.get("kev", False), c.get("score") or 0), reverse=True):
                sev = (c.get("severity") or "info").lower()
                sev = sev if sev in SEV_ORDER else "info"
                crows.append((f'<a class="mono" href="https://nvd.nist.gov/vuln/detail/{e(c["id"])}" target="_blank" rel="noopener">{e(c["id"])}</a>'
                              + (' <span class="badge b-kev">KEV</span>' if c.get("kev") else ""),
                              f'<span class="badge b-{sev}">{e(c.get("score"))}</span>',
                              f'{e(x["tech"])} {e(x["version"])}<br><span class="mut mono">{e(host)}:{e(x["port"])}</span>',
                              f'<span class="mut">{e(c.get("summary"))}</span>'))
    cve_html = ('<p class="mut">Correlação por versão anunciada: pode haver falsos positivos (backports, banners alterados). '
                'Valide antes de reportar. KEV = explorada ativamente segundo a CISA.</p>'
                + _table(["CVE", "CVSS", "Tecnologia", "Resumo"], crows, "Nenhuma CVE correlacionada (ou consulta offline)."))

    # ---------------- 8. recon
    recon = ctx.data.get("recon_passive") or {}
    recon_html = ""
    for target, r in recon.items():
        if not isinstance(r, dict):
            continue
        dns_rows = [(f'<b>{e(rt)}</b>', f'<span class="mono">{"<br>".join(e(v) for v in vals)}</span>')
                    for rt, vals in (r.get("dns") or {}).items()]
        subs = r.get("subdomains") or {}
        whois = (r.get("whois") or {}).get("summary") or []
        mail = r.get("mail_security") or {}
        recon_html += f"""<div class="card host"><h3>{e(target)}</h3><div class="grid g2"><div>
{_table(['Registro', 'Valor'], dns_rows, 'Sem registros DNS (alvo IP ou DNS indisponível).')}
{f'<p class="mut">SPF: <b>{"sim" if mail.get("spf") else "não"}</b> · DMARC: <b>{"sim" if mail.get("dmarc") else "não"}</b></p>' if mail else ''}
</div><div><h3>Subdomínios em escopo ({len(subs.get('in_scope', []))})</h3><div class="chips mono">
{''.join(f'<span>{e(s)}</span>' for s in subs.get('in_scope', [])) or '<span class="mut">-</span>'}</div>
<p class="mut">Fora do escopo (ignorados): {len(subs.get('out_of_scope', []))} · sem DNS: {len(subs.get('unresolved', []))}</p>
{f'<h3>WHOIS</h3><pre>{e(chr(10).join(whois))}</pre>' if whois else ''}</div></div></div>"""
    recon_html = recon_html or '<p class="empty">Sem dados de reconhecimento.</p>'

    # ---------------- 9. execução
    mrows = []
    for m, st in ctx.module_status.items():
        s = st.get("status", "")
        badge = "b-ok" if s == "ok" else "b-skip" if s == "skipped" else "b-err"
        label = {"ok": "ok", "skipped": "pulado"}.get(s, "erro")
        tools = " ".join(f'<span class="badge {"b-ok" if ok else "b-skip"}">{e(t)}</span>' for t, ok in st.get("tools", {}).items())
        mrows.append((f"<code>{e(m)}</code>", f'<span class="badge {badge}" title="{e(s)}">{label}</span>',
                      e(st.get("seconds", "-")), tools or '<span class="mut">-</span>'))
    exec_html = _table(["Módulo", "Status", "Tempo (s)", "Ferramentas (verde = usada, cinza = ausente)"], mrows)

    # ---------------- APIs identificadas
    apis = ctx.data.get("api_discovery") or {}
    api_cards = ""
    n_api_eps = 0
    for base, d in apis.items():
        eps = d.get("endpoints", [])
        n_api_eps += len(eps)
        tipos = ", ".join(d.get("types", [])) or "rest"
        extras = []
        if d.get("swagger"):
            extras.append(f'Swagger/OpenAPI: <a class="mono" href="{e(d["swagger"])}" target="_blank" rel="noopener">{e(d["swagger"])}</a>')
        if d.get("graphql"):
            extras.append("GraphQL detectado")
        if d.get("soap"):
            extras.append("SOAP/WSDL detectado")
        checks = d.get("checks", {})
        chk = []
        for k, lab in (("cors", "CORS mal configurado"), ("methods", "métodos perigosos"),
                       ("verbose_error", "erros verbosos"), ("no_auth", "sem autenticação (JSON)")):
            if checks.get(k):
                chk.append(f"{lab}: {len(checks[k])}")
        eps_html = '<div class="chips mono">' + "".join(f'<span>/{e(x)}</span>' for x in eps[:200]) + "</div>" if eps else '<span class="mut">nenhum endpoint listado</span>'
        api_cards += f"""<div class="card host"><h3>{e(base)} <small class="mut">{e(tipos)}</small></h3>
{('<p class="mut">' + ' · '.join(extras) + '</p>') if extras else ''}
{('<p class="mut">Checagens: ' + ', '.join(chk) + '</p>') if chk else ''}
<b>{len(eps)} endpoints</b>{eps_html}</div>"""
    api_html = api_cards or '<p class="empty">Nenhuma API identificada.</p>'

    sections = [("resumo", "Resumo", resumo, None), ("escopo", "Escopo e autorização", escopo, None),
                ("achados", "Achados", achados, len(findings)), ("hosts", "Hosts e portas", hosts_html, n_ports),
                ("web", "Serviços web", web_html, len(web)),
                ("apis", "APIs identificadas", api_html, n_api_eps or (len(apis) or None)),
                ("content", "Descoberta de conteúdo", disc_html, sum(len(set(v)) for v in disc.values()) or None),
                ("surface", "Superfície de ataque", surf_html,
                 sum(len(d.get("attack_surface", [])) for d in ws.values()) or None),
                ("webactive", "Testes web ativos", wa_html,
                 sum(len(d.get("tests", {}).get(k, [])) for d in ws.values() for k in ("xss", "sqli", "open_redirect")) or None),
                ("tech", "Tecnologias", tech_html, sum(len(v) for v in techs.values())),
                ("cves", "Vulnerabilidades conhecidas", cve_html, n_cves),
                ("recon", "Reconhecimento", recon_html, None), ("exec", "Execução", exec_html, None)]
    nav = "".join(f'<a href="#{sid}">{e(title)}{f"<span>{n}</span>" if n is not None else ""}</a>'
                  for sid, title, _, n in sections)
    body = "".join(f'<section id="{sid}"><h2><span class="n">{i:02d}</span>{e(title)}</h2>{content}</section>'
                   for i, (sid, title, content, _) in enumerate(sections, 1))

    return f"""<!DOCTYPE html><html lang="pt-br"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>C4duceus · {e(ctx.target)}</title>
<style>{CSS}</style></head><body>
<header>{LOGO}<div class="brand">C4duceus<small>Relatório de reconhecimento e enumeração</small></div>
<div class="meta">Alvo <b class="mono">{e(ctx.target)}</b><br>{e(_fmt_date(ctx.started_at))} · duração {e(_duration(ctx))} · perfil {e(ctx.options.get('profile'))}</div></header>
<div class="wrap"><nav>{nav}</nav><main>{body}</main></div>
<footer>Gerado pelo C4duceus v{__version__}. Uso restrito a sistemas com autorização por escrito.
As correlações de CVE se baseiam na versão anunciada e precisam de validação manual.</footer>
<script>{JS}</script></body></html>"""


def write_html(ctx: Context, path: Path) -> Path:
    path.write_text(render(ctx), encoding="utf-8")
    return path
