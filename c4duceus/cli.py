"""Interface de linha de comando do C4duceus."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

from c4duceus import __version__
from c4duceus.core.context import Context
from c4duceus.core.logger import setup_logging
from c4duceus.core.runner import have
from c4duceus.core.scope import Scope, ScopeError, classify_target, resolve
from c4duceus.core.workspace import Workspace

BANNER = rf"""
   ________ __      __
  / ____/ // / ____/ /_  __________  __  _______
 / /   / // /_/ __  / / / / ___/ _ \/ / / / ___/
/ /___/__  __/ /_/ / /_/ / /__/  __/ /_/ (__  )
\____/  /_/  \__,_/\__,_/\___/\___/\__,_/____/   v{__version__}
        recon & enumeração para pentest autorizado
"""

DISCLAIMER = """\
AVISO LEGAL: o C4duceus só deve ser usado contra sistemas que você possui ou para os
quais tem AUTORIZAÇÃO POR ESCRITO de testar. Varrer sistemas de terceiros sem
permissão é crime em muitos países (no Brasil, art. 154-A do Código Penal). Os
autores não se responsabilizam por uso indevido."""

SCOPE_TEMPLATE = """\
# Arquivo de escopo do C4duceus. Sem 'authorization.confirmed: true' nada é executado.
authorization:
  confirmed: false            # mude para true SOMENTE com autorização por escrito
  client: "Empresa Exemplo"
  reference: "Contrato/OS 2026-001"
  authorized_by: "Nome, cargo"
  window: "2026-12-10 09:00 a 2026-12-12 18:00 BRT"

in_scope:
  domains:                    # inclui subdomínios
    - exemplo.com.br
  networks:                   # IPs ou CIDRs
    - 203.0.113.0/28

out_of_scope:
  domains:
    - pagamentos.exemplo.com.br
  networks:
    - 203.0.113.5/32
"""

ALL_TOOLS = ["nmap", "masscan", "whois", "subfinder", "amass", "whatweb", "nikto", "ffuf",
             "gobuster", "enum4linux-ng", "ssh-audit"]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="c4duceus",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Framework modular de recon/enumeração para pentest autorizado",
        epilog="""Exemplos:
  c4duceus --host exemplo.com.br --i-have-authorization        scan de um alvo
  c4duceus --host a.com,10.0.0.0/28 -x pay.a.com --i-have-authorization   vários alvos + exclusão
  c4duceus --host exemplo.com.br -p full --i-have-authorization    perfil completo
  c4duceus --host exemplo.com.br --remove nuclei,nikto --i-have-authorization   sem essas ferramentas
  c4duceus --host exemplo.com.br --only portscan,http_enum --i-have-authorization   só essas fases
  c4duceus scan --scope scope.yaml -y                          escopo por arquivo
  c4duceus modules      lista as fases       c4duceus doctor   checa ferramentas
  c4duceus --update     atualiza do GitHub

Mais opções do scan: c4duceus scan --help""")
    p.add_argument("--version", action="version", version=f"c4duceus {__version__}")
    p.add_argument("--update", action="store_true", help="atualiza o C4duceus a partir do GitHub")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="executa o pipeline contra um ou mais alvos")
    s.add_argument("target", nargs="?", help="domínio, IP ou CIDR (ex.: exemplo.com.br, 10.0.0.5, 10.0.0.0/28)")
    s.add_argument("-H", "--host", action="append", default=[], metavar="ALVO",
                   help="alvo em escopo (domínio, IP ou CIDR). Repita ou separe por vírgula para vários")
    s.add_argument("-x", "--exclude", action="append", default=[], metavar="ALVO",
                   help="domínio/IP/CIDR fora do escopo. Repita ou separe por vírgula")
    s.add_argument("-s", "--scope", help="arquivo YAML de escopo (alternativa a --host)")
    s.add_argument("--i-have-authorization", action="store_true",
                   help="declara que você tem autorização por escrito para testar os alvos (pula a confirmação digitada)")
    s.add_argument("-y", "--yes", action="store_true",
                   help="pula a confirmação interativa ao usar --scope")
    s.add_argument("-p", "--profile", choices=["quick", "normal", "full"], default="normal")
    s.add_argument("-w", "--workspace", default="~/c4duceus-workspaces", help="diretório raiz dos workspaces")
    s.add_argument("--name", help="nome do workspace (padrão: alvo)")
    s.add_argument("--passive", action="store_true", help="somente reconhecimento passivo (sem tráfego ao alvo)")
    s.add_argument("--only", help="lista de módulos separados por vírgula")
    s.add_argument("--skip", help="módulos (fases) a pular, separados por vírgula")
    s.add_argument("--remove", help="desabilita ferramentas e/ou fases neste scan, separadas por vírgula "
                                    "(ex.: --remove nuclei,nikto,web_scan)")
    s.add_argument("--offline", action="store_true", help="não consulta NVD/CISA")
    s.add_argument("--wordlist", help="wordlist para descoberta de conteúdo (ffuf)")
    s.add_argument("--no-web-active", action="store_true", help="desativa a fase de testes web ativos (XSS/SQLi/redirect)")
    s.add_argument("--no-sqlmap", action="store_true", help="não confirma SQLi com sqlmap")
    s.add_argument("--no-nmap-vuln", action="store_true", help="pula a fase final de scripts vuln do nmap")
    s.add_argument("--crawl-max-pages", type=int, help="limite de páginas no crawler web")
    s.add_argument("--nuclei-templates", help="caminho de templates do Nuclei (-t)")
    s.add_argument("--use-masscan", action="store_true", help="usa masscan no perfil full")
    s.add_argument("--masscan-rate", type=int, default=1000)
    s.add_argument("--threads", type=int, default=32)
    s.add_argument("--run-hooks", action="store_true", help="executa scripts de ./hooks ao final")
    s.add_argument("--hooks-dir", default="hooks")
    s.add_argument("--plugins-dir", default="plugins", help="diretório com módulos extras (.py)")
    s.add_argument("-v", "--verbose", action="store_true")

    p._scan_parser = s  # para a ajuda combinada do comando raiz
    sub.add_parser("update", help="atualiza o C4duceus a partir do GitHub (o mesmo que --update)")
    sub.add_parser("modules", help="lista os módulos e fases")
    sub.add_parser("doctor", help="verifica ferramentas externas instaladas")
    i = sub.add_parser("init-scope", help="cria um arquivo de escopo de exemplo")
    i.add_argument("path", nargs="?", default="scope.yaml")
    return p


def _confirm(scope: Scope, target: str, assume_yes: bool) -> bool:
    print(DISCLAIMER, file=sys.stderr)
    if scope.engagement:
        e = scope.engagement
        print(f"\nEngajamento: {e.get('client', '?')} | ref {e.get('reference', '?')} | "
              f"autorizado por {e.get('authorized_by', '?')} | janela {e.get('window', '?')}", file=sys.stderr)
    print(f"Alvo: {target}", file=sys.stderr)
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        print("Entrada não interativa: confirme com --i-have-authorization.", file=sys.stderr)
        return False
    ans = input("\nDigite 'AUTORIZADO' para confirmar que você tem permissão para testar este alvo: ")
    return ans.strip().upper() == "AUTORIZADO"


def _split(values: list[str]) -> list[str]:
    return [v.strip() for item in values for v in item.split(",") if v.strip()]


def cmd_scan(a) -> int:
    print(BANNER, file=sys.stderr)
    targets = _split(([a.target] if a.target else []) + a.host)
    excludes = _split(a.exclude)
    try:
        if a.scope:
            scope = Scope.from_yaml(a.scope)
            for x in excludes:
                kind, value = classify_target(x)
                (scope.exclude_domains if kind == "domain" else scope.exclude_networks).append(value)
            if not targets:   # sem alvo explícito: usa tudo que está no escopo
                targets = scope.domains + [str(n) for n in scope.networks]
        elif targets:
            scope = Scope.from_cli(targets, excludes)
        else:
            print(DISCLAIMER, file=sys.stderr)
            print("\nErro: informe o alvo com --host <alvo> (ou um arquivo --scope <arquivo.yaml>).\n"
                  "Exemplo: c4duceus --host exemplo.com.br --i-have-authorization", file=sys.stderr)
            return 2
        for t in targets:
            if not scope.contains_target(t):
                raise ScopeError(f"{t} não está no escopo autorizado")
    except ScopeError as e:
        print(f"Erro de escopo: {e}", file=sys.stderr)
        return 2
    except (OSError, ValueError, yaml.YAMLError) as e:
        print(f"Erro ao ler escopo: {e}", file=sys.stderr)
        return 2

    label = ", ".join(targets)
    if not _confirm(scope, label, a.yes or a.i_have_authorization):
        print("Abortado: autorização não confirmada. Use --i-have-authorization para confirmar "
              "em modo não interativo.", file=sys.stderr)
        return 3

    # --remove: nomes podem ser fases (módulos) ou ferramentas externas
    from c4duceus.core.runner import disable_tools
    from c4duceus.modules import get_modules
    remove = [x.strip() for x in (a.remove or "").split(",") if x.strip()]
    module_names = {m.name for m in get_modules()}
    remove_modules = [r for r in remove if r in module_names]
    remove_tools = [r for r in remove if r not in module_names]
    if remove_tools:
        disable_tools(remove_tools)

    ws = Workspace(a.workspace, a.name or (targets[0] if len(targets) == 1 else f"{targets[0]}+{len(targets) - 1}"))
    log = setup_logging(a.verbose, ws.logfile)
    log.info("workspace: %s", ws.root)
    opts = {
        "profile": a.profile, "passive_only": a.passive, "offline": a.offline, "wordlist": a.wordlist,
        "use_masscan": a.use_masscan, "masscan_rate": a.masscan_rate, "threads": a.threads,
        "run_hooks": a.run_hooks, "hooks_dir": a.hooks_dir, "plugins_dir": a.plugins_dir,
        "only_modules": [m.strip() for m in a.only.split(",")] if a.only else None,
        "skip_modules": ([m.strip() for m in a.skip.split(",")] if a.skip else [])
                        + (["web_scan"] if a.no_web_active else []) + remove_modules,
        "targets": targets, "crawl_max_pages": a.crawl_max_pages,
        "nuclei_templates": a.nuclei_templates,
        "no_sqlmap": a.no_sqlmap, "no_nmap_vuln": a.no_nmap_vuln,
    }
    ctx = Context(target=label, scope=scope, workspace=ws, options=opts)
    for t in targets:
        kind, value = classify_target(t)
        if kind == "domain":
            ctx.add_host(value, resolve(value), source="target")

    from c4duceus.core.pipeline import run_pipeline
    from c4duceus.reporting.report import write_all
    try:
        run_pipeline(ctx)
    except KeyboardInterrupt:
        log.warning("interrompido pelo usuário; gerando relatório parcial")
    from datetime import datetime, timezone
    ctx.data["_finished_at"] = datetime.now(timezone.utc).isoformat()
    paths = write_all(ctx)
    ws.fix_permissions()
    log.info("relatórios: %s", ", ".join(str(p) for p in paths.values()))
    sev = {s: sum(1 for f in ctx.findings if f.severity == s) for s in ("critical", "high", "medium", "low", "info")}
    log.info("achados: %s", " ".join(f"{k}={v}" for k, v in sev.items()))
    return 0


def cmd_modules(_a) -> int:
    from c4duceus.modules import get_modules
    for m in get_modules("plugins"):
        tools = ", ".join(m.optional_tools) or "-"
        print(f"{m.order:>3}  {m.phase:<10} {m.name:<16} {'ativo ' if m.active else 'passivo'}  "
              f"[{'/'.join(m.profiles)}]  {m.description}  (ferramentas: {tools})")
    return 0


def cmd_doctor(_a) -> int:
    print("Ferramentas externas (todas opcionais; o C4duceus degrada graciosamente):")
    for t in ALL_TOOLS:
        print(f"  [{'x' if have(t) else ' '}] {t}")
    for mod in ("requests", "dns", "yaml", "cryptography", "pymongo"):  # pymongo: pip install '.[extras]'
        try:
            __import__(mod)
            ok = True
        except ImportError:
            ok = False
        print(f"  [{'x' if ok else ' '}] python:{mod}")
    return 0


def cmd_init_scope(a) -> int:
    p = Path(a.path)
    if p.exists():
        print(f"{p} já existe", file=sys.stderr)
        return 1
    p.write_text(SCOPE_TEMPLATE, encoding="utf-8")
    print(f"Modelo criado em {p}. Edite e marque authorization.confirmed: true.")
    return 0


COMMANDS = ("scan", "modules", "doctor", "init-scope", "update")


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Atalho: "c4duceus --host alvo ..." equivale a "c4duceus scan --host alvo ..."
    if "--update" in argv[:1] or argv[:1] == ["update"]:
        from c4duceus.updater import update
        return update()
    parser = build_parser()
    # Ajuda do comando raiz (ou sem argumentos): como "scan" é o comando padrão, mostramos
    # TODAS as flags de scan (incluindo --remove) e, no fim, a lista dos outros comandos.
    if not argv or argv[0] in ("-h", "--help"):
        parser._scan_parser.prog = "c4duceus"
        parser._scan_parser.print_help()
        print("\nOutros comandos:\n"
              "  c4duceus modules      lista as fases do pipeline\n"
              "  c4duceus doctor       verifica as ferramentas externas instaladas\n"
              "  c4duceus init-scope   cria um arquivo de escopo de exemplo\n"
              "  c4duceus update       atualiza o C4duceus a partir do GitHub (= --update)\n"
              "  c4duceus --version    mostra a versão")
        return 0
    if argv[0] not in COMMANDS and argv[0] not in ("--version",):
        argv.insert(0, "scan")
    a = parser.parse_args(argv)
    if not a.cmd:
        parser.print_help()
        return 0
    return {"scan": cmd_scan, "modules": cmd_modules, "doctor": cmd_doctor,
            "init-scope": cmd_init_scope, "update": lambda _a: __import__("c4duceus.updater").updater.update()}[a.cmd](a)
