"""Integração com o Nuclei (ProjectDiscovery) como scanner de detecção.

Encadeia-se com as fases anteriores: alimenta o Nuclei com as URLs dos serviços web
e os caminhos já descobertos. Usa a saída JSONL para transformar cada match num achado
do C4duceus, com severidade e referências. Por padrão evita templates intrusivos
(exclui as tags 'fuzzing', 'intrusive', 'dos' e 'brute-force'); no perfil 'full' inclui
a categoria de CVEs. Degrada graciosamente se o nuclei não estiver instalado."""
from __future__ import annotations

import json

from c4duceus.core.context import Context
from c4duceus.core.logger import result
from c4duceus.core.runner import have, run_tool
from c4duceus.modules.base import Module

SEV_MAP = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
           "info": "info", "unknown": "info"}


class NucleiScan(Module):
    name = "nuclei"
    phase = "analysis"
    order = 58
    active = True
    description = "Scanner de vulnerabilidades/exposições com templates do Nuclei"
    optional_tools = ("nuclei",)
    profiles = ("normal", "full")

    def run(self, ctx: Context) -> None:
        if not have("nuclei"):
            self.log.info("nuclei não instalado; pulando (go install .../nuclei@latest)")
            return
        urls = self._targets(ctx)
        if not urls:
            self.log.info("nenhum serviço web para o nuclei")
            return
        targets_file = ctx.workspace.raw_path(self.name, "targets.txt")
        targets_file.write_text("\n".join(urls), encoding="utf-8")

        full = ctx.options.get("profile") == "full"
        severities = "critical,high,medium,low" + (",info" if full else "")
        cmd = ["nuclei", "-list", str(targets_file), "-jsonl", "-silent", "-nc", "-stats=false",
               "-severity", severities, "-etags", "fuzzing,intrusive,dos,brute-force",
               "-rl", str(ctx.options.get("nuclei_rate", 150)),
               "-timeout", "8", "-retries", "1"]
        if not full:
            cmd += ["-exclude-tags", "misc"]
        if ctx.options.get("nuclei_templates"):
            cmd += ["-t", ctx.options["nuclei_templates"]]
        matches = []

        def on_line(line):
            line = line.strip()
            if not line.startswith("{"):
                return
            try:
                m = json.loads(line)
            except json.JSONDecodeError:
                return
            matches.append(m)
            info = m.get("info", {})
            sev = SEV_MAP.get((info.get("severity") or "info").lower(), "info")
            name = info.get("name") or m.get("template-id")
            matched = m.get("matched-at") or m.get("host", "")
            result(self.log, "nuclei [%s] %s @ %s", sev, name, matched)
            host = (m.get("host") or "").split("://")[-1].split(":")[0].split("/")[0]
            port = m.get("port")
            try:
                port = int(port)
            except (TypeError, ValueError):
                port = None
            refs = info.get("reference") or []
            cids = (info.get("classification") or {}).get("cve-id") or []
            ctx.add_finding(
                title=f"nuclei: {name}", severity=sev,
                host=host or ctx.target, port=port, module=self.name,
                detail=f"{m.get('template-id')} em {matched}" + (f" ({', '.join(cids)})" if cids else ""),
                references=([r for r in refs if isinstance(r, str)][:4]
                            + [f"https://nvd.nist.gov/vuln/detail/{c}" for c in cids[:3]]))

        r = run_tool(cmd, timeout=ctx.options.get("nuclei_timeout", 2400), on_line=on_line)
        ctx.workspace.save_raw(self.name, "nuclei.jsonl", r.stdout)
        self.log.info("nuclei: %d matches", len(matches))
        ctx.data[self.name] = {"matches": len(matches),
                               "templates": sorted({m.get("template-id") for m in matches})}

    def _targets(self, ctx: Context) -> list[str]:
        urls = []
        for host, port, scheme in ctx.web_services():
            base = f"{scheme}://{host}" + ("" if (scheme, port) in (("http", 80), ("https", 443)) else f":{port}")
            urls.append(base)
        # inclui caminhos descobertos para dar mais superfície ao nuclei
        for base, paths in (ctx.data.get("_discovered_paths") or {}).items():
            urls += [f"{base}/{p}" for p in paths[:50]]
        return list(dict.fromkeys(urls))
