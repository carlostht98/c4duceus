"""Confirmação de SQL injection com sqlmap nas URLs suspeitas.

Encadeia-se com a fase web_scan: só roda o sqlmap nas URLs/parâmetros que o web_scan
marcou como possível SQLi (não varre o site inteiro). Modo não interativo e limitado
a DETECÇÃO/confirmação — sem dump de dados, sem --os-shell, sem escrita. Serve para
confirmar o achado e identificar o SGBD/técnica. Degrada se o sqlmap não estiver instalado.

Desative com --remove sqlmap (ou --no-sqlmap)."""
from __future__ import annotations

import re
import urllib.parse as up

from c4duceus.core.context import Context
from c4duceus.core.logger import result
from c4duceus.core.runner import have, run_tool
from c4duceus.modules.base import Module

WHERE_RX = re.compile(r"^(https?://[^\s]+?)\s+\[(GET|POST)\s+([^\]]+)\]$")


class SqlmapScan(Module):
    name = "sqlmap"
    phase = "analysis"
    order = 48   # logo após web_scan (45), que gera os candidatos
    active = True
    description = "Confirma SQLi com sqlmap nas URLs marcadas pelo web_scan (detecção, sem dump)"
    optional_tools = ("sqlmap",)
    profiles = ("normal", "full")

    def should_run(self, ctx: Context) -> bool:
        if ctx.options.get("no_sqlmap"):
            return False
        return super().should_run(ctx)

    def run(self, ctx: Context) -> None:
        if not have("sqlmap"):
            self.log.info("sqlmap não instalado; pulando confirmação de SQLi (apt install sqlmap)")
            return
        candidates = self._candidates(ctx)
        if not candidates:
            self.log.info("nenhuma URL candidata a SQLi (web_scan não marcou nenhuma)")
            return
        self.log.info("sqlmap em %d alvo(s) candidato(s) a SQLi", len(candidates))
        confirmed = []
        for url, method, param in candidates:
            if self._run_one(ctx, url, method, param):
                confirmed.append(f"{url} [{method} {param}]")
        ctx.data[self.name] = {"candidates": len(candidates), "confirmed": confirmed}

    def _candidates(self, ctx):
        out, seen = [], set()
        for base, d in (ctx.data.get("web_scan") or {}).items():
            for where in d.get("tests", {}).get("sqli", []):
                m = WHERE_RX.match(where)
                if not m:
                    continue
                url, method, param = m.group(1), m.group(2).lower(), m.group(3)
                key = (url, method, param)
                if key not in seen:
                    seen.add(key)
                    out.append((url, method, param))
        return out

    def _run_one(self, ctx, url, method, param):
        full = ctx.options.get("profile") == "full"
        cmd = ["sqlmap", "-u", url, "-p", param, "--batch", "--disable-coloring",
               "--level", "2" if not full else "3", "--risk", "1" if not full else "2",
               "--technique", "BEUST", "--threads", "4", "--timeout", "15", "--retries", "1",
               "--smart", "--flush-session"]
        if method == "post":
            parsed = up.urlparse(url)
            cmd = ["sqlmap", "-u", url.split("?")[0], "--data", parsed.query or f"{param}=1",
                   "-p", param, "--batch", "--disable-coloring", "--level", "2", "--risk", "1",
                   "--technique", "BEUST", "--timeout", "15", "--retries", "1", "--smart"]
        safe = re.sub(r"[^a-zA-Z0-9]+", "_", f"{url}_{param}")[:80]
        vuln = {"hit": False, "dbms": "", "types": []}

        def on_line(line):
            low = line.lower()
            if "is vulnerable" in low or re.search(r"parameter '.*' is .* injectable", low):
                vuln["hit"] = True
                result(self.log, "sqlmap: %s", line.strip()[:160])
            m = re.search(r"back-end dbms:\s*(.+)", line, re.I)
            if m:
                vuln["dbms"] = m.group(1).strip()
            if "Type:" in line:
                vuln["types"].append(line.split("Type:", 1)[1].strip())

        r = run_tool(cmd, timeout=ctx.opt("sqlmap_timeout", 900), on_line=on_line)
        ctx.workspace.save_raw(self.name, f"sqlmap_{safe}.txt", r.stdout)
        if vuln["hit"] or "is vulnerable" in r.stdout.lower() or "injectable" in r.stdout.lower():
            detail = f"sqlmap confirmou SQLi no parâmetro '{param}' de {url} ({method.upper()})."
            if vuln["dbms"]:
                detail += f" SGBD: {vuln['dbms']}."
            if vuln["types"]:
                detail += " Técnicas: " + "; ".join(sorted(set(vuln["types"]))[:4]) + "."
            result(self.log, "SQLi CONFIRMADA por sqlmap: %s [%s]", url, param)
            host = up.urlparse(url).hostname or ctx.target
            port = up.urlparse(url).port or (443 if url.startswith("https") else 80)
            poc = f"sqlmap -u '{url}' -p {param} --batch" + (" --dbs" if False else "")
            ctx.add_finding(title="SQL injection confirmada (sqlmap)", severity="critical", host=host,
                            port=port, module=self.name, detail=detail, poc=poc,
                            references=["https://owasp.org/www-community/attacks/SQL_Injection"])
            return True
        return False
