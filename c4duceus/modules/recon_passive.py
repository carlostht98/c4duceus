"""Fase 1 - Reconhecimento passivo: WHOIS/RDAP, registros DNS e enumeração de subdomínios
por fontes públicas (Certificate Transparency) e ferramentas opcionais (subfinder, amass)."""
from __future__ import annotations

import json

import requests

from c4duceus.core.context import Context
from c4duceus.core.logger import result
from c4duceus.core.runner import have, run_tool
from c4duceus.core.scope import classify_target, resolve
from c4duceus.modules.base import Module

try:
    import dns.resolver
    import dns.query
    import dns.zone
except ImportError:  # pragma: no cover
    dns = None

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "CAA"]
UA = {"User-Agent": "c4duceus-recon/0.5.1 (+https://github.com/carlostht98/c4duceus)"}


class PassiveRecon(Module):
    name = "recon_passive"
    phase = "recon"
    order = 10
    description = "WHOIS/RDAP, DNS e subdomínios (crt.sh, subfinder, amass)"
    optional_tools = ("whois", "subfinder", "amass")

    def run(self, ctx: Context) -> None:
        results: dict = {}
        targets = ctx.options.get("targets") or [ctx.target]
        if any(classify_target(t)[0] == "network" for t in targets):
            for ip in ctx.scope.ip_targets()[:256]:
                ctx.add_host(ip, [ip], source="scope")
        for t in targets:
            kind, value = classify_target(t)
            if kind == "network":
                if not ctx.options.get("offline"):
                    results[t] = {"rdap": self._rdap("ip", str(value.network_address))}
            else:
                results[t] = self._domain(ctx, value)
        ctx.data[self.name] = results

    def _domain(self, ctx: Context, domain: str) -> dict:
        out: dict = {}
        out["whois"] = self._whois(ctx, domain)
        out["dns"] = self._dns_records(domain)
        for rt in ("A", "AAAA", "MX", "NS"):
            if out["dns"].get(rt):
                result(self.log, "DNS %-4s %s: %s", rt, domain, ", ".join(out["dns"][rt][:6]))
        for line in (out["whois"] or {}).get("summary", [])[:4]:
            result(self.log, "WHOIS %s", line)
        out["mail_security"] = self._mail_security(ctx, domain, out["dns"])

        subs = {domain}
        if not ctx.options.get("offline"):
            subs |= self._crtsh(domain)
        if have("subfinder"):
            r = run_tool(["subfinder", "-d", domain, "-silent"], timeout=300)
            ctx.workspace.save_raw(self.name, f"subfinder_{domain}.txt", r.stdout)
            subs |= {l.strip().lower() for l in r.stdout.splitlines() if l.strip()}
        if have("amass") and ctx.options.get("profile") == "full":
            r = run_tool(["amass", "enum", "-passive", "-d", domain], timeout=900)
            ctx.workspace.save_raw(self.name, f"amass_{domain}.txt", r.stdout)
            subs |= {l.strip().lower() for l in r.stdout.splitlines() if l.strip().endswith(domain)}

        in_scope, out_scope, unresolved = [], [], []
        for s in sorted(subs):
            ips = resolve(s)
            if not ips:
                unresolved.append(s)
                continue
            (in_scope if ctx.add_host(s, ips, source="recon") else out_scope).append(s)
        out["subdomains"] = {"in_scope": in_scope, "out_of_scope": out_scope, "unresolved": unresolved}
        self.log.info("%s: %d subdomínios em escopo, %d fora do escopo (ignorados), %d sem DNS",
                      domain, len(in_scope), len(out_scope), len(unresolved))
        return out

    # ------------------------------------------------------------------
    def _whois(self, ctx, domain):
        if have("whois"):
            r = run_tool(["whois", domain], timeout=60)
            ctx.workspace.save_raw(self.name, f"whois_{domain}.txt", r.stdout)
            keep = ("registrar", "creation date", "expir", "name server", "registrant org", "updated date")
            return {"raw_saved": True,
                    "summary": [l.strip() for l in r.stdout.splitlines()
                                if any(k in l.lower() for k in keep)][:30]}
        return self._rdap("domain", domain)

    def _rdap(self, kind, value):
        try:
            r = requests.get(f"https://rdap.org/{kind}/{value}", timeout=20, headers=UA)
            if r.ok:
                j = r.json()
                if j.get("name") or j.get("handle"):
                    result(self.log, "RDAP %s: %s", value, j.get("name") or j.get("handle"))
                return {"handle": j.get("handle"), "name": j.get("name"),
                        "events": j.get("events"), "status": j.get("status"),
                        "nameservers": [n.get("ldhName") for n in j.get("nameservers", [])]}
        except (requests.RequestException, ValueError) as e:
            self.log.debug("RDAP falhou: %s", e)
        return {}

    def _dns_records(self, domain):
        if dns is None:
            self.log.warning("dnspython não instalado; pulando registros DNS")
            return {}
        res = dns.resolver.Resolver()
        res.lifetime = 8
        records = {}
        for rt in RECORD_TYPES:
            try:
                records[rt] = sorted(str(r) for r in res.resolve(domain, rt))
            except Exception:  # NXDOMAIN, NoAnswer, timeout...
                continue
        return records

    def _mail_security(self, ctx, domain, records):
        txt = " ".join(records.get("TXT", []))
        result = {"spf": "v=spf1" in txt, "dmarc": False}
        if dns is not None:
            try:
                d = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=8)
                result["dmarc"] = any("v=DMARC1" in str(r) for r in d)
            except Exception:
                pass
        if records.get("MX"):
            if not result["spf"]:
                ctx.add_finding(title="Registro SPF ausente", severity="low", host=domain,
                                module=self.name, detail="Domínio recebe e-mail mas não publica SPF.")
            if not result["dmarc"]:
                ctx.add_finding(title="Registro DMARC ausente", severity="low", host=domain,
                                module=self.name, detail="Sem política DMARC em _dmarc." + domain)
        return result

    def _crtsh(self, domain) -> set[str]:
        try:
            r = requests.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                             timeout=45, headers=UA)
            if not r.ok:
                return set()
            names = set()
            for entry in r.json():
                for n in entry.get("name_value", "").splitlines():
                    n = n.strip().lower().lstrip("*.")
                    if n.endswith(domain):
                        names.add(n)
            self.log.info("crt.sh: %d nomes", len(names))
            return names
        except (requests.RequestException, ValueError, json.JSONDecodeError) as e:
            self.log.warning("crt.sh indisponível: %s", e)
            return set()


class ZoneTransferCheck:
    """Verificação de AXFR (misconfiguração clássica). Usada pelo ServiceEnum para porta 53."""

    @staticmethod
    def check(domain: str, nameservers: list[str]) -> list[str]:
        vulnerable = []
        if dns is None:
            return vulnerable
        for ns in nameservers:
            ns = ns.rstrip(".")
            for ip in resolve(ns)[:1]:
                try:
                    z = dns.zone.from_xfr(dns.query.xfr(ip, domain, lifetime=10))
                    if z:
                        vulnerable.append(ns)
                except Exception:
                    continue
        return vulnerable
