#!/usr/bin/env python3
"""Hook de exemplo: lê o state.json e imprime host:porta serviço."""
import json
import sys

state = json.load(open(sys.argv[1], encoding="utf-8"))
for host, h in state.get("hosts", {}).items():
    for port, svc in h.get("ports", {}).items():
        if svc.get("state") == "open":
            print(f"{host}:{port}\t{svc.get('service', '')}\t{svc.get('product', '')} {svc.get('version', '')}")
print(f"{len(state.get('findings', []))} achados", file=sys.stderr)
