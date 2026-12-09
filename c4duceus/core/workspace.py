"""Workspace por alvo: guarda resultados, saídas brutas das ferramentas e logs."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path


def _slug(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", s).strip("_") or "target"


class Workspace:
    def __init__(self, root: str | Path, name: str):
        self.root = Path(root).expanduser() / _slug(name)
        self.raw = self.root / "raw"
        self.reports = self.root / "reports"
        for d in (self.root, self.raw, self.reports):
            d.mkdir(parents=True, exist_ok=True)
        self.state_file = self.root / "state.json"

    @property
    def logfile(self) -> str:
        return str(self.root / "c4duceus.log")

    def raw_path(self, module: str, name: str) -> Path:
        d = self.raw / _slug(module)
        d.mkdir(exist_ok=True)
        return d / _slug(name)

    def save_raw(self, module: str, name: str, content: str) -> Path:
        d = self.raw / _slug(module)
        d.mkdir(exist_ok=True)
        p = d / _slug(name)
        p.write_text(content or "", encoding="utf-8")
        return p

    def save_state(self, state: dict) -> None:
        state = dict(state, updated_at=datetime.now(timezone.utc).isoformat())
        self.state_file.write_text(json.dumps(state, indent=2, default=str, ensure_ascii=False),
                                   encoding="utf-8")

    def load_state(self) -> dict:
        if self.state_file.exists():
            return json.loads(self.state_file.read_text(encoding="utf-8"))
        return {}
