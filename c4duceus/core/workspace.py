"""Workspace por alvo: guarda resultados, saídas brutas das ferramentas e logs."""
from __future__ import annotations

import json
import os
import pwd
import re
from datetime import datetime, timezone
from pathlib import Path


def _slug(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", s).strip("_") or "target"


def _invoking_user():
    """Quando rodando via sudo, devolve (uid, gid, home) do usuário real; senão None."""
    if os.geteuid() != 0 or not os.environ.get("SUDO_UID"):
        return None
    try:
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", os.environ["SUDO_UID"]))
        return uid, gid, pwd.getpwuid(uid).pw_dir
    except (KeyError, ValueError):
        return None


def expand_root(root: str | Path) -> Path:
    """Expande ~ para a home do usuário real, mesmo com sudo (senão iria para /root)."""
    root = str(root)
    user = _invoking_user()
    if user and (root == "~" or root.startswith("~/")):
        root = user[2] + root[1:]
    return Path(root).expanduser()


class Workspace:
    def __init__(self, root: str | Path, name: str):
        os.umask(0o022)   # arquivos 644 e pastas 755: legíveis por qualquer usuário
        self.root = expand_root(root) / _slug(name)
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

    def fix_permissions(self) -> None:
        """Garante que o workspace possa ser lido sem root: permissões 644/755 e, se o
        C4duceus foi executado com sudo, devolve a posse ao usuário que o chamou."""
        user = _invoking_user()
        paths = [self.root, *self.root.rglob("*")]
        # inclui a pasta raiz dos workspaces, se foi criada agora
        if self.root.parent.exists():
            paths.append(self.root.parent)
        for p in paths:
            try:
                os.chmod(p, 0o755 if p.is_dir() else 0o644)
                if user:
                    os.chown(p, user[0], user[1])
            except OSError:
                continue

