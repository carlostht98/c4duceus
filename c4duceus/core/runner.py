"""Execução segura de ferramentas externas (sem shell, com timeout e captura)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass

from c4duceus.core.logger import get_logger

log = get_logger("c4duceus.runner")


@dataclass
class ToolResult:
    cmd: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out


# Além do PATH, procura no bin do virtualenv atual e no GOPATH (go install), para que
# ferramentas instaladas pelo install.sh funcionem mesmo sem ativar a venv.
_EXTRA_PATHS = [os.path.dirname(sys.executable),
                os.path.join(os.environ.get("GOPATH", os.path.expanduser("~/go")), "bin")]


def which(tool: str) -> str | None:
    found = shutil.which(tool)
    if found:
        return found
    for d in _EXTRA_PATHS:
        found = shutil.which(tool, path=d)
        if found:
            return found
    return None


def have(tool: str) -> bool:
    return which(tool) is not None


def run_tool(cmd: list[str], timeout: int = 600, dry_run: bool = False) -> ToolResult:
    """Executa um comando como lista de argumentos (nunca via shell)."""
    log.debug("exec: %s", " ".join(cmd))
    if dry_run:
        return ToolResult(cmd, 0, "", "", False)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return ToolResult(cmd, p.returncode, p.stdout, p.stderr)
    except subprocess.TimeoutExpired as e:
        log.warning("timeout (%ss): %s", timeout, cmd[0])
        return ToolResult(cmd, -1, e.stdout or "" if isinstance(e.stdout, str) else "", "", True)
    except FileNotFoundError:
        return ToolResult(cmd, 127, "", f"{cmd[0]} não encontrado")
