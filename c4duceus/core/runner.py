"""Execução segura de ferramentas externas (sem shell, com timeout e captura)."""
from __future__ import annotations

import shutil
import subprocess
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


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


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
