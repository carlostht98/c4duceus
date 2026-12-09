"""Execução segura de ferramentas externas (sem shell, com timeout e captura)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass
from typing import Callable

from c4duceus.core.logger import get_logger, strip_ansi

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


# Ferramentas desabilitadas via --remove (tratadas como ausentes).
DISABLED_TOOLS: set[str] = set()


def disable_tools(names) -> None:
    DISABLED_TOOLS.update(n.strip().lower() for n in names if n.strip())


def which(tool: str) -> str | None:
    if tool.lower() in DISABLED_TOOLS:
        return None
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


def run_tool(cmd: list[str], timeout: int = 600, dry_run: bool = False,
             on_line: Callable[[str], None] | None = None) -> ToolResult:
    """Executa um comando como lista de argumentos (nunca via shell).

    Com on_line, a saída é lida linha a linha enquanto a ferramenta roda e cada linha
    (sem códigos ANSI) é entregue ao callback, que decide o que é relevante mostrar.
    stderr é misturado à saída nesse modo, mas só o callback decide o que vai à tela."""
    log.debug("exec: %s", " ".join(cmd))
    if dry_run:
        return ToolResult(cmd, 0, "", "", False)
    path = which(cmd[0])
    if path is None:
        return ToolResult(cmd, 127, "", f"{cmd[0]} não encontrado")
    cmd = [path, *cmd[1:]]
    if on_line is None:
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                               stdin=subprocess.DEVNULL, errors="replace")
            return ToolResult(cmd, p.returncode, p.stdout, p.stderr)
        except subprocess.TimeoutExpired as e:
            log.warning("timeout (%ss): %s", timeout, os.path.basename(cmd[0]))
            out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
            return ToolResult(cmd, -1, out, "", True)

    lines: list[str] = []
    timed_out = threading.Event()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                         text=True, errors="replace", bufsize=1)

    def _kill():
        timed_out.set()
        p.kill()

    timer = threading.Timer(timeout, _kill)
    timer.start()
    try:
        for line in p.stdout:
            lines.append(line)
            clean = strip_ansi(line).rstrip()
            if clean:
                try:
                    on_line(clean)
                except Exception as e:  # um filtro com bug não pode parar a ferramenta
                    log.debug("filtro de saída falhou: %s", e)
        p.wait()
    finally:
        timer.cancel()
    if timed_out.is_set():
        log.warning("timeout (%ss): %s", timeout, os.path.basename(cmd[0]))
    return ToolResult(cmd, p.returncode, "".join(lines), "", timed_out.is_set())
