"""Logging centralizado: console colorido com resultados ao vivo + arquivo por workspace.

Níveis extras:
  RESULT  (25) -> "[+]"  resultado útil encontrado durante o scan (porta aberta, host, tecnologia...)
  FINDING (27) -> "[!]"  achado de segurança, colorido pela severidade
"""
import logging
import re
import sys

RESULT = 25
FINDING = 27
logging.addLevelName(RESULT, "RESULT")
logging.addLevelName(FINDING, "FINDING")

_PREFIX = {"DEBUG": "[.]", "INFO": "[*]", "RESULT": "[+]", "FINDING": "[!]",
           "WARNING": "[-]", "ERROR": "[x]", "CRITICAL": "[x]"}
_COLORS = {"DEBUG": "\033[90m", "INFO": "\033[36m", "RESULT": "\033[32m", "FINDING": "\033[35m",
           "WARNING": "\033[33m", "ERROR": "\033[31m", "CRITICAL": "\033[41m"}
SEV_COLORS = {"critical": "\033[1;35m", "high": "\033[1;31m", "medium": "\033[33m",
              "low": "\033[36m", "info": "\033[37m"}
_RESET = "\033[0m"
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def strip_ansi(s: str) -> str:
    return _ANSI.sub("", s)


class _ConsoleFormatter(logging.Formatter):
    def __init__(self, color: bool):
        super().__init__("%(message)s")
        self.color = color

    def format(self, record):
        msg = super().format(record)
        prefix = _PREFIX.get(record.levelname, "[*]")
        if not self.color:
            return f"{prefix} {strip_ansi(msg)}"
        if record.levelname == "FINDING":
            sev = getattr(record, "severity", "info")
            return f"{SEV_COLORS.get(sev, '')}{prefix}{_RESET} {msg}"
        return f"{_COLORS.get(record.levelname, '')}{prefix}{_RESET} {msg}"


class _FileFormatter(logging.Formatter):
    def format(self, record):
        record.msg = strip_ansi(str(record.msg))
        return super().format(record)


def get_logger(name: str = "c4duceus") -> logging.Logger:
    return logging.getLogger(name)


def setup_logging(verbose: bool = False, logfile: str | None = None) -> logging.Logger:
    log = logging.getLogger("c4duceus")
    log.handlers.clear()
    log.setLevel(logging.DEBUG)
    log.propagate = False
    console = logging.StreamHandler(sys.stderr)
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(_ConsoleFormatter(sys.stderr.isatty()))
    log.addHandler(console)
    if logfile:
        fh = logging.FileHandler(logfile, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(_FileFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        log.addHandler(fh)
    return log


def result(logger: logging.Logger, msg: str, *args) -> None:
    logger.log(RESULT, msg, *args)


def finding(logger: logging.Logger, severity: str, msg: str, *args) -> None:
    logger.log(FINDING, msg, *args, extra={"severity": severity})
