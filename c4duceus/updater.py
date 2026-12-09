"""Atualização do C4duceus a partir do GitHub (c4duceus --update)."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO_URL = "https://github.com/carlostht98/c4duceus"
GREEN, YELLOW, RED, CYAN, NC = "\033[32m", "\033[33m", "\033[31m", "\033[36m", "\033[0m"


def _say(color: str, prefix: str, msg: str) -> None:
    if not sys.stdout.isatty():
        color = nc = ""
    else:
        nc = NC
    print(f"{color}{prefix}{nc} {msg}")


def _git(root: Path, *args: str, check: bool = True) -> str:
    p = subprocess.run(["git", "-c", f"safe.directory={root}", "-C", str(root), *args],
                       capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout).strip())
    return p.stdout.strip()


def _git_rc(root: Path, *args: str) -> int:
    """Executa git e devolve só o código de saída (para testes como merge-base --is-ancestor)."""
    return subprocess.run(["git", "-c", f"safe.directory={root}", "-C", str(root), *args],
                          capture_output=True, text=True).returncode


def _pip_install(target: str, editable: bool) -> bool:
    cmd = [sys.executable, "-m", "pip", "install", "-q", "--upgrade", "--disable-pip-version-check"]
    cmd += ["-e", target] if editable else [target]
    _say(CYAN, "[*]", "atualizando dependências Python...")
    return subprocess.run(cmd).returncode == 0


def _chown_back(root: Path) -> None:
    """Se rodou com sudo, devolve a posse dos arquivos do repositório ao usuário real."""
    if os.geteuid() == 0 and os.environ.get("SUDO_UID"):
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", os.environ["SUDO_UID"]))
        for p in [root, *root.rglob("*")]:
            try:
                os.chown(p, uid, gid, follow_symlinks=False)
            except OSError:
                pass


def update() -> int:
    from c4duceus import __version__ as old_version
    root = Path(__file__).resolve().parent.parent

    if (root / ".git").exists():
        _say(CYAN, "[*]", f"instalação via git em {root}")
        try:
            if _git(root, "status", "--porcelain", "--untracked-files=no"):
                _say(RED, "[x]", "há alterações locais no código. Salve-as (git stash) ou descarte-as "
                                 "(git checkout -- .) e rode --update de novo.")
                return 1
            branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
            before = _git(root, "rev-parse", "HEAD")
            _say(CYAN, "[*]", f"buscando atualizações ({branch})...")
            _git(root, "fetch", "--quiet", "origin", branch)
            remote = _git(root, "rev-parse", f"origin/{branch}")
            if remote == before:
                _say(GREEN, "[ok]", f"C4duceus já está na versão mais recente ({old_version}, {before[:7]}).")
                return 0
            # fast-forward quando é um avanço normal; se o histórico do remoto foi reescrito
            # (rebase/filter-branch/force push), o ff-only falha e sincronizamos por reset --hard.
            is_ff = _git_rc(root, "merge-base", "--is-ancestor", before, remote) == 0
            if is_ff:
                news = _git(root, "log", "--format=  - %s", f"{before}..{remote}")
                _git(root, "merge", "--ff-only", "--quiet", f"origin/{branch}")
            else:
                _say(YELLOW, "[!]", "o histórico do remoto foi reescrito; sincronizando por reset --hard "
                                    "(descarta commits locais não enviados; alterações no código já foram checadas acima)")
                news = _git(root, "log", "--format=  - %s", f"origin/{branch}", "--max-count=10")
                _git(root, "reset", "--hard", f"origin/{branch}")
        except RuntimeError as e:
            _say(RED, "[x]", f"git falhou: {e}")
            return 1
        ok = _pip_install(f"{root}[extras]", editable=True)
        _chown_back(root)
        after = _git(root, "rev-parse", "--short", "HEAD")
        _say(GREEN, "[ok]", f"atualizado: {before[:7]} -> {after}")
        if news:
            print("Novidades:\n" + news)
        if not ok:
            _say(YELLOW, "[!]", "o código foi atualizado, mas a instalação de dependências falhou; "
                                "rode ./install.sh para corrigir.")
        _say(CYAN, "[i]", "ferramentas externas novas, se houver, são instaladas com ./install.sh --tools")
        return 0 if ok else 1

    # Instalado sem git (pip install . ou zip): reinstala direto do GitHub
    _say(CYAN, "[*]", "instalação sem git: reinstalando a partir do GitHub...")
    ok = _pip_install(f"c4duceus[extras] @ git+{REPO_URL}", editable=False)
    if ok:
        new = subprocess.run([sys.executable, "-c", "import c4duceus;print(c4duceus.__version__)"],
                             capture_output=True, text=True).stdout.strip()
        _say(GREEN, "[ok]", f"atualizado: {old_version} -> {new}")
        return 0
    _say(RED, "[x]", f"falha ao atualizar. Tente: git clone {REPO_URL} && ./install.sh")
    return 1
