#!/usr/bin/env bash
# Instalador do C4duceus: cria venv, instala o pacote e verifica/instala ferramentas externas.
# Uso: ./install.sh            -> instala o C4duceus e mostra o que falta
#      ./install.sh --tools    -> também tenta instalar as ferramentas externas (apt/brew/go)
set -euo pipefail

GREEN='\033[32m'; YELLOW='\033[33m'; RED='\033[31m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[ok]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
die()  { echo -e "${RED}[x]${NC} $*"; exit 1; }

cd "$(dirname "$0")"
command -v python3 >/dev/null || die "python3 não encontrado"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' || die "Python 3.10+ é necessário"

if [ ! -d .venv ]; then python3 -m venv .venv; fi
# shellcheck disable=SC1091
source .venv/bin/activate
pip install --upgrade pip -q
pip install -e . -q
ok "C4duceus instalado no virtualenv .venv"

APT_PKGS="nmap masscan whois whatweb nikto ffuf gobuster"
GO_TOOLS="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest github.com/owasp-amass/amass/v4/...@master"
# Ferramentas Python que não fazem parte das dependências do C4duceus (instaladas só com --tools)
PY_TOOLS="ssh-audit git+https://github.com/cddmp/enum4linux-ng"

if [[ "${1:-}" == "--tools" ]]; then
  if command -v apt-get >/dev/null; then
    SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
    $SUDO apt-get update -q
    for p in $APT_PKGS; do $SUDO apt-get install -y -q "$p" >/dev/null 2>&1 && ok "$p" || warn "$p não disponível via apt"; done
  elif command -v brew >/dev/null; then
    for p in nmap masscan whois nikto ffuf gobuster; do brew install "$p" >/dev/null 2>&1 && ok "$p" || warn "$p falhou"; done
  else
    warn "gerenciador de pacotes não suportado; instale manualmente: $APT_PKGS"
  fi
  if command -v go >/dev/null; then
    for t in $GO_TOOLS; do go install -v "$t" >/dev/null 2>&1 && ok "$t" || warn "falhou: $t"; done
  else
    warn "Go não encontrado: subfinder/amass não serão instalados"
  fi
  for t in $PY_TOOLS; do pip install -q "$t" && ok "$t" || warn "falhou: $t"; done
fi

echo
c4duceus doctor
echo
command -v nmap >/dev/null || warn "nmap é fortemente recomendado (sem ele o C4duceus usa um scanner TCP básico)"
echo "Ative com:  source .venv/bin/activate"
echo "Comece com: c4duceus --host <alvo> --i-have-authorization"
