#!/usr/bin/env bash
# Instalador do C4duceus: cria venv, instala o pacote e (opcionalmente) as ferramentas externas.
# Uso: ./install.sh            -> instala o C4duceus (com extras, ex.: pymongo) e mostra o que falta
#      ./install.sh --tools    -> também instala as ferramentas externas (apt/brew/go/pip)
# Detalhes de cada passo ficam em install.log.
set -uo pipefail

GREEN='\033[32m'; YELLOW='\033[33m'; RED='\033[31m'; CYAN='\033[36m'; NC='\033[0m'
cd "$(dirname "$0")"
LOG="$PWD/install.log"
: > "$LOG"

die() { echo -e "\n${RED}[x]${NC} $*"; exit 1; }

# ---------------------------------------------------------------- progresso
STEPS=()      # "descrição|comando"
add_step() { STEPS+=("$1|$2"); }
FAILED=()

bar() {  # bar <atual> <total> <texto>
  local cur=$1 total=$2 text=$3 width=30
  local pct=$(( cur * 100 / total ))
  local fill=$(( cur * width / total ))
  local b; b=$(printf '%*s' "$fill" '' | tr ' ' '#')$(printf '%*s' $((width - fill)) '' | tr ' ' '.')
  printf "\r\033[K${CYAN}[%s]${NC} %3d%%  (%d/%d) %s" "$b" "$pct" "$cur" "$total" "$text"
}

run_steps() {
  local total=${#STEPS[@]} i=0
  for s in "${STEPS[@]}"; do
    local desc=${s%%|*} cmd=${s#*|}
    bar "$i" "$total" "$desc..."
    echo "===== $desc: $cmd" >> "$LOG"
    if bash -c "$cmd" >> "$LOG" 2>&1; then
      printf "\r\033[K${GREEN}[ok]${NC} %s\n" "$desc"
    else
      printf "\r\033[K${YELLOW}[!]${NC} %s (falhou, veja install.log)\n" "$desc"
      FAILED+=("$desc")
    fi
    i=$((i + 1))
  done
  bar "$total" "$total" "concluído"; echo
}

# ---------------------------------------------------------------- pré-requisitos
command -v python3 >/dev/null || die "python3 não encontrado"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' || die "Python 3.10+ é necessário"
python3 -c 'import venv, ensurepip' 2>/dev/null || die "módulo venv ausente: instale com 'sudo apt install python3-venv'"

SUDO=""; [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null && SUDO="sudo"
PIP="$PWD/.venv/bin/pip"

# ---------------------------------------------------------------- passos
add_step "Criando ambiente virtual (.venv)"        "[ -x .venv/bin/python ] || python3 -m venv .venv"
add_step "Atualizando pip"                        "$PIP install --upgrade pip wheel"
add_step "Instalando C4duceus + extras (pymongo)" "$PIP install -e '.[extras]'"

if [[ "${1:-}" == "--tools" ]]; then
  if [[ -n "$SUDO" ]]; then
    echo -e "${CYAN}[i]${NC} As ferramentas do sistema precisam de sudo; digite sua senha se for pedida."
    sudo -v || die "sudo é necessário para instalar as ferramentas do sistema"
  fi
  if command -v apt-get >/dev/null; then
    add_step "Atualizando índice do apt" "$SUDO apt-get update -q"
    for p in nmap masscan whois whatweb nikto ffuf gobuster sqlmap; do
      add_step "apt: $p" "command -v $p >/dev/null || DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y -q $p"
    done
  elif command -v brew >/dev/null; then
    for p in nmap masscan whois nikto ffuf gobuster; do
      add_step "brew: $p" "command -v $p >/dev/null || brew install $p"
    done
  else
    echo -e "${YELLOW}[!]${NC} gerenciador de pacotes não suportado; instale nmap/masscan/whatweb/nikto/ffuf/gobuster manualmente"
  fi
  if command -v go >/dev/null; then
    add_step "go: subfinder" "command -v subfinder >/dev/null || go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    add_step "go: amass"     "command -v amass >/dev/null || go install github.com/owasp-amass/amass/v4/...@master"
    add_step "go: nuclei"    "command -v nuclei >/dev/null || go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  else
    echo -e "${YELLOW}[!]${NC} Go não encontrado: subfinder/amass serão pulados (apt install golang ou https://go.dev/dl)"
  fi
  add_step "pip: ssh-audit"     "$PIP install ssh-audit"
  add_step "pip: enum4linux-ng" "$PIP install 'git+https://github.com/cddmp/enum4linux-ng'"
fi

echo -e "${CYAN}C4duceus installer${NC} (${#STEPS[@]} passos)\n"
run_steps

# Se rodou com sudo, devolve a posse da .venv ao usuário que chamou
if [[ -n "${SUDO_USER:-}" && "$(id -u)" -eq 0 ]]; then
  chown -R "$SUDO_USER":"$(id -gn "$SUDO_USER")" .venv install.log *.egg-info 2>/dev/null || true
fi

echo
.venv/bin/c4duceus doctor
echo
if ((${#FAILED[@]})); then
  echo -e "${YELLOW}[!]${NC} Passos com falha: ${FAILED[*]}. Detalhes em install.log"
fi
command -v nmap >/dev/null || echo -e "${YELLOW}[!]${NC} nmap é fortemente recomendado (sem ele o C4duceus usa um scanner TCP básico)"
echo "Ative com:  source .venv/bin/activate"
echo "Comece com: c4duceus --host <alvo> --i-have-authorization"
