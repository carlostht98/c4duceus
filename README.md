<pre>
   ________ __      __
  / ____/ // / ____/ /_  __________  __  _______
 / /   / // /_/ __  / / / / ___/ _ \/ / / / ___/
/ /___/__  __/ /_/ / /_/ / /__/  __/ /_/ (__  )
\____/  /_/  \__,_/\__,_/\___/\___/\__,_/____/
</pre>

# C4duceus

**Framework modular de reconhecimento e enumeração para pentest e red team autorizados.**
Criado e assinado por **Cadu** (o nome é um trocadilho: *Cadu* + *Caduceus*, o bastão de Hermes).

O C4duceus orquestra ferramentas consagradas (nmap, masscan, subfinder, amass, whatweb, nikto,
ffuf, enum4linux-ng, ssh-audit...) num pipeline automatizado que cobre as fases de
descoberta da cyber kill chain: do reconhecimento passivo até o inventário de serviços,
tecnologias e vulnerabilidades conhecidas, porta por porta. Tudo cai num workspace por alvo,
com relatórios em JSON, Markdown e HTML.

> [!WARNING]
> **Aviso legal.** Use o C4duceus somente em sistemas que você possui ou para os quais tem
> **autorização por escrito**. Varrer sistemas de terceiros sem permissão é crime em muitos
> países (no Brasil, art. 154-A do Código Penal, Lei 12.737/2012). A ferramenta exige
> confirmação explícita de escopo antes de cada execução. Os autores não se responsabilizam
> por uso indevido.

---

## Recursos

| Fase | Módulo | O que faz | Ferramentas (opcionais) |
|---|---|---|---|
| Reconhecimento | `recon_passive` | WHOIS/RDAP, registros DNS, SPF/DMARC, subdomínios via Certificate Transparency | whois, subfinder, amass |
| Descoberta | `host_discovery` | Hosts ativos no escopo | nmap (fallback TCP em Python) |
| Varredura | `portscan` | Portas TCP + detecção de serviço/versão (top 100 / top 1000 / todas) | nmap, masscan (fallback em Python) |
| Enumeração | `service_enum` | Checagens por serviço: SMB (signing, SMBv1), SSH, FTP anônimo, AXFR de DNS, Redis/MongoDB/Elasticsearch/Memcached/Docker API sem autenticação, RDP, LDAP, SQL... | nmap NSE (safe), enum4linux-ng, ssh-audit |
| Enumeração web | `http_enum` | Título, headers de segurança, cookies, TLS (versão, expiração, SANs), robots/sitemap, arquivos sensíveis expostos (.git, .env, actuator...) | whatweb, nikto (tuning informativo), ffuf |
| Análise | `fingerprint` | Inventário de tecnologias e versões (nmap + assinaturas HTTP) | |
| Análise | `cve_correlate` | Correlação de versões com CVEs (NVD 2.0) e destaque das exploradas ativamente (CISA KEV) | |
| Integração | `hooks` | Roda seus próprios scripts com o resultado (`--run-hooks`) | o que você quiser |

- **Degrada graciosamente:** nenhuma ferramenta externa é obrigatória. Sem nmap, por exemplo, o C4duceus usa um scanner TCP com captura de banner.
- **Controle de escopo de verdade:** todo subdomínio ou host descoberto (crt.sh, SANs de certificados, etc.) é filtrado pelo escopo antes de receber qualquer tráfego ativo.
- **Workspaces** por alvo com estado incremental (`state.json`), saídas brutas de cada ferramenta (`raw/`), log e relatórios.
- **Plugins:** solte um `.py` em `plugins/` com uma subclasse de `Module` e ele entra no pipeline.

## Instalação

```bash
git clone https://github.com/<seu-usuario>/c4duceus.git
cd c4duceus
./install.sh            # cria .venv, instala o C4duceus e mostra quais ferramentas faltam
./install.sh --tools    # idem, e tenta instalar nmap, masscan, whatweb, nikto, subfinder...
source .venv/bin/activate
c4duceus doctor
```

Ou com pip: `pip install .` (Python 3.10+). Ou com Docker:

```bash
docker build -t c4duceus .
docker run --rm -it -v "$PWD/out:/data" -v "$PWD/scope.yaml:/scope.yaml:ro" \
  c4duceus scan exemplo.com.br --scope /scope.yaml -w /data
```

## Uso

### 1. Defina o escopo

```bash
c4duceus init-scope scope.yaml
```

```yaml
authorization:
  confirmed: true                    # só marque com autorização por escrito
  client: "Empresa Exemplo"
  reference: "Contrato/OS 2026-001"
  authorized_by: "Nome, cargo"
  window: "2026-12-10 09:00 a 2026-12-12 18:00 BRT"
in_scope:
  domains: [exemplo.com.br]          # inclui subdomínios
  networks: [203.0.113.0/28]
out_of_scope:
  domains: [pagamentos.exemplo.com.br]
  networks: [203.0.113.5/32]
```

### 2. Rode

```bash
c4duceus scan exemplo.com.br --scope scope.yaml                 # perfil normal
c4duceus scan exemplo.com.br --scope scope.yaml -p full         # todas as portas, amass, nikto
c4duceus scan exemplo.com.br --scope scope.yaml --passive       # só OSINT, sem tocar no alvo
c4duceus scan 10.10.10.5 --i-have-authorization                 # alvo único, sem arquivo de escopo
c4duceus scan 10.10.10.0/28 --scope scope.yaml -p full --use-masscan --masscan-rate 500
c4duceus scan exemplo.com.br --scope scope.yaml --only portscan,http_enum
c4duceus scan exemplo.com.br --scope scope.yaml --wordlist /usr/share/seclists/Discovery/Web-Content/common.txt
c4duceus modules                                                # lista as fases
```

Sem `--scope` ou `--i-have-authorization` nada roda. Antes de começar, o CLI mostra o aviso
legal e pede que você digite `AUTORIZADO` (ou use `-y` em automações). Sem arquivo de
escopo o limite é de 256 endereços por execução.

| Perfil | Portas | Extras |
|---|---|---|
| `quick` | top 100 | sem enumeração por serviço nem caminhos web |
| `normal` | top 1000 + scripts NSE padrão | enumeração por serviço e web |
| `full` | 1-65535 | amass, nikto, masscan opcional |

Defina `NVD_API_KEY` para consultas de CVE mais rápidas ([peça uma chave](https://nvd.nist.gov/developers/request-an-api-key)). Use `--offline` para não consultar NVD/CISA.

### 3. Resultados

```
~/c4duceus-workspaces/exemplo.com.br/
├── state.json          # tudo que foi coletado (hosts, portas, dados por módulo, achados)
├── c4duceus.log
├── raw/                # saída bruta de cada ferramenta (XML do nmap, whatweb, etc.)
└── reports/
    ├── report.json
    ├── report.md
    └── report.html
```

## Arquitetura

```
c4duceus/
├── cli.py               # comandos scan | modules | doctor | init-scope
├── core/
│   ├── scope.py         # escopo, autorização e limites
│   ├── context.py       # estado compartilhado (hosts, portas, achados)
│   ├── pipeline.py      # executa os módulos em ordem, isola falhas
│   ├── runner.py        # executa ferramentas externas sem shell, com timeout
│   ├── workspace.py
│   └── logger.py
├── modules/             # uma fase por arquivo, todas herdam de Module
└── reporting/report.py  # JSON, Markdown, HTML
```

Cada módulo declara `phase`, `order`, se é `active` (envia tráfego ao alvo), quais
`optional_tools` usa e em quais `profiles` roda. Escrever um módulo novo:

```python
from c4duceus.modules.base import Module

class MeuModulo(Module):
    name = "meu_modulo"
    phase = "enum"
    order = 45
    active = True
    optional_tools = ("minha-ferramenta",)

    def run(self, ctx):
        for host, port, scheme in ctx.web_services():
            ...
            ctx.add_finding(title="...", severity="medium", host=host, port=port, module=self.name)
```

## O que o C4duceus não faz (de propósito)

O C4duceus cobre reconhecimento, varredura, enumeração e correlação de vulnerabilidades.
Ele **não** inclui exploração automática, payloads, C2, evasão de detecção, força bruta de
credenciais nem testes de negação de serviço. A fase de pós-descoberta fica a cargo do
profissional: use `--run-hooks` para integrar, dentro do seu engajamento, as ferramentas e
processos de validação que sua equipe já usa (veja `hooks/`).

## Roadmap

Veja [docs/ROADMAP.md](docs/ROADMAP.md) para o que vem na edição Community e o que está
reservado para uma futura edição Pro.

## Contribuindo

Pull requests são bem-vindos: módulos novos, assinaturas de fingerprint, melhorias nos
relatórios. Rode `pip install -e .[dev] && pytest` antes de abrir o PR.

## Licença

[GPL-3.0-or-later](LICENSE). © 2026 Cadu.
