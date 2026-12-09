<pre>
   ________ __      __
  / ____/ // / ____/ /_  __________  __  _______
 / /   / // /_/ __  / / / / ___/ _ \/ / / / ___/
/ /___/__  __/ /_/ / /_/ / /__/  __/ /_/ (__  )
\____/  /_/  \__,_/\__,_/\___/\___/\__,_/____/
</pre>

# C4duceus

O C4duceus orquestra ferramentas consagradas (nmap, masscan, subfinder, amass, whatweb, nikto,
ffuf, enum4linux-ng, ssh-audit...) num pipeline automatizado que cobre as fases de
descoberta da cyber kill chain: do reconhecimento passivo até o inventário de serviços,
tecnologias e vulnerabilidades conhecidas, porta por porta. Tudo cai num workspace por alvo,
com relatórios em JSON, Markdown e HTML.

> [!WARNING]
> **Aviso legal.** Use o C4duceus somente em sistemas que você possui ou para os quais tem
> **autorização por escrito**. Varrer sistemas de terceiros sem permissão é crime em muitos
> países (no Brasil, art. 154-A do Código Penal, Lei 12.737/2012). A ferramenta exige
> confirmação explícita de autorização antes de cada execução. Os autores não se responsabilizam
> por uso indevido.

---

## Recursos

| Fase | Módulo | O que faz | Ferramentas (opcionais) |
|---|---|---|---|
| Reconhecimento | `recon_passive` | WHOIS/RDAP, registros DNS, SPF/DMARC, subdomínios via Certificate Transparency | whois, subfinder, amass |
| Descoberta | `host_discovery` | Hosts ativos no escopo | nmap (fallback TCP em Python) |
| Varredura | `portscan` | Portas TCP + detecção de serviço/versão + CVEs por versão (nmap `vulners`/`vuln`) | nmap, masscan (fallback em Python) |
| Enumeração | `service_enum` | Checagens por serviço: SMB (signing, SMBv1), SSH, FTP anônimo, AXFR de DNS, Redis/MongoDB/Elasticsearch/Memcached/Docker API sem autenticação, RDP, LDAP, SQL... | nmap NSE (safe), enum4linux-ng, ssh-audit |
| Enumeração web | `http_enum` | Título, headers de segurança, cookies, TLS, robots/sitemap, arquivos sensíveis (.git, .env, actuator...) e **descoberta de conteúdo** (diretórios/arquivos) | whatweb, nikto, ffuf/gobuster (ou fallback em Python) |
| API | `api_discovery` | Descobre APIs (REST/GraphQL/Swagger/OpenAPI/SOAP), extrai endpoints e checa CORS, métodos HTTP, introspection e erros verbosos | — |
| Web ativo | `web_scan` | Crawler que mapeia a superfície de ataque (URLs, parâmetros, formulários) e testa **XSS, SQLi, LFI/path traversal, RFI/SSRF, IDOR e open redirect** (detecção) | — |
| Análise | `fingerprint` | Inventário de tecnologias e versões (nmap + assinaturas HTTP) | |
| Análise | `sqlmap` | Confirma SQLi com o sqlmap nas URLs que o web_scan marcou (detecção, sem dump) | sqlmap |
| Análise | `nuclei` | Scanner de vulnerabilidades/exposições com os templates do Nuclei (alimentado pelas URLs e caminhos descobertos) | nuclei |
| Análise | `cve_correlate` | Correlação de versões com CVEs (NVD 2.0) e destaque das exploradas ativamente (CISA KEV) | |
| Análise | `nmap_vuln` | Fase final: scripts `vuln`/`vulners` do nmap nas portas abertas (roda por último para não atrasar o fluxo) | nmap |
| Integração | `hooks` | Roda seus próprios scripts com o resultado (`--run-hooks`) | o que você quiser |

- **As fases se encadeiam:** o recon alimenta a descoberta de hosts; as portas abertas alimentam a enumeração por serviço e web; os caminhos descobertos e o robots alimentam o crawler e o Nuclei; as versões detectadas alimentam a correlação de CVEs. Cada fase usa o resultado da anterior.
- **Degrada graciosamente:** nenhuma ferramenta externa é obrigatória. Sem nmap, por exemplo, o C4duceus usa um scanner TCP com captura de banner.
- **Controle de escopo de verdade:** todo subdomínio ou host descoberto (crt.sh, SANs de certificados, etc.) é filtrado pelo escopo antes de receber qualquer tráfego ativo.
- **Workspaces** por alvo com estado incremental (`state.json`), saídas brutas de cada ferramenta (`raw/`), log e relatórios.
- **Plugins:** solte um `.py` em `plugins/` com uma subclasse de `Module` e ele entra no pipeline.

## Instalação

```bash
git clone https://github.com/carlostht98/c4duceus.git
cd c4duceus
./install.sh            # cria .venv, instala o C4duceus e mostra quais ferramentas faltam
./install.sh --tools    # idem, e tenta instalar nmap, masscan, whatweb, nikto, subfinder...
source .venv/bin/activate
c4duceus doctor
```

### Atualizar

```bash
c4duceus --update      # baixa a versão mais recente do GitHub e reinstala as dependências
```

Ou com pip: `pip install .` (Python 3.10+). As dependências pip são só bibliotecas Python
(requests, dnspython, PyYAML, cryptography).

### Ferramentas externas (opcionais)

Nenhuma é obrigatória: o C4duceus detecta o que está instalado (`c4duceus doctor`) e usa
fallbacks em Python para o que faltar. Elas **não** são instaladas pelo pip; o
`./install.sh --tools` tenta instalar todas, ou instale manualmente:

| Ferramenta | Como instalar |
|---|---|
| nmap, masscan, whois, whatweb, nikto, ffuf, gobuster | `sudo apt install nmap masscan whois whatweb nikto ffuf gobuster` (Kali/Debian/Ubuntu) ou `brew install ...` |
| subfinder | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| amass | `go install github.com/owasp-amass/amass/v4/...@master` |
| nuclei | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` (depois `nuclei -update-templates`) |
| ssh-audit | `pip install ssh-audit` |
| enum4linux-ng | `sudo apt install enum4linux-ng` (Kali) ou `pip install git+https://github.com/cddmp/enum4linux-ng` (não está no PyPI) |

O nmap é fortemente recomendado: sem ele a varredura usa um scanner TCP básico.

Com Docker (já vem com nmap, subfinder, ssh-audit e enum4linux-ng):

```bash
docker build -t c4duceus .
docker run --rm -it -v "$PWD/out:/data" c4duceus --host exemplo.com.br --i-have-authorization -w /data
```

## Uso

### Jeito rápido: alvo direto na linha de comando

```bash
c4duceus --host exemplo.com.br --i-have-authorization
```

Isso monta o escopo em memória, sem arquivo. Opções:

```bash
c4duceus --host exemplo.com.br                                   # pede que você digite AUTORIZADO antes de rodar
c4duceus --host exemplo.com.br,10.10.10.0/28 --i-have-authorization        # vários alvos (vírgula ou repetindo --host)
c4duceus --host exemplo.com.br -x pagamentos.exemplo.com.br --i-have-authorization   # exclui do escopo
c4duceus --host 10.10.10.5 -p full --i-have-authorization        # todas as portas, amass, nikto
c4duceus --host exemplo.com.br --passive --i-have-authorization  # só OSINT, sem tocar no alvo
c4duceus --host exemplo.com.br --remove nuclei,nikto --i-have-authorization   # desabilita ferramentas/fases
c4duceus --host exemplo.com.br --only portscan,http_enum --i-have-authorization
c4duceus --host exemplo.com.br --wordlist /usr/share/seclists/Discovery/Web-Content/common.txt --i-have-authorization
c4duceus modules                                                 # lista as fases
```

`c4duceus --host ...` é um atalho para `c4duceus scan --host ...`. O escopo vale para tudo
que for descoberto: um subdomínio de `exemplo.com.br` entra, um domínio de terceiros que
apareça num certificado é ignorado. Sem arquivo de escopo, o limite é de 256 endereços por
execução.

### Autorização

Antes de cada execução o CLI mostra o aviso legal e pede que você digite `AUTORIZADO`.
A flag `--i-have-authorization` é a sua declaração de que tem permissão por escrito e
dispensa a pergunta (útil em scripts e CI). Sem alvo nada roda.

### Engajamentos maiores: arquivo de escopo

Para documentar cliente, referência do contrato e janela de teste, ou para escopos com
muitas exclusões, use um arquivo YAML:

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

```bash
c4duceus scan --scope scope.yaml -y                          # varre tudo que está no escopo
c4duceus --host exemplo.com.br --scope scope.yaml -y         # só este alvo, validado contra o arquivo
c4duceus --host 10.10.10.0/28 --scope scope.yaml -y -p full --use-masscan --masscan-rate 500
```

### Perfis

| Perfil | Portas | Extras |
|---|---|---|
| `quick` | top 100 | sem enumeração por serviço nem caminhos web |
| `normal` (padrão) | top 1000 + scripts NSE padrão | enumeração por serviço e web |
| `full` | 1-65535 | amass, nikto, masscan opcional |

Defina `NVD_API_KEY` para consultas de CVE mais rápidas ([peça uma chave](https://nvd.nist.gov/developers/request-an-api-key)). Use `--offline` para não consultar NVD/CISA.

### Resultados

O relatório HTML é um arquivo único (abre offline, dá para imprimir em PDF) com resumo, achados filtráveis por severidade, hosts e portas, serviços web, tecnologias, CVEs, reconhecimento e execução dos módulos.

![Prévia do relatório HTML](docs/img/report-preview.png)

Os arquivos gerados ficam com permissão 644/755. Se você rodar com `sudo` (necessário para o masscan), o workspace vai para a sua home, não para `/root`, e os arquivos voltam a pertencer ao seu usuário.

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

Em breve.

## Licença

[GPL-3.0-or-later](LICENSE). © 2026 The C4duceus Authors.
