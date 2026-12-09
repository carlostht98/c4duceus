# C4duceus em container com as ferramentas mais comuns já instaladas.
# Build: docker build -t c4duceus .
# Uso:   docker run --rm -it -v "$PWD/out:/data" -v "$PWD/scope.yaml:/scope.yaml:ro" \
#          c4duceus scan exemplo.com.br --scope /scope.yaml -w /data
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap whois dnsutils ca-certificates curl unzip git \
    && rm -rf /var/lib/apt/lists/*

# subfinder (binário oficial do ProjectDiscovery)
ARG SUBFINDER_VERSION=2.6.6
RUN curl -sSL -o /tmp/sf.zip \
      "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_amd64.zip" \
    && unzip -q /tmp/sf.zip subfinder -d /usr/local/bin && rm /tmp/sf.zip || echo "subfinder não instalado"

WORKDIR /opt/c4duceus
COPY pyproject.toml README.md LICENSE ./
COPY c4duceus ./c4duceus
RUN pip install --no-cache-dir . ssh-audit enum4linux-ng

RUN useradd -m c4du && mkdir /data && chown c4du /data
# nmap -sS/-O exigiriam root; o C4duceus usa connect scan (-sT implícito) quando não é root.
USER c4du
VOLUME ["/data"]
ENTRYPOINT ["c4duceus"]
CMD ["--help"]
