FROM python:3.12-slim AS base
ARG KUBECTL_VERSION=stable
ARG TRIVY_VERSION=0.76.0
ARG INSTALL_TRIVY=true
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && arch="$(dpkg --print-architecture)" \
 && if [ "$KUBECTL_VERSION" = stable ]; then KUBECTL_VERSION="$(curl -fsSL https://dl.k8s.io/release/stable.txt)"; fi \
 && curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${arch}/kubectl" \
 && echo "$(curl -fsSL "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${arch}/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c - \
 && chmod 0755 /usr/local/bin/kubectl \
 && if [ "$INSTALL_TRIVY" = true ]; then \
      case "$arch" in amd64) t=Linux-64bit;; arm64) t=Linux-ARM64;; *) echo "unsupported arch" >&2; exit 1;; esac; \
      base="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"; \
      curl -fsSLO "$base/trivy_${TRIVY_VERSION}_${t}.tar.gz" && curl -fsSLO "$base/trivy_${TRIVY_VERSION}_checksums.txt" \
      && grep " trivy_${TRIVY_VERSION}_${t}.tar.gz\$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c - \
      && tar -xzf "trivy_${TRIVY_VERSION}_${t}.tar.gz" -C /usr/local/bin trivy && rm -f trivy_*; \
    fi \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
RUN useradd --system --create-home --uid 10001 kubeshield && mkdir /data && chown kubeshield /data
WORKDIR /app
COPY kubeshield ./kubeshield
COPY web ./web
USER 10001
ENV PYTHONUNBUFFERED=1 KUBESHIELD_HOST=0.0.0.0 KUBESHIELD_DATA_DIR=/data KUBESHIELD_PORT=8080
EXPOSE 8080
VOLUME /data
HEALTHCHECK --interval=30s --timeout=5s CMD ["python", "-c", "import urllib.request as u;u.urlopen(u.Request('http://127.0.0.1:8080/',headers={'Host':'localhost:8080'}))"]
CMD ["python", "-m", "kubeshield"]
