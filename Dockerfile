FROM python:3.13-slim

LABEL org.opencontainers.image.title="aegis-open" \
      org.opencontainers.image.description="Zero-dependency, offline-first cyber defense platform (Audit, RBVM, FIM, Memory Hunt, Behavioral NDR, GRC/SARIF, SBOM & Defensive MCP)" \
      org.opencontainers.image.source="https://github.com/joaocunhaciberseguranca-glitch/aegis-open" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_OPEN_DB=/data/aegis.db

RUN useradd --system --create-home --shell /usr/sbin/nologin aegis \
    && mkdir -p /app /data \
    && chown -R aegis:aegis /app /data

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY aegis_open ./aegis_open
COPY samples ./samples

RUN pip install --no-cache-dir --no-deps .

USER aegis
ENTRYPOINT ["aegis-open"]
CMD ["--help"]
