FROM python:3.13-slim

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

USER aegis
ENTRYPOINT ["python", "-m", "aegis_open.cli"]
CMD ["--help"]
