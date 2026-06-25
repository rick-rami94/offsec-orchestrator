# Minimal, non-root image. Core deps only — the MCP client and orchestration run
# without the heavy optional integrations.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install . \
    && useradd -m -u 10001 offsec \
    && mkdir -p /data && chown offsec:offsec /data

USER offsec

# Durable, integrity-protected state by default inside the container.
ENV OFFSEC_DB_PATH=/data/offsec.db
VOLUME ["/data"]

ENTRYPOINT ["offsec"]
CMD ["--help"]
