# syntax=docker/dockerfile:1

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MCP_HIVE_TRANSPORT=streamable-http \
    MCP_HIVE_HOST=0.0.0.0 \
    MCP_HIVE_PORT=32677 \
    MCP_HIVE_PATH=/mcp \
    MCP_HIVE_LOG_LEVEL=INFO \
    HIVE_SESSION_FILE=/data/session.json

WORKDIR /app

# Create unprivileged user and persistent session directory
RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /app /data

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir .

USER appuser

VOLUME ["/data"]
EXPOSE 32677

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.environ.get('MCP_HIVE_PORT', '32677'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3)"

ENTRYPOINT ["mcp-hive"]
CMD ["serve"]
