# syntax=docker/dockerfile:1
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install the project first so dependency layers survive source-only changes.
COPY pyproject.toml README.md ./
COPY config.py errors.py logging_setup.py main.py services.py text.py ./
COPY bot ./bot
COPY db ./db
COPY ops ./ops
COPY security ./security
COPY webhook ./webhook
RUN pip install --no-cache-dir .

# Runtime user: no login shell and no write access to application code.
RUN groupadd --system --gid 10001 bastion \
    && useradd --system --uid 10001 --gid bastion --home-dir /app --no-create-home bastion \
    && mkdir -p /app/data \
    && chown -R bastion:bastion /app/data

USER bastion

EXPOSE 8081
VOLUME ["/app/data"]

# The health endpoint is served by the webhook FastAPI application. Start the
# service with WEBHOOK_ENABLED=true for this probe to succeed.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8081/healthz', timeout=3)"

CMD ["python", "main.py"]
