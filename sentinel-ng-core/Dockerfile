FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    MODEL_DIR=/app/models \
    ATTACHMENT_DIR=/data/attachments

# System dependencies for PostgreSQL drivers and ML wheels; curl for health checks
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libpq-dev \
        python3-dev \
        curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY . .

# Run as an unprivileged user with a fixed UID (matches runAsUser in Kubernetes)
RUN useradd --create-home --uid 10001 sentinel \
    && mkdir -p /app/data /app/models /tmp/sentinel /tmp/sentinel_models /data/attachments \
    && chown -R sentinel:sentinel /app /tmp/sentinel /tmp/sentinel_models /data
# Numeric, so Kubernetes can verify runAsNonRoot (a name cannot be checked)
USER 10001

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsS http://localhost:8000/health || exit 1

CMD ["python", "-m", "app.main"]
