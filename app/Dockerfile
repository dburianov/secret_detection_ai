# AI Secret Detection service — runtime image.
#
# Build:  docker build -t secretscan-app .
# Run:    docker run --rm -p 8000:8000 \
#           -v "$PWD/config.yaml:/etc/secretscan/config.yaml:ro" \
#           secretscan-app
#
# git is included because repository scans clone via subprocess; repository
# clones go to tempfile.mkdtemp() under /tmp, so no extra writable paths
# are required for a non-root user.

FROM python:3.14-slim

# git: required for `push-repo` scans. ca-certificates: HTTPS calls to the
# LLM endpoint and git clones over TLS.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Run as an unprivileged user.
RUN useradd --create-home --uid 10001 secretscan

WORKDIR /app

# Install dependencies first for layer caching.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY secretscan/ ./secretscan/
RUN chown -R secretscan:secretscan /app

USER secretscan

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SECRETSCAN_CONFIG=/etc/secretscan/config.yaml

EXPOSE 8000

# Liveness probe; exits non-zero when /health is unreachable.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"]

CMD ["python", "-m", "uvicorn", "secretscan.main:app", "--host", "0.0.0.0", "--port", "8000"]