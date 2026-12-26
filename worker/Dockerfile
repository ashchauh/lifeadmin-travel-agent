FROM python:3.12-slim

# Targets UID/GID 10001 for Cloud Run GCSFuse mount-options (uid=10001,gid=10001) alignment on /mnt/profiles.
RUN groupadd --gid 10001 app && \
    useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin app

WORKDIR /srv

RUN apt-get update && apt-get install -y --no-install-recommends \
    wget \
    gnupg \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && \
    playwright install --with-deps chromium && \
    chmod -R a+rX /ms-playwright && \
    mkdir -p /mnt/profiles /tmp/profile-work && \
    chown 10001:10001 /mnt/profiles /tmp/profile-work

COPY --chown=app:app browser_worker.py security.py ./

USER app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=9090 \
    PROFILE_DIR=/mnt/profiles \
    PROFILE_STAGE_DIR=/tmp/profile-work

CMD ["sh", "-c", "uvicorn browser_worker:app --host 0.0.0.0 --port ${PORT}"]
