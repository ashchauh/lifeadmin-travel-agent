FROM python:3.12-slim

WORKDIR /srv

RUN apt-get update && apt-get install -y --no-install-recommends \
    wget \
    gnupg \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir fastapi uvicorn playwright && \
    playwright install --with-deps chromium

COPY browser_worker.py security.py ./

ENV PORT=9090
ENV PROFILE_DIR=/mnt/profiles

CMD ["sh", "-c", "uvicorn browser_worker:app --host 0.0.0.0 --port ${PORT}"]
