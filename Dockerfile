FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY . /app/

RUN sed -i 's/\r$//' /app/scripts/docker_entrypoint.sh \
    && chmod 0755 /app/scripts/docker_entrypoint.sh \
    && useradd --create-home --shell /bin/bash trustvault \
    && mkdir -p /app/staticfiles /app/.secrets \
    && chown -R trustvault:trustvault /app

USER trustvault

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/health/', timeout=3)" || exit 1

ENTRYPOINT ["/app/scripts/docker_entrypoint.sh"]
