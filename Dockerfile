# Multi-stage reproducible build for VoiceGuard (React UI + FastAPI + WorkerPool)
FROM node:20-alpine AS frontend-builder
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim AS runtime
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VOICEGUARD_HOST=0.0.0.0 \
    VOICEGUARD_PORT=8000 \
    DATABASE_URL=sqlite:///./voiceguard.db \
    SEED_ON_STARTUP=true

COPY requirements.lock pyproject.toml ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.lock

COPY src/ ./src/
COPY scripts/ ./scripts/
COPY datasets/ ./datasets/
COPY --from=frontend-builder /frontend/dist ./frontend/dist

RUN mkdir -p /app/data && \
    useradd --create-home --shell /bin/bash voiceguard && \
    chown -R voiceguard:voiceguard /app
USER voiceguard

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health')" || exit 1

CMD ["python", "-m", "scripts.run_platform"]
