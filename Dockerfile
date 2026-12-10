# MALTRACE in a Linux container: the whole platform, with disk analysis (pytsk3) available.
# Build and run with:  docker compose up -d --build     (see docker-compose.yml)
#
# Nothing uploaded is executed in this container. Dynamic analysis still runs only in your
# own CAPEv2 sandbox, configured with the SANDBOX_* settings.

# ---- dashboard -------------------------------------------------------------------
FROM node:24-slim AS dashboard
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- server ----------------------------------------------------------------------
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8000 \
    DATA_DIR=/data \
    DATABASE_PATH=/data/investigations.db \
    UPLOADS_DIR=/data/quarantine_uploads \
    LOG_DIR=/data/logs

WORKDIR /app
COPY requirements.txt ./
COPY static_analysis_engine/requirements.txt static_analysis_engine/
# Prebuilt packages only; on Linux this includes pytsk3 (The Sleuth Kit)
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt

COPY backend/ backend/
COPY static_analysis_engine/ static_analysis_engine/
COPY run_server.py ./
COPY --from=dashboard /app/frontend/dist frontend/dist

# Run as an ordinary user; the database, evidence and logs live in /data (a volume)
RUN useradd --create-home --uid 10001 maltrace && mkdir -p /data && chown maltrace:maltrace /data
USER maltrace
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4)"

CMD ["python", "run_server.py"]
