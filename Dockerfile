FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8000 \
    APP_ENV=development \
    LEDGER_DB_PATH=/tmp/x402_ledger.db \
    SWARM_STAGE=4

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server ./server
COPY swarm ./swarm
COPY finance ./finance
COPY benchmarks ./benchmarks
COPY scripts ./scripts
COPY server.json .

RUN useradd --create-home --shell /usr/sbin/nologin x402user && \
    chown -R x402user:x402user /app

USER x402user

EXPOSE 8000

CMD ["python", "-m", "server.main"]
