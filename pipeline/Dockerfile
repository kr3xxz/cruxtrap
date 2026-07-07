FROM python:3.11-slim AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

FROM python:3.11-slim
RUN useradd -m pipeline
WORKDIR /app
COPY --from=builder /usr/local /usr/local
COPY pipeline/ pipeline/
COPY ml/ ml/
COPY api/ api/
COPY intelligence/ intelligence/
COPY logging_config.py .
COPY scripts/ scripts/
COPY alembic/ alembic/
COPY alembic.ini .
RUN mkdir -p ml/models /data/ioc_store /data/sigma_rules /data/yara_rules /data/reports && \
    chown -R pipeline:pipeline ml/models /data
ENV PYTHONPATH=/app
USER pipeline
CMD ["python", "-m", "pipeline.main"]
