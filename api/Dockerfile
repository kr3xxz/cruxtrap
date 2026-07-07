FROM python:3.11-slim AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

FROM python:3.11-slim
RUN useradd -m api
WORKDIR /app
COPY --from=builder /usr/local /usr/local
COPY api/ api/
COPY ml/ ml/
COPY intelligence/ intelligence/
COPY pipeline/ pipeline/
COPY logging_config.py .
COPY scripts/ scripts/
COPY alembic/ alembic/
COPY alembic.ini .
RUN mkdir -p ml/models && chown -R api:api ml/models
ENV PYTHONPATH=/app
USER api
EXPOSE 8000
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
