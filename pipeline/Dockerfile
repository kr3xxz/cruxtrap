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
RUN mkdir -p ml/models && chown -R pipeline:pipeline ml/models
ENV PYTHONPATH=/app
USER pipeline
CMD ["python", "-m", "pipeline.main"]
