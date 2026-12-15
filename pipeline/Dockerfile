FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY pipeline/ pipeline/
COPY db/ db/

RUN useradd -r -s /bin/false cruxtrap && chown -R cruxtrap:cruxtrap /app
USER cruxtrap

CMD ["python", "-m", "pipeline.enricher"]
