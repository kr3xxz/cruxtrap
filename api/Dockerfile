FROM python:3.11-slim

WORKDIR /app

COPY api/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY api/ api/
COPY db/ db/

RUN useradd -r -s /bin/false cruxtrap && chown -R cruxtrap:cruxtrap /app
USER cruxtrap

EXPOSE 8000
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
