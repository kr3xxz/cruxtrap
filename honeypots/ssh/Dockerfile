# Build context: ./honeypots (needs the shared infra.py next to ssh/)
FROM python:3.11-slim

WORKDIR /app

COPY ssh/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY ssh/*.py infra.py ./

RUN useradd -r -s /bin/false cruxtrap && \
    mkdir -p /data && \
    chown -R cruxtrap:cruxtrap /app /data

USER cruxtrap

EXPOSE 2222 8080

HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=15s \
    CMD python3 -c "import socket; s=socket.socket(); s.settimeout(3); s.connect(('127.0.0.1', 2222)); s.close()"

CMD ["python3", "-m", "ssh_server"]
