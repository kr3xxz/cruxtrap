# Build context: ./honeypots
FROM python:3.11-slim

RUN pip install --no-cache-dir 'redis>=5.0,<6' 'hiredis>=2.0,<4' 'cryptography>=42,<47' && \
    useradd -r -s /bin/false cruxtrap

WORKDIR /app
COPY session_helper.py infra.py rdp/ntlm.py rdp/app.py ./
USER cruxtrap

ENV RDP_CERT_DIR=/tmp
EXPOSE 3389
HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=15s \
    CMD python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 3389), 3); s.close()"
CMD ["python3", "app.py"]
