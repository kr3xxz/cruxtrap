# Build context: ./honeypots
FROM python:3.11-slim

RUN pip install --no-cache-dir 'redis>=5.0,<6' 'hiredis>=2.0,<4' && \
    useradd -r -s /bin/false cruxtrap

WORKDIR /app
COPY session_helper.py infra.py mysql/protocol.py mysql/app.py ./
USER cruxtrap

EXPOSE 3306
HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=10s \
    CMD python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 3306), 3); s.close()"
CMD ["python3", "app.py"]
