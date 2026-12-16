FROM python:3.11-slim

RUN pip install --no-cache-dir 'pyftpdlib>=2.0.1,<3' 'redis>=5.0,<6' 'hiredis>=2.0,<4'

WORKDIR /app

COPY ftp/ .
COPY session_helper.py infra.py ./

RUN useradd -r -s /bin/false ftpd && \
    mkdir -p /var/ftp /var/ftp/public /var/ftp/uploads && \
    chown -R ftpd:ftpd /var/ftp /app
USER ftpd

EXPOSE 2121
EXPOSE 50000-50009
HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=10s \
    CMD python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 2121), 3); s.close()"
CMD ["python", "app.py"]
