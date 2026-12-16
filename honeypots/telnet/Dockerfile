# Build context: ./honeypots (reuses the SSH honeypot's shell, fake FS and RL agent)
FROM python:3.11-slim

RUN pip install --no-cache-dir 'redis>=5.0,<6' 'hiredis>=2.0,<4' && \
    useradd -r -s /bin/false cruxtrap && mkdir -p /data && chown cruxtrap:cruxtrap /data

WORKDIR /app
COPY ssh/agent.py ssh/commands.py ssh/fakefs.py ssh/state_manager.py ssh/lateral.py ./
COPY session_helper.py infra.py telnet/app.py ./
RUN chown -R cruxtrap:cruxtrap /app
USER cruxtrap

EXPOSE 2323
HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=10s \
    CMD python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 2323), 3); s.close()"
CMD ["python3", "app.py"]
