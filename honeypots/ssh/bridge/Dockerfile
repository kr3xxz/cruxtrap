FROM python:3.11-slim
RUN pip install --no-cache-dir 'redis>=5.0,<6' 'hiredis>=2.0,<4' && \
    useradd -m honeypot
WORKDIR /app
COPY cowrie_bridge.py .
USER honeypot
CMD ["python", "cowrie_bridge.py"]
