FROM python:3.11-slim
RUN pip install --no-cache-dir redis hiredis && \
    useradd -m honeypot
WORKDIR /app
COPY cowrie_bridge.py .
USER honeypot
CMD ["python", "cowrie_bridge.py"]
