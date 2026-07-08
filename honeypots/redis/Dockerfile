FROM python:3.11-slim
RUN pip install --no-cache-dir 'redis>=5.0,<6' 'hiredis>=2.0,<4' && \
    useradd -m honeypot
WORKDIR /app
COPY redis/redis_honeypot.py session_helper.py .
RUN chown -R honeypot:honeypot /app
USER honeypot
EXPOSE 6379
CMD ["python", "redis_honeypot.py"]
