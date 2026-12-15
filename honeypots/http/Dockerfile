FROM python:3.11-slim
RUN pip install --no-cache-dir 'flask>=3.0,<4' 'redis>=5.0,<6' 'hiredis>=2.0,<4' 'waitress>=2.1,<4' && \
    useradd -m honeypot
WORKDIR /app
COPY http/app.py session_helper.py .
RUN mkdir -p templates
COPY http/templates/login.html templates/
RUN chown -R honeypot:honeypot /app
USER honeypot
EXPOSE 8080
CMD ["python", "-m", "waitress", "--port=8080", "--host=0.0.0.0", "--threads=16", "app:app"]
