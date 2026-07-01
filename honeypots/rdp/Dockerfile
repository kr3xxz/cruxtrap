FROM python:3.11-slim
RUN pip install --no-cache-dir redis hiredis && \
    useradd -m honeypot
WORKDIR /app
COPY rdp/rdp_honeypy.py session_helper.py .
RUN chown -R honeypot:honeypot /app
USER honeypot
EXPOSE 3389
CMD ["python", "rdp_honeypy.py"]
