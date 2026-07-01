FROM python:3.11-slim
RUN pip install --no-cache-dir redis hiredis && \
    useradd -m honeypot
WORKDIR /app
COPY smb/smb_honeypot.py session_helper.py .
RUN chown -R honeypot:honeypot /app
USER honeypot
EXPOSE 445
CMD ["python", "smb_honeypot.py"]
