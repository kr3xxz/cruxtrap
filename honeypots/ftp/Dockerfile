FROM python:3.11-slim
RUN pip install --no-cache-dir pyftpdlib redis hiredis && \
    useradd -m -s /bin/bash honeypot && \
    mkdir -p /home/honeypot/files && \
    echo "honeypot:honeypot" | chpasswd
WORKDIR /home/honeypot
COPY ftp/ftp_honeypot.py session_helper.py .
RUN chown -R honeypot:honeypot /home/honeypot
USER honeypot
EXPOSE 21
CMD ["python", "ftp_honeypot.py"]
