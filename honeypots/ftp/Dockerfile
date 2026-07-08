FROM python:3.11-slim
RUN pip install --no-cache-dir 'pyftpdlib>=1.5,<2' 'redis>=5.0,<6' 'hiredis>=2.0,<4' && \
    useradd -m -s /bin/bash honeypot && \
    mkdir -p /home/honeypot/files && \
    echo "honeypot:honeypot" | chpasswd
WORKDIR /home/honeypot
COPY ftp/ftp_honeypot.py session_helper.py .
RUN chown -R honeypot:honeypot /home/honeypot
USER honeypot
EXPOSE 21
CMD ["python", "ftp_honeypot.py"]
