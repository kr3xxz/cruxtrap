FROM python:3.11-slim
RUN pip install --no-cache-dir redis hiredis && \
    useradd -m honeypot
WORKDIR /app
COPY telnet/telnet_honeypot.py telnet/fake_commands.py session_helper.py ./
RUN chown -R honeypot:honeypot /app
USER honeypot
EXPOSE 23
CMD ["python", "telnet_honeypot.py"]
