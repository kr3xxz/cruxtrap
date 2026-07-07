FROM python:3.11-slim
RUN pip install --no-cache-dir redis hiredis pydantic-settings structlog && \
    useradd -m honeypot
WORKDIR /app
COPY honeypots/telnet/telnet_honeypot.py honeypots/telnet/fake_commands.py honeypots/session_helper.py ./
COPY deception/ deception/
RUN chown -R honeypot:honeypot /app
USER honeypot
EXPOSE 23
CMD ["python", "telnet_honeypot.py"]
