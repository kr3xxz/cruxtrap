FROM python:3.11-slim

RUN pip install --no-cache-dir 'pyftpdlib>=2.0.1,<3' 'redis>=5.0,<6' 'hiredis>=2.0,<4'

WORKDIR /app

COPY ftp/ .
COPY session_helper.py .

RUN mkdir -p /var/ftp /var/ftp/public /var/ftp/uploads

EXPOSE 2121
EXPOSE 50000-50100
CMD ["python", "app.py"]
