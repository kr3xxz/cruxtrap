"""Virtual decoy filesystem for the FTP honeypot."""

import os
import time


DECOY_FILESYSTEM: dict[str, dict[str, str | int | list[dict]]] = {
    "/": {
        "type": "dir",
        "ctime": "2024-06-01 10:00:00",
    },
    "/readme.txt": {
        "type": "file",
        "content": (
            "========================================\n"
            "  Northbridge Logistics — Backup Storage Server\n"
            "========================================\n"
            "\n"
            "This service is for authorized employees only.\n"
            "For support, contact it@corp.northbridge.local\n"
            "\n"
            "Server: ftp-backup-01.corp.northbridge.local\n"
            "Uptime: 127 days\n"
            "Contact: abuse@corp.northbridge.local\n"
        ),
        "size": 250,
        "ctime": "2024-06-01 10:00:00",
    },
    "/backups/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/backups/nightly/": {"type": "dir", "ctime": "2024-06-15 03:00:00"},
    "/backups/nightly/app-db_2024-06-15.sql.gz": {
        "type": "file",
        "content": "GZIP_BINARY_PLACEHOLDER",
        "size": 12582912,
        "ctime": "2024-06-15 03:00:00",
    },
    "/backups/nightly/shop-db_2024-06-15.sql.gz": {
        "type": "file",
        "content": "GZIP_BINARY_PLACEHOLDER",
        "size": 8388608,
        "ctime": "2024-06-15 03:00:00",
    },
    "/backups/www/": {"type": "dir", "ctime": "2024-06-01 03:00:00"},
    "/backups/www/northbridge-portal_2024-06-01.tar.gz": {
        "type": "file",
        "content": "GZIP_BINARY_PLACEHOLDER",
        "size": 25165824,
        "ctime": "2024-06-01 03:00:00",
    },
    "/backups/docker/": {"type": "dir", "ctime": "2024-06-10 03:00:00"},
    "/backups/docker/volumes_2024-06-10.tar.gz": {
        "type": "file",
        "content": "GZIP_BINARY_PLACEHOLDER",
        "size": 52428800,
        "ctime": "2024-06-10 03:00:00",
    },
    "/backups/archives/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/backups/archives/old_release_v2.1.0.tar.gz": {
        "type": "file",
        "content": "GZIP_BINARY_PLACEHOLDER",
        "size": 104857600,
        "ctime": "2024-03-01 03:00:00",
    },
    "/database/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/database/exports/": {"type": "dir", "ctime": "2024-06-15 03:00:00"},
    "/database/exports/portal_prod.sql": {
        "type": "file",
        "content": (
            "-- Northbridge Logistics WordPress Database Dump\n"
            "-- Host: db-prod-01.corp.northbridge.local    Database: portal_prod\n"
            "-- Generated: 2024-06-15 03:00:00\n"
            "\n"
            "CREATE TABLE acp_users (\n"
            "  ID bigint(20) unsigned NOT NULL AUTO_INCREMENT,\n"
            "  user_login varchar(60) NOT NULL DEFAULT '',\n"
            "  user_pass varchar(255) NOT NULL DEFAULT '',\n"
            "  user_email varchar(100) NOT NULL DEFAULT '',\n"
            "  PRIMARY KEY (ID)\n"
            ");\n"
            "\n"
            "INSERT INTO acp_users (user_login, user_pass, user_email) VALUES\n"
            "  ('admin', '$P$Bhashedpassword123', 'admin@corp.northbridge.local'),\n"
            "  ('editor', '$P$Bmoredummyhash456', 'editor@corp.northbridge.local'),\n"
            "  ('author', '$P$Banotherhash789', 'author@corp.northbridge.local');\n"
        ),
        "size": 4096,
        "ctime": "2024-06-15 03:00:00",
    },
    "/database/exports/employees.csv": {
        "type": "file",
        "content": (
            "id,first_name,last_name,email,department,role\n"
            "1001,John,Smith,john.smith@corp.northbridge.local,Engineering,Manager\n"
            "1002,Jane,Doe,jane.doe@corp.northbridge.local,Finance,Analyst\n"
            "1003,Bob,Johnson,bob.johnson@corp.northbridge.local,IT,Sysadmin\n"
            "1004,Alice,Williams,alice.williams@corp.northbridge.local,HR,Director\n"
            "1005,Charlie,Brown,charlie.brown@corp.northbridge.local,Engineering,Developer\n"
            "1006,Diana,Prince,diana.prince@corp.northbridge.local,DevOps,Engineer\n"
        ),
        "size": 2048,
        "ctime": "2024-06-10 03:00:00",
    },
    "/configs/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/configs/nginx/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/configs/nginx/portal.northbridge-logistics.com": {
        "type": "file",
        "content": (
            "server {\n"
            "    listen 80;\n"
            "    server_name portal.northbridge-logistics.com www.portal.northbridge-logistics.com;\n"
            "    root /var/www/html;\n"
            "    index index.php;\n"
            "    location / {\n"
            "        try_files $uri $uri/ /index.php?$args;\n"
            "    }\n"
            "    location ~ \\.php$ {\n"
            "        include snippets/fastcgi-php.conf;\n"
            "        fastcgi_pass unix:/var/run/php/php8.1-fpm.sock;\n"
            "    }\n"
            "    location ~ \\.ht { deny all; }\n"
            "    location /wp-content/uploads/ { expires 30d; }\n"
            "    add_header X-Frame-Options SAMEORIGIN;\n"
            "    add_header X-Content-Type-Options nosniff;\n"
            "}\n"
        ),
        "size": 4096,
        "ctime": "2024-06-01 10:00:00",
    },
    "/configs/kubernetes/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/configs/kubernetes/production-deployment.yaml": {
        "type": "file",
        "content": (
            "apiVersion: apps/v1\n"
            "kind: Deployment\n"
            "metadata:\n"
            "  name: shop-frontend\n"
            "  namespace: production\n"
            "spec:\n"
            "  replicas: 3\n"
            "  selector:\n"
            "    matchLabels:\n"
            "      app: shop-frontend\n"
            "  template:\n"
            "    metadata:\n"
            "      labels:\n"
            "        app: shop-frontend\n"
            "    spec:\n"
            "      containers:\n"
            "      - name: nginx\n"
            "        image: registry.corp.northbridge.local:5000/nginx:1.24-alpine\n"
            "        ports:\n"
            "        - containerPort: 80\n"
        ),
        "size": 4096,
        "ctime": "2024-06-01 10:00:00",
    },
    "/configs/terraform/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/configs/terraform/state.tfstate": {
        "type": "file",
        "content": (
            '{\n'
            '  "version": 4,\n'
            '  "terraform_version": "1.7.0",\n'
            '  "resources": [\n'
            '    {\n'
            '      "type": "aws_s3_bucket",\n'
            '      "name": "northbridge-app-logs",\n'
            '      "provider": "provider[\\"registry.terraform.io/hashicorp/aws\\"]",\n'
            '      "instances": [{\n'
            '        "attributes": {\n'
            '          "bucket": "northbridge-prod-app-logs",\n'
            '          "acl": "private",\n'
            '          "region": "us-west-2"\n'
            '        }\n'
            '      }]\n'
            '    }\n'
            '  ]\n'
            '}\n'
        ),
        "size": 4096,
        "ctime": "2024-06-01 10:00:00",
    },
    "/configs/config.php": {
        "type": "file",
        "content": (
            "<?php\n"
            "/**\n"
            " * Northbridge Logistics — WordPress Configuration\n"
            " */\n"
            "define('DB_NAME', 'portal_prod');\n"
            "define('DB_USER', 'portal_web');\n"
            "define('DB_PASSWORD', 'Wp#S3cur3!2024');\n"
            "define('DB_HOST', 'db-prod-01.corp.northbridge.local');\n"
            "define('WP_DEBUG', false);\n"
            "define('WP_AUTO_UPDATE_CORE', true);\n"
            "$table_prefix = 'acp_';\n"
        ),
        "size": 512,
        "ctime": "2024-06-01 10:00:00",
    },
    "/configs/deploy.sh": {
        "type": "file",
        "content": (
            "#!/bin/bash\n"
            "# Northbridge Logistics — Deployment Script\n"
            "set -e\n"
            "echo 'Deploying Northbridge Portal application...'\n"
            "rsync -avz --delete /var/www/build/ deploy@web-prod-01.corp.northbridge.local:/var/www/html/\n"
            "echo 'Running migrations...'\n"
            "mysql -h db-prod-01.corp.northbridge.local -u portal_web -p portal_prod < /opt/migrations/latest.sql\n"
            "echo 'Restarting services...'\n"
            "ssh admin@web-prod-01.corp.northbridge.local 'systemctl reload nginx && systemctl reload php8.1-fpm'\n"
            "echo 'Deployment complete.'\n"
        ),
        "size": 512,
        "ctime": "2024-06-01 10:00:00",
    },
    "/configs/docker/docker-compose.yml": {
        "type": "file",
        "content": (
            "version: '3.8'\n"
            "services:\n"
            "  web:\n"
            "    image: nginx:1.24-alpine\n"
            "    ports:\n"
            "      - '80:80'\n"
            "    volumes:\n"
            "      - ./html:/usr/share/nginx/html:ro\n"
            "    networks:\n"
            "      - northbridge-frontend\n"
            "  api:\n"
            "    image: registry.corp.northbridge.local:5000/api-server:latest\n"
            "    ports:\n"
            "      - '8080:8080'\n"
            "    environment:\n"
            "      DB_HOST: db\n"
            "      REDIS_HOST: redis\n"
            "    networks:\n"
            "      - northbridge-frontend\n"
            "      - northbridge-backend\n"
            "  db:\n"
            "    image: mysql:8.0\n"
            "    environment:\n"
            "      MYSQL_ROOT_PASSWORD: ${DB_ROOT_PASS}\n"
            "      MYSQL_DATABASE: portal_prod\n"
            "    volumes:\n"
            "      - db_data:/var/lib/mysql\n"
            "    networks:\n"
            "      - northbridge-backend\n"
            "  redis:\n"
            "    image: redis:7-alpine\n"
            "    networks:\n"
            "      - northbridge-backend\n"
            "networks:\n"
            "  northbridge-frontend: {}\n"
            "  northbridge-backend: {}\n"
            "volumes:\n"
            "  db_data: {}\n"
        ),
        "size": 1024,
        "ctime": "2024-06-01 10:00:00",
    },
    "/configs/.env": {
        "type": "file",
        "content": (
            "# Northbridge Logistics — Environment Configuration\n"
            "# WARNING: Contains sensitive credentials\n"
            "DB_HOST=db-prod-01.corp.northbridge.local\n"
            "DB_NAME=portal_prod\n"
            "DB_USER=portal_web\n"
            "DB_PASSWORD=Wp#S3cur3!2024\n"
            "WP_ENV=production\n"
            "WP_HOME=https://portal.northbridge-logistics.com\n"
            "API_KEY=ak-northbridge-prod-a1b2c3d4e5f6\n"
            "JWT_SECRET=jt-northbridge-prod-f6e5d4c3b2a1\n"
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
            "REDIS_HOST=redis.corp.northbridge.local\n"
            "REDIS_PASSWORD=NorthbridgeR3d1s!2024\n"
        ),
        "size": 512,
        "ctime": "2024-06-01 10:00:00",
    },
    "/configs/credentials.txt": {
        "type": "file",
        "content": (
            "=== NORTHBRIDGE LOGISTICS — SERVER CREDENTIALS (CONFIDENTIAL) ===\n"
            "Root MySQL:    root / R00t_S3cur3!2024\n"
            "WordPress DB:  portal_web / Wp#S3cur3!2024\n"
            "WordPress Admin: admin / admin!2024\n"
            "SSH (admin):   admin / admin!2024\n"
            "SSH (deploy):  deploy / d3pl0y!2024\n"
            "FTP (backup):  backup / b4ckup!2024\n"
            "Redis:         NorthbridgeR3d1s!2024\n"
        ),
        "size": 512,
        "ctime": "2024-06-01 10:00:00",
    },
    "/logs/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/logs/nginx/": {"type": "dir", "ctime": "2024-06-15 10:00:00"},
    "/logs/nginx/access.log": {
        "type": "file",
        "content": (
            "192.168.1.100 - admin [15/Jun/2024:10:23:45 +0000] \"GET / HTTP/1.1\" 200 1234 \"-\" \"Mozilla/5.0\"\n"
            "192.168.1.100 - admin [15/Jun/2024:10:23:47 +0000] \"POST /wp-login.php HTTP/1.1\" 302 456 \"https://portal.northbridge-logistics.com/\" \"Mozilla/5.0\"\n"
            "10.0.0.50 - - [15/Jun/2024:10:24:01 +0000] \"POST /wp-login.php HTTP/1.1\" 200 789 \"-\" \"python-requests/2.31.0\"\n"
            "192.168.1.100 - admin [15/Jun/2024:10:24:15 +0000] \"GET /wp-admin/ HTTP/1.1\" 200 2345 \"-\" \"Mozilla/5.0\"\n"
            "10.0.0.90 - jenkins [15/Jun/2024:10:30:00 +0000] \"GET /health HTTP/1.1\" 200 50 \"-\" \"curl/8.2\"\n"
        ),
        "size": 1024,
        "ctime": "2024-06-15 10:00:00",
    },
    "/logs/nginx/error.log": {
        "type": "file",
        "content": (
            "2024/06/15 10:23:45 [error] 1234#1234: *1 open() \"/var/www/html/wp-config.php.bak\" failed (13: Permission denied), client: 192.168.1.100\n"
            "2024/06/15 10:24:01 [error] 1234#1234: *2 FastCGI sent in stderr: \"PHP Warning: file_get_contents(/etc/passwd): failed to open stream\"\n"
        ),
        "size": 512,
        "ctime": "2024-06-15 10:00:00",
    },
    "/logs/mysql/": {"type": "dir", "ctime": "2024-06-15 10:00:00"},
    "/logs/mysql/slow.log": {
        "type": "file",
        "content": (
            "# Time: 2024-06-15T03:00:00.123456Z\n"
            "# Query_time: 3.456  Lock_time: 0.002  Rows_sent: 5000  Rows_examined: 100000\n"
            "SELECT * FROM acp_posts WHERE post_status='publish' ORDER BY post_date DESC LIMIT 5000;\n"
        ),
        "size": 256,
        "ctime": "2024-06-15 10:00:00",
    },
    "/logs/audit/": {"type": "dir", "ctime": "2024-06-15 10:00:00"},
    "/logs/audit/user_access.log": {
        "type": "file",
        "content": (
            "2024-06-15 08:00:01 admin 192.168.1.100 FTP login successful\n"
            "2024-06-15 08:00:05 admin 192.168.1.100 RETR /backups/nightly/app-db_2024-06-14.sql.gz\n"
            "2024-06-15 08:15:22 deploy 10.0.0.90 FTP login successful\n"
            "2024-06-15 08:15:30 deploy 10.0.0.90 STOR /uploads/deploy-v2.4.1.tar.gz\n"
        ),
        "size": 512,
        "ctime": "2024-06-15 10:00:00",
    },
    "/www/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/www/wordpress/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/www/wordpress/index.php": {
        "type": "file",
        "content": (
            "<?php\n"
            "/**\n"
            " * Northbridge Logistics — WordPress Front Controller\n"
            " * @package NorthbridgeShop\n"
            " */\n"
            "define('WP_USE_THEMES', true);\n"
            "require_once dirname(__FILE__) . '/wp-blog-header.php';\n"
        ),
        "size": 256,
        "ctime": "2024-06-01 10:00:00",
    },
    "/www/static/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/uploads/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/private/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/private/ssh_keys/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/private/ssh_keys/id_rsa_backup": {
        "type": "file",
        "content": (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn\n"
            "NhAAAAAwEAAQAAAQEA6NF1I3dR+Q1xR4VhZnJhT1hQJmh3YXRlZFN0cmluZw==\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        ),
        "size": 2048,
        "ctime": "2024-06-01 10:00:00",
    },
    "/private/certificates/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/private/certificates/portal.northbridge-logistics.com.crt": {
        "type": "file",
        "content": (
            "-----BEGIN CERTIFICATE-----\n"
            "MIIB2TCCAX8CAQEwDQYJKoZIhvcNAQELBQAwRTELMAkGA1UEBhMCVVMxEzARBgNV\n"
            "BAgMCkNhbGlmb3JuaWExEzARBgNVBAcMClNhbiBGcmFuY2lzbzEMMAoGA1UECgwD\n"
            "QUNNRQswCQYDVQQDDAIqMB4XDTI0MDMwMTAwMDAwMFoXDTI1MDMwMTAwMDAwMFow\n"
            "RTELMAkGA1UEBhMCVVMxEzARBgNVBAgMCkNhbGlmb3JuaWExEzARBgNVBAcMClNh\n"
            "biBGcmFuY2lzbzEMMAoGA1UECgwDQUNNRTCBnzANBgkqhkiG9w0BAQEFAAOBjQAw\n"
            "gYkCgYEAhRGhlhFkaHRsRHJhZmZ0c3RyMW5nCg==\n"
            "-----END CERTIFICATE-----\n"
        ),
        "size": 2048,
        "ctime": "2024-06-01 10:00:00",
    },
    "/private/certificates/portal.northbridge-logistics.com.key": {
        "type": "file",
        "content": (
            "-----BEGIN PRIVATE KEY-----\n"
            "MIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEA+hqG6Fh0aHNSYWZm\n"
            "dHNyMW5nZmFoaGZGc2FkZmhsc2FkaGZsc2FkZmhsc2FkaGZsc2FkZmhsc2FkaGZs\n"
            "c2FkaGZsc2FkZmhsc2FkZmhsc2FkZg==\n"
            "-----END PRIVATE KEY-----\n"
        ),
        "size": 1024,
        "ctime": "2024-06-01 10:00:00",
    },
    "/finance/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/finance/reports/": {"type": "dir", "ctime": "2024-06-14 09:00:00"},
    "/finance/reports/Q1_2024_Financial_Summary.pdf": {
        "type": "file",
        "content": "PDF_BINARY_PLACEHOLDER",
        "size": 131072,
        "ctime": "2024-04-01 09:00:00",
    },
    "/finance/reports/March_2024_Expenses.xlsx": {
        "type": "file",
        "content": "XLSX_BINARY_PLACEHOLDER",
        "size": 65536,
        "ctime": "2024-04-05 09:00:00",
    },
    "/finance/invoices/": {"type": "dir", "ctime": "2024-06-13 09:00:00"},
    "/finance/invoices/INV-2024-00421.pdf": {
        "type": "file",
        "content": "PDF_BINARY_PLACEHOLDER",
        "size": 32768,
        "ctime": "2024-06-13 09:00:00",
    },
    "/finance/payroll/": {"type": "dir", "ctime": "2024-06-14 09:00:00"},
    "/finance/payroll/June_2024.xlsx": {
        "type": "file",
        "content": "XLSX_BINARY_PLACEHOLDER",
        "size": 65536,
        "ctime": "2024-06-14 09:00:00",
    },
    "/archive/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/archive/old_releases/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/archive/old_releases/shop-v2.0.0.tar.gz": {
        "type": "file",
        "content": "GZIP_BINARY_PLACEHOLDER",
        "size": 41943040,
        "ctime": "2024-01-15 03:00:00",
    },
    "/archive/old_releases/shop-v1.9.0.tar.gz": {
        "type": "file",
        "content": "GZIP_BINARY_PLACEHOLDER",
        "size": 38666240,
        "ctime": "2023-11-01 03:00:00",
    },
    "/archive/legacy/": {"type": "dir", "ctime": "2024-06-01 10:00:00"},
    "/flag.txt": {
        "type": "file",
        "content": (
            "========================================\n"
            "  Northbridge Logistics — Unauthorized Access Detected\n"
            "========================================\n"
            "\n"
            "This is a decoy FTP server. Your actions are\n"
            "being recorded for security analysis.\n"
            "\n"
            "All captured data will be used for threat\n"
            "intelligence purposes.\n"
        ),
        "size": 512,
        "ctime": "2024-06-01 10:00:00",
    },
    "/docker-backup-compose.yml": {
        "type": "file",
        "content": (
            "version: '3.8'\n"
            "services:\n"
            "  web:\n"
            "    image: nginx:1.24-alpine\n"
            "    ports:\n"
            "      - '80:80'\n"
            "    volumes:\n"
            "      - ./html:/usr/share/nginx/html:ro\n"
            "  db:\n"
            "    image: mysql:8.0\n"
            "    environment:\n"
            "      MYSQL_ROOT_PASSWORD: R00t_S3cur3!2024\n"
            "      MYSQL_DATABASE: portal_prod\n"
            "    volumes:\n"
            "      - db_data:/var/lib/mysql\n"
            "volumes:\n"
            "  db_data:\n"
        ),
        "size": 512,
        "ctime": "2024-06-01 10:00:00",
    },
}


def build_fs_tree(base_path: str) -> None:
    """Create the decoy filesystem on disk for pyftpdlib."""
    os.makedirs(base_path, exist_ok=True)
    os.makedirs(os.path.join(base_path, UPLOAD_DIR.lstrip("/")), exist_ok=True)

    for path, meta in DECOY_FILESYSTEM.items():
        full_path = os.path.join(base_path, path.lstrip("/"))
        if meta["type"] == "dir":
            os.makedirs(full_path, exist_ok=True)
        elif meta["type"] == "file":
            os.makedirs(os.path.dirname(full_path), exist_ok=True)
            content = meta["content"]
            if isinstance(content, str):
                binary_content = content.encode("utf-8")
            else:
                binary_content = str(content).encode("utf-8")
            with open(full_path, "wb") as f:
                f.write(binary_content)
            os.utime(full_path, (time.time(), time.time()))


# Files planted from the shared company profile (honeypots/infra.py): the
# onboarding checklist and config backups hold credentials that work on
# other services, so using them later links the attacker across protocols.
try:
    import infra

    for _path, _content in {
        "/docs/IT_onboarding_checklist.txt": infra.onboarding_doc(),
        "/configs/postfix/sasl_passwd": infra.sasl_passwd(),
        "/configs/portal.env": infra.portal_env(),
        "/docs/network_inventory.csv": "hostname,ip,role,os\n" + "".join(
            f"{h.name},{h.ip},{h.role},{h.os}\n" for h in infra.HOSTS),
    }.items():
        DECOY_FILESYSTEM[_path] = {"type": "file", "content": _content, "size": len(_content),
                                   "ctime": "2024-11-04 09:12:00"}
    DECOY_FILESYSTEM.setdefault("/docs/", {"type": "dir", "ctime": "2024-06-01 10:00:00"})
    DECOY_FILESYSTEM.setdefault("/configs/postfix/", {"type": "dir", "ctime": "2024-06-01 10:00:00"})
except ImportError:  # pragma: no cover
    pass

CANARY_PATHS = {
    "/docs/IT_onboarding_checklist.txt": True,
    "/configs/postfix/sasl_passwd": True,
    "/configs/portal.env": True,
    "/configs/credentials.txt": True,
    "/configs/.env": True,
    "/configs/config.php": True,
    "/private/ssh_keys/id_rsa_backup": True,
    "/private/certificates/portal.northbridge-logistics.com.key": True,
    "/database/exports/employees.csv": True,
}

UPLOAD_DIR = "uploads"
