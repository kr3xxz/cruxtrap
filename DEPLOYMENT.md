# Acme Corp — Enterprise Deception Narrative

## Company Identity

| Field | Value |
|-------|-------|
| Company | Acme Corp |
| Industry | E-commerce / Retail Technology |
| Internal Domain | acme.corp |
| Public Domain | shop.acmecorp.com |
| HQ | 200 Montgomery St, San Francisco, CA 94104 |
| Employees | ~200 |
| Tech Stack | LAMP/LEMP, Kubernetes, Docker, PostgreSQL, Redis |

## Infrastructure

| Machine | Role | Hostname | IP |
|---------|------|----------|----|
| SSH | Application server | app-01.acme.corp | 192.168.1.10 |
| HTTP | E-commerce WordPress | shop.acmecorp.com | 192.168.1.20 |
| FTP | Backup storage server | backup-storage-01.acme.corp | 192.168.1.30 |

## Internal Services (10.0.0.0/24)

| Service | Hostname | IP | Port |
|---------|----------|----|------|
| Primary DB | db-primary.acme.corp | 10.0.0.10 | 3306 |
| DB Replica | db-replica.acme.corp | 10.0.0.11 | 3306 |
| PostgreSQL | pg-primary.acme.corp | 10.0.0.12 | 5432 |
| Redis Cache | redis.acme.corp | 10.0.0.20 | 6379 |
| Monitoring | monitoring.acme.corp | 10.0.0.30 | 9090 |
| Logging | logs.acme.corp | 10.0.0.31 | 9200 |
| LDAP | ldap.acme.corp | 10.0.0.40 | 389 |
| Docker Registry | registry.acme.corp | 10.0.0.50 | 5000 |
| Git Server | git.acme.corp | 10.0.0.60 | 22 |
| Object Storage | storage.acme.corp | 10.0.0.70 | 9000 |
| K8s API | k8s-api.acme.corp | 10.0.0.80 | 6443 |
| K8s Staging | k8s-staging.acme.corp | 10.0.0.81 | 6443 |
| CI/CD | jenkins.acme.corp | 10.0.0.90 | 8080 |
| Artifactory | artifacts.acme.corp | 10.0.0.91 | 8081 |
| Vault | vault.acme.corp | 10.0.0.100 | 8200 |

## Users

| Username | UID | Role | Auth Method | Password |
|----------|-----|------|-------------|----------|
| root | 0 | System admin | SSH key only | — |
| admin | 1000 | IT administrator | SSH key + password | admin!2024 |
| deploy | 1001 | CI/CD deployment | SSH key + password | d3pl0y!2024 |
| jenkins | 1002 | CI/CD service | SSH key | — |
| backup | 1003 | Backup operator | password | b4ckup!2024 |
| git | 1004 | Git hosting | SSH key | — |
| monitoring | 1005 | Monitoring service | SSH key | — |
| www-data | 33 | Web server | system | — |
| mysql | 102 | Database | system | — |
| postgres | 103 | PostgreSQL | system | — |
| redis | 104 | Redis | system | — |
| nginx | 105 | Nginx | system | — |

## User Passwords (Cross-Honeypot Consistency)

| Username | SSH | HTTP (WP) | FTP | Notes |
|----------|-----|-----------|-----|-------|
| admin | admin!2024 | admin!2024 | admin!2024 | Same across all |
| deploy | d3pl0y!2024 | — | d3pl0y!2024 | Same across SSH/FTP |
| backup | b4ckup!2024 | b4ckup!2024 | b4ckup!2024 | Same across all |
| root | key only | t00r!2024 | t00r!2024 | HTTP/FTP match |
| jenkins | key only | — | — | — |

## WordPress Deployment

| Field | Value |
|-------|-------|
| Site Title | Acme Corp Shop Blog |
| Tagline | E-commerce Platform Updates & Announcements |
| WP Admin | admin / admin!2024 |
| DB Name | acme_wordpress |
| DB User | acme_wp_user |
| DB Password | Wp#S3cur3!2024 |
| Table Prefix | acp_ |

## FTP Backup Server Structure

```
/
├── backups/
│   ├── nightly/          # Daily system backups
│   ├── database/         # DB dumps (wordpress, erp, crm)
│   ├── www/              # Web server backups
│   ├── docker/           # Docker volume backups
│   └── archives/         # Compressed historical backups
├── database/
│   ├── exports/          # CSV/JSON data exports
│   └── schemas/          # DB schema files
├── configs/
│   ├── nginx/            # Nginx site configs
│   ├── kubernetes/       # K8s manifests
│   ├── terraform/        # Terraform state files
│   └── docker/           # Docker compose files
├── finance/
│   ├── reports/          # Monthly financial reports
│   ├── invoices/         # Customer invoices
│   └── payroll/          # Payroll exports
├── www/
│   ├── wordpress/        # WP content backup
│   └── static/           # Static assets
├── private/
│   ├── ssh_keys/         # Backup SSH keys
│   └── certificates/     # SSL certificate backups
├── logs/
│   ├── nginx/            # Nginx access/error logs
│   ├── mysql/            # Slow query logs
│   └── audit/            # User access logs
└── archive/
    ├── old_releases/     # Previous application versions
    └── legacy/           # Legacy system backups
```

## Canary Tokens

| Token Prefix | Purpose | Honeypot |
|-------------|---------|----------|
| CT-ssh- | SSH interactions | SSH |
| CT-http- | HTTP interactions | HTTP |
| CT-ftp- | FTP interactions | FTP |

## SSL/TLS

| Certificate | Common Name | SANs | Used By |
|-------------|-------------|------|---------|
| app-01 cert | app-01.acme.corp | app-01.acme.corp, *.acme.corp | SSH |
| shop cert | shop.acmecorp.com | shop.acmecorp.com, www.shop.acmecorp.com | HTTP |
| backup cert | backup-storage-01.acme.corp | backup-storage-01.acme.corp | FTP |

## MITRE ATT&CK Alignment

Each honeypot is designed to capture:

| Technique | ID | Honeypot |
|-----------|-----|----------|
| SSH Brute Force | T1110 | SSH |
| WordPress Scanning | T1595.002 | HTTP |
| File Discovery | T1083 | FTP |
| Data from Local System | T1005 | All |
