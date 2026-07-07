# Contributing to CRUXTRAP

Welcome! We're thrilled you're interested in contributing to CRUXTRAP, a production-grade deception and threat detection platform.

## Development Setup

### Prerequisites

- **Docker** & **Docker Compose v2**
- **Python 3.11+**
- **Git**
- 4+ CPU cores, 8GB+ RAM recommended

### Quick Start

```bash
git clone <repo-url> cruxtrap
cd cruxtrap
docker compose up -d
```

This builds and starts all 18 services. First build takes 5–10 minutes.

### Running Tests

```bash
python3 -m pytest tests/ -q
```

For frontend tests:

```bash
cd dashboard && npx vitest run
```

### Code Style

This project uses [ruff](https://docs.astral.sh/ruff/) for Python formatting and linting. Run it before committing:

```bash
make lint
# or directly
ruff check . --fix
ruff format .
```

All Python code must pass `ruff check` with no warnings.

## Pull Request Process

1. **Fork** the repository and create your branch from `main`.
2. **Write tests** for any new functionality.
3. **Ensure tests pass** locally (`make test`).
4. **Format your code** with `ruff`.
5. Open a **Pull Request** against the `main` branch.
6. Fill out the PR template completely — describe what changed and why.
7. A maintainer will review your PR. Address any feedback promptly.

### Commit Message Conventions

We follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <description>

[optional body]
[optional footer]
```

Types: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `perf`, `ci`, `build`.

Examples:
```
feat(waf): add rate-limiting for login endpoints
fix(ssh): handle RSA key exchange timeout
docs: add API authentication guide
```

## Need Help?

Open a [GitHub Discussion](https://github.com/your-org/cruxtrap/discussions) or check the existing issues.
