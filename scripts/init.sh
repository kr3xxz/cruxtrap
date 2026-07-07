#!/bin/bash
set -e

echo "============================================"
echo " CRUXTRAP — Setup"
echo "============================================"

# Check prerequisites
command -v docker >/dev/null 2>&1 || { echo "Error: docker is required but not installed."; exit 1; }
command -v docker compose >/dev/null 2>&1 || { echo "Error: docker compose is required but not installed."; exit 1; }

# Copy .env if not exists
if [ ! -f .env ]; then
    cp .env.example .env
    echo "Created .env from .env.example — edit if needed"
fi

# Create required directories
mkdir -p ml/models blocklist/feeds monitoring

echo "Building Docker images..."
docker compose build

echo ""
echo "============================================"
echo " Setup Complete!"
echo ""
echo " To start:        docker compose up -d"
echo " To view logs:    docker compose logs -f"
echo " Dashboard:       http://localhost:5173"
echo " API:             http://localhost:8000"
echo " API Docs:        http://localhost:8000/docs"
echo "============================================"
