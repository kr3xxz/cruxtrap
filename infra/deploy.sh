#!/usr/bin/env bash
set -euo pipefail

# CRUXTRAP Honeynet - Deployment Script
# Run this on a fresh VPS to deploy the entire honeynet

echo "=== CRUXTRAP Honeynet Deployment ==="
echo ""

# Check prerequisites
for cmd in docker docker compose git nft; do
    if ! command -v "$cmd" &>/dev/null; then
        echo "ERROR: $cmd is required but not installed."
        exit 1
    fi
done

# Clone or pull repo
REPO_DIR="${REPO_DIR:-/opt/cruxtrap-honeynet}"
if [ ! -d "$REPO_DIR" ]; then
    echo "[1/5] Cloning repository..."
    git clone https://github.com/YOUR_USERNAME/cruxtrap-honeynet.git "$REPO_DIR"
else
    echo "[1/5] Updating repository..."
    cd "$REPO_DIR" && git pull
fi

cd "$REPO_DIR"

# Copy environment file
echo "[2/5] Configuring environment..."
if [ ! -f .env ]; then
    cp .env.example .env
    echo "  → Edit .env with your API keys and webhook URLs"
    echo "  → Then re-run this script"
    exit 0
fi

# Apply nftables rules
echo "[3/5] Applying nftables rules..."
nft -f infra/nftables.rules && echo "  ✓ nftables rules applied"

# Build and start containers
echo "[4/5] Building and starting Docker containers..."
docker compose build --parallel
docker compose up -d

# Wait for services
echo "[5/5] Waiting for services..."
sleep 10

# Check all containers are running
RUNNING=$(docker compose ps --status running -q | wc -l)
TOTAL=$(docker compose ps -q | wc -l)
echo "  Running: $RUNNING / $TOTAL containers"

if [ "$RUNNING" -eq "$TOTAL" ]; then
    echo ""
    echo "=== CRUXTRAP Honeynet deployed successfully! ==="
    echo "  Dashboard: http://$(curl -s ifconfig.me):5173"
    echo "  API:       http://$(curl -s ifconfig.me):8000"
    echo ""
    echo "Monitor logs: docker compose logs -f"
else
    echo "  WARNING: Not all containers are running."
    echo "  Check logs: docker compose logs"
    exit 1
fi
