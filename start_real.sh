#!/bin/bash
# ╔══════════════════════════════════════════════════════════════════╗
# ║             SENTINELAI — REAL DATA STARTUP SCRIPT                ║
# ╚══════════════════════════════════════════════════════════════════╝

echo "🚀 Booting SentinelAI in REAL DATA mode..."

# 1. Check for .env
if [ ! -f .env ]; then
    echo "❌ .env file missing! Copying .env.example..."
    cp .env.example .env
    echo "⚠️  Please update .env with your real credentials and run this script again."
    exit 1
fi

# 2. Check for Linux-specific log access (if on Linux)
if [[ "$OSTYPE" == "linux-gnu"* ]]; then
    if [ ! -r /var/log/auth.log ]; then
        echo "⚠️  Cannot read /var/log/auth.log. Attempting to fix permissions..."
        sudo chmod 644 /var/log/auth.log
    fi
fi

# 3. Start Backend
echo "🛰️  Starting Backend (FastAPI)..."
export PYTHONPATH=$PYTHONPATH:.
python api/main.py &

# 4. Start Frontend
echo "💻 Starting Frontend (React)..."
cd frontend
npm run dev
